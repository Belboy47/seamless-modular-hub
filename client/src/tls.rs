use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    RootCertStore, SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[derive(Debug)]
struct PinnedHubVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedHubVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if bool::from(actual.ct_eq(&self.expected)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn parse_fingerprint(input: &str) -> io::Result<[u8; 32]> {
    let clean: String = input.chars().filter(|&c| c != ':').collect();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a 64-character hex SHA-256 hub fingerprint",
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hex = std::str::from_utf8(chunk).unwrap();
        out[i] = u8::from_str_radix(hex, 16).unwrap();
    }
    Ok(out)
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn pin_path(address: SocketAddr) -> io::Result<PathBuf> {
    let base = crate::key_dir()?;
    let label = address.to_string();
    let file: String = label.bytes().map(|b| format!("{b:02x}")).collect();
    Ok(base.join(format!("{file}.hub")))
}

fn load_pinned(address: SocketAddr) -> io::Result<Option<[u8; 32]>> {
    let path = pin_path(address)?;
    match fs::read_to_string(&path) {
        Ok(text) => parse_fingerprint(text.trim()).map(Some).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid pinned hub fingerprint file",
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn save_pinned(address: SocketAddr, fp: [u8; 32]) -> io::Result<()> {
    let base = crate::key_dir()?;
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.recursive(true).create(&base)?;
    let path = pin_path(address)?;
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.write(true).create_new(true).open(&path) {
        Ok(mut f) => {
            f.write_all(hex_upper(&fp).as_bytes())?;
            f.sync_all()?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn resolve_expected(
    address: SocketAddr,
    supplied: Option<&str>,
) -> io::Result<Option<([u8; 32], bool)>> {
    let pinned = load_pinned(address)?;
    if let Some(raw) = supplied {
        let want = parse_fingerprint(raw)?;
        if let Some(existing) = pinned {
            if !bool::from(existing.ct_eq(&want)) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "hub fingerprint does not match pinned hub identity",
                ));
            }
            return Ok(Some((existing, false)));
        }
        return Ok(Some((want, true)));
    }
    Ok(pinned.map(|p| (p, false)))
}

fn server_name_for(address: SocketAddr, sni: Option<&str>) -> io::Result<ServerName<'static>> {
    if let Some(host) = sni {
        return ServerName::try_from(host.to_string()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS SNI: {host}"),
            )
        });
    }
    Ok(ServerName::IpAddress(address.ip().into()))
}

fn decode_b64(input: &str) -> io::Result<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 64,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid base64 in PEM certificate",
                ))
            }
        };
        vals.push(v);
    }
    if vals.len() % 4 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated base64 in PEM certificate",
        ));
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.as_chunks::<4>().0 {
        let [a, b, c, d] = *chunk;
        if a == 64 || b == 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid base64 padding in PEM certificate",
            ));
        }
        out.push((a << 2) | (b >> 4));
        if c != 64 {
            out.push((b << 4) | (c >> 2));
            if d != 64 {
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

pub fn parse_pem_certs(pem: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated PEM certificate block",
            ));
        };
        let der = decode_b64(&after[..end])?;
        certs.push(CertificateDer::from(der));
        rest = &after[end + END.len()..];
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no PEM certificates found in CA file",
        ));
    }
    Ok(certs)
}

pub fn connect(
    mut stream: TcpStream,
    address: SocketAddr,
    sni: Option<&str>,
    expected: [u8; 32],
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    // Use ring so builds need no external C/CMake toolchain on Windows.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedHubVerifier {
        expected,
        provider: Arc::clone(&provider),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let server_name = server_name_for(address, sni)?;
    let mut conn =
        ClientConnection::new(Arc::new(config), server_name).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut stream) {
            if let Some(TlsError::InvalidCertificate(_)) = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<TlsError>())
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "hub TLS certificate does not match expected fingerprint",
                ));
            }
            return Err(e);
        }
    }
    Ok(StreamOwned::new(conn, stream))
}

pub fn connect_with_ca(
    mut stream: TcpStream,
    address: SocketAddr,
    sni: Option<&str>,
    ca_path: &Path,
) -> io::Result<(StreamOwned<ClientConnection, TcpStream>, [u8; 32])> {
    let pem = fs::read_to_string(ca_path)?;
    let certs = parse_pem_certs(&pem)?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no valid CA certificates could be loaded",
        ));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = server_name_for(address, sni)?;
    let mut conn =
        ClientConnection::new(Arc::new(config), server_name).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut stream) {
            if let Some(TlsError::InvalidCertificate(_)) = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<TlsError>())
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "hub TLS certificate failed CA verification",
                ));
            }
            return Err(e);
        }
    }
    let leaf = conn
        .peer_certificates()
        .and_then(|list| list.first())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "hub presented no certificate")
        })?;
    let fp: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
    Ok((StreamOwned::new(conn, stream), fp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_invalid_fingerprints() {
        let hex = "0123456789abcdef".repeat(4);
        let parsed = parse_fingerprint(&hex).unwrap();
        assert_eq!(parsed[0], 0x01);
        assert_eq!(parsed[1], 0x23);
        let colon = format!("{}:{}", &hex[..32], &hex[32..]);
        assert_eq!(parse_fingerprint(&colon).unwrap(), parsed);
        assert_eq!(
            parse_fingerprint("too-short").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            parse_fingerprint(&"z".repeat(64)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn parses_pem_certificate_blocks() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certs(pem).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
        assert!(parse_pem_certs("not a pem").is_err());
    }
}
