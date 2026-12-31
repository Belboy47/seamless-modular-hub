use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::{Error as PemError, PemObject};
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

pub fn parse_pem_certs(pem: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = item.map_err(|err| {
            let msg = match err {
                PemError::MissingSectionEnd { .. } => "unterminated PEM certificate block",
                PemError::IllegalSectionStart { .. } => "illegal PEM section start marker",
                PemError::Base64Decode(_) => "invalid base64 in PEM certificate",
                PemError::SectionTooLarge => "PEM certificate section too large",
                _ => "invalid PEM certificate data",
            };
            io::Error::new(io::ErrorKind::InvalidData, msg)
        })?;
        certs.push(cert);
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

pub fn connect_with_webpki(
    mut stream: TcpStream,
    address: SocketAddr,
    sni: Option<&str>,
) -> io::Result<(StreamOwned<ClientConnection, TcpStream>, [u8; 32])> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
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
                    "hub TLS certificate failed WebPKI CA verification",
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

pub fn discover_hub_fingerprint_webpki(address: SocketAddr, sni: &str) -> Option<[u8; 32]> {
    use std::io::Read;
    let stream = TcpStream::connect_timeout(&address, std::time::Duration::from_secs(4)).ok()?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(4)));
    let (mut tls_stream, _) = connect_with_webpki(stream, address, Some(sni)).ok()?;
    let host_hdr = if address.port() == 443 {
        sni.to_string()
    } else {
        format!("{sni}:{}", address.port())
    };
    let req = format!(
        "GET /info HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    tls_stream.write_all(req.as_bytes()).ok()?;
    tls_stream.flush().ok()?;
    let mut buf = Vec::new();
    let _ = tls_stream.take(8192).read_to_end(&mut buf);
    let text = std::str::from_utf8(&buf).ok()?;
    let (_, body) = text.split_once("\r\n\r\n")?;
    let start = body.find('{')?;
    let end = body.rfind('}')?;
    let json: serde_json::Value = serde_json::from_str(&body[start..=end]).ok()?;
    let fp_str = json.get("hub_fingerprint")?.as_str()?;
    parse_fingerprint(fp_str).ok()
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

    #[test]
    fn parses_multi_cert_bundle_with_whitespace_and_comments() {
        let pem = concat!(
            "# leading comment\r\n",
            "-----BEGIN CERTIFICATE-----\r\n",
            "  AQID \t\r\n",
            "  BA== \r\n",
            "-----END CERTIFICATE-----\r\n",
            "trailing note between certs\n",
            "-----BEGIN PUBLIC KEY-----\n",
            "AQIDBA==\n",
            "-----END PUBLIC KEY-----\n",
            "-----BEGIN CERTIFICATE-----\n",
            "BQYHCA==\n",
            "-----END CERTIFICATE-----\n",
        );
        let certs = parse_pem_certs(pem).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
        assert_eq!(certs[1].as_ref(), &[5, 6, 7, 8]);
    }

    #[test]
    fn rejects_empty_and_malformed_pem_inputs() {
        let cases = [
            "",
            "   \r\n\t  ",
            "-----BEGIN PUBLIC KEY-----\nAQIDBA==\n-----END PUBLIC KEY-----\n",
            "-----BEGIN CERTIFICATE-----\nAQIDBA==\n",
            "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END PRIVATE KEY-----\n",
            "----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nAQ=A\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\n==AA\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nAQ==AQID\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        ];
        for (idx, bad) in cases.iter().enumerate() {
            let err = parse_pem_certs(bad)
                .expect_err(&format!("case {idx} unexpectedly succeeded"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "case {idx}");
            assert!(!err.to_string().contains("AQID"), "case {idx} leaked input");
        }
    }

    #[test]
    fn invalid_der_in_valid_pem_is_rejected_by_root_store() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certs(pem).unwrap();
        let mut roots = RootCertStore::empty();
        let (added, ignored) = roots.add_parsable_certificates(certs);
        assert_eq!(added, 0);
        assert_eq!(ignored, 1);
    }
}
