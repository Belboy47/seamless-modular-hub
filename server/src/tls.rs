use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519};
use rusqlite::{params, Connection, OptionalExtension};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, OnceLock};

struct HubTls {
    config: Arc<ServerConfig>,
    fingerprint: [u8; 32],
    fingerprint_hex: String,
}

static HUB_TLS: OnceLock<HubTls> = OnceLock::new();

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn load_or_create(db: &Connection) -> io::Result<(Vec<u8>, Vec<u8>)> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS hub_identity(id INTEGER PRIMARY KEY CHECK(id=1), cert BLOB NOT NULL, key BLOB NOT NULL)",
    )
    .map_err(io::Error::other)?;
    if let Some(pair) = db
        .query_row("SELECT cert, key FROM hub_identity WHERE id=1", [], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .optional()
        .map_err(io::Error::other)?
    {
        return Ok(pair);
    }
    let key_pair = KeyPair::generate_for(&PKCS_ED25519).map_err(io::Error::other)?;
    let mut params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
        .map_err(io::Error::other)?;
    params
        .distinguished_name
        .push(DnType::CommonName, "Seamless Modular Hub");
    let cert = params.self_signed(&key_pair).map_err(io::Error::other)?;
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    db.execute(
        "INSERT INTO hub_identity(id, cert, key) VALUES (1, ?1, ?2)",
        params![&cert_der, &key_der],
    )
    .map_err(io::Error::other)?;
    Ok((cert_der, key_der))
}

fn build_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> io::Result<Arc<ServerConfig>> {
    // Use ring so builds need no external C/CMake toolchain on Windows.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .map_err(io::Error::other)?;
    Ok(Arc::new(config))
}

pub fn init(db: &Connection) -> io::Result<String> {
    let (cert_der, key_der) = load_or_create(db)?;
    let fingerprint: [u8; 32] = Sha256::digest(&cert_der).into();
    let fingerprint_hex = hex_upper(&fingerprint);
    let config = build_config(cert_der, key_der)?;
    HUB_TLS
        .set(HubTls {
            config,
            fingerprint,
            fingerprint_hex: fingerprint_hex.clone(),
        })
        .map_err(|_| io::Error::other("hub tls already initialized"))?;
    Ok(fingerprint_hex)
}

pub fn config() -> Option<Arc<ServerConfig>> {
    HUB_TLS.get().map(|h| Arc::clone(&h.config))
}

pub fn fingerprint() -> Option<[u8; 32]> {
    HUB_TLS.get().map(|h| h.fingerprint)
}

pub fn fingerprint_hex() -> Option<&'static str> {
    HUB_TLS.get().map(|h| h.fingerprint_hex.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_and_reloads_hub_identity() {
        let db = Connection::open_in_memory().unwrap();
        let (cert1, key1) = load_or_create(&db).unwrap();
        let (cert2, key2) = load_or_create(&db).unwrap();
        assert_eq!(cert1, cert2);
        assert_eq!(key1, key2);
        let fp: [u8; 32] = Sha256::digest(&cert1).into();
        assert_eq!(hex_upper(&fp).len(), 64);
        build_config(cert1, key1).unwrap();
    }
}
