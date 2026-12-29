//! Bounded, requester-bound binary artifact staging and chunked transfer for plugins.
//!
//! Reuses SMH's existing 64 KiB hub-client JSON-RPC frame channel by returning
//! opaque artifact descriptors from plugin calls and serving fixed-cap base64
//! chunks (32 KiB raw -> ~43.7 KiB base64) via `read_artifact`.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Maximum raw size of a single staged plugin binary artifact (8 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum raw bytes returned per `read_artifact` chunk (32 KiB raw -> ~43.7 KiB base64,
/// fitting comfortably inside the 64 KiB hub-client RPC frame cap).
pub const MAX_ARTIFACT_CHUNK_BYTES: usize = 32 * 1024;
/// Default chunk size when the caller omits `max_bytes`.
pub const DEFAULT_ARTIFACT_CHUNK_BYTES: usize = MAX_ARTIFACT_CHUNK_BYTES;
/// Default artifact expiration TTL (5 minutes).
pub const DEFAULT_ARTIFACT_TTL_SECS: u64 = 300;
/// Maximum number of concurrent active artifacts retained in memory per client.
pub const MAX_ACTIVE_ARTIFACTS: usize = 32;
/// Maximum aggregate bytes across all active artifacts per client (32 MiB).
pub const MAX_TOTAL_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;

fn artifact_ttl() -> Duration {
    env::var("SMH_ARTIFACT_TTL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.clamp(1, 3600)))
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_ARTIFACT_TTL_SECS))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(n: usize) -> Result<String, String> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|_| "random source unavailable".to_string())?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn encode_base64(input: &[u8]) -> String {
    STANDARD.encode(input)
}

/// RAII guard for a per-invocation temporary staging directory passed to external plugins
/// via `SMH_ARTIFACT_STAGING_DIR`. Unconditionally removed on drop.
pub struct StagingDirGuard {
    path: PathBuf,
}

impl StagingDirGuard {
    pub fn create() -> io::Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("random source unavailable"))?;
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let path = env::temp_dir().join(format!("smh-stage-{}-{hex}", std::process::id()));
        #[allow(unused_mut)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn valid_staged_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn valid_mime_type(mime: &str) -> bool {
    !mime.is_empty()
        && mime.len() <= 128
        && mime.contains('/')
        && mime
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'+' | b'.' | b'_'))
}

/// Reads a regular file strictly inside `staging_dir` up to `MAX_ARTIFACT_BYTES`,
/// rejecting symlinks, traversal names, and oversized payloads.
pub fn read_staged_file(staging_dir: &Path, filename: &str) -> Result<Vec<u8>, String> {
    if !valid_staged_filename(filename) {
        return Err("invalid staged artifact filename".to_string());
    }
    let candidate = staging_dir.join(filename);
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|_| "staged artifact file not found".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("staged artifact must be a regular file".to_string());
    }
    let canon_dir = fs::canonicalize(staging_dir)
        .map_err(|_| "failed to resolve staging directory".to_string())?;
    let canon_file = fs::canonicalize(&candidate)
        .map_err(|_| "failed to resolve staged artifact".to_string())?;
    if canon_file.parent() != Some(canon_dir.as_path()) {
        return Err("staged artifact escapes staging directory".to_string());
    }
    let f =
        fs::File::open(&canon_file).map_err(|_| "failed to open staged artifact".to_string())?;
    let mut bytes = Vec::new();
    let cap = (MAX_ARTIFACT_BYTES as u64).saturating_add(1);
    f.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|_| "failed to read staged artifact".to_string())?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(format!(
            "staged artifact exceeds maximum size of {MAX_ARTIFACT_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactDescriptor {
    pub artifact_id: String,
    pub plugin: String,
    pub mime_type: String,
    pub total_bytes: usize,
    pub sha256: String,
    pub max_chunk_bytes: usize,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactChunk {
    pub artifact_id: String,
    pub plugin: String,
    pub mime_type: String,
    pub offset: usize,
    pub chunk_bytes: usize,
    pub next_offset: usize,
    pub total_bytes: usize,
    pub eof: bool,
    pub chunk_sha256: String,
    pub artifact_sha256: String,
    pub expires_at: u64,
    pub data_base64: String,
}

struct ArtifactEntry {
    plugin: String,
    owner: String,
    mime_type: String,
    bytes: Vec<u8>,
    sha256: String,
    expires_at_instant: Instant,
    expires_at_unix: u64,
}

#[derive(Default)]
pub struct ArtifactStore {
    entries: HashMap<String, ArtifactEntry>,
}

impl ArtifactStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, e| e.expires_at_instant > now);
    }

    pub fn total_bytes(&self) -> usize {
        self.entries.values().map(|e| e.bytes.len()).sum()
    }

    pub fn put(
        &mut self,
        plugin: &str,
        owner: &str,
        mime_type: &str,
        bytes: Vec<u8>,
    ) -> Result<ArtifactDescriptor, String> {
        self.put_with_ttl(plugin, owner, mime_type, bytes, artifact_ttl())
    }

    pub fn put_with_ttl(
        &mut self,
        plugin: &str,
        owner: &str,
        mime_type: &str,
        bytes: Vec<u8>,
        ttl: Duration,
    ) -> Result<ArtifactDescriptor, String> {
        self.prune_expired();
        if owner.trim().is_empty() {
            return Err("artifact staging requires an authenticated requester".to_string());
        }
        if !valid_mime_type(mime_type) {
            return Err("invalid artifact mime_type".to_string());
        }
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(format!(
                "artifact exceeds maximum size of {MAX_ARTIFACT_BYTES} bytes"
            ));
        }
        if self.entries.len() >= MAX_ACTIVE_ARTIFACTS {
            return Err("artifact store is full; wait for expiry".to_string());
        }
        if self.total_bytes().saturating_add(bytes.len()) > MAX_TOTAL_ARTIFACT_BYTES {
            return Err("artifact store byte quota exceeded; wait for expiry".to_string());
        }
        let artifact_id = format!("art_{}", random_hex(12)?);
        let sha256 = sha256_hex(&bytes);
        let total_bytes = bytes.len();
        let expires_at_instant = Instant::now() + ttl;
        let expires_at_unix = now_unix().saturating_add(ttl.as_secs().max(1));
        self.entries.insert(
            artifact_id.clone(),
            ArtifactEntry {
                plugin: plugin.to_string(),
                owner: owner.to_string(),
                mime_type: mime_type.to_string(),
                bytes,
                sha256: sha256.clone(),
                expires_at_instant,
                expires_at_unix,
            },
        );
        Ok(ArtifactDescriptor {
            artifact_id,
            plugin: plugin.to_string(),
            mime_type: mime_type.to_string(),
            total_bytes,
            sha256,
            max_chunk_bytes: MAX_ARTIFACT_CHUNK_BYTES,
            expires_at: expires_at_unix,
        })
    }

    pub fn read_chunk(
        &mut self,
        artifact_id: &str,
        plugin: &str,
        owner: &str,
        offset: usize,
        max_bytes: usize,
    ) -> Result<ArtifactChunk, String> {
        self.prune_expired();
        if !valid_artifact_id(artifact_id) {
            return Err("invalid artifact_id".to_string());
        }
        if owner.trim().is_empty() {
            return Err("artifact read requires an authenticated requester".to_string());
        }
        if max_bytes == 0 || max_bytes > MAX_ARTIFACT_CHUNK_BYTES {
            return Err(format!(
                "max_bytes must be between 1 and {MAX_ARTIFACT_CHUNK_BYTES}"
            ));
        }
        let Some(entry) = self.entries.get(artifact_id) else {
            return Err("artifact not found, expired, or unauthorized".to_string());
        };
        if entry.plugin != plugin || entry.owner != owner {
            return Err("artifact not found, expired, or unauthorized".to_string());
        }
        let total = entry.bytes.len();
        if offset > total {
            return Err(format!("offset {offset} exceeds artifact size {total}"));
        }
        let end = offset.saturating_add(max_bytes).min(total);
        let slice = &entry.bytes[offset..end];
        Ok(ArtifactChunk {
            artifact_id: artifact_id.to_string(),
            plugin: entry.plugin.clone(),
            mime_type: entry.mime_type.clone(),
            offset,
            chunk_bytes: slice.len(),
            next_offset: end,
            total_bytes: total,
            eof: end == total,
            chunk_sha256: sha256_hex(slice),
            artifact_sha256: entry.sha256.clone(),
            expires_at: entry.expires_at_unix,
            data_base64: encode_base64(slice),
        })
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

pub fn valid_artifact_id(id: &str) -> bool {
    id.len() == 28
        && id.starts_with("art_")
        && id[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64(&[0xfb, 0xff, 0xbf]), "+/+/");
    }

    fn legacy_encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn base64_boundary_sizes_and_legacy_parity() {
        let sizes = [
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            31,
            32,
            33,
            63,
            64,
            65,
            256,
            MAX_ARTIFACT_CHUNK_BYTES - 2,
            MAX_ARTIFACT_CHUNK_BYTES - 1,
            MAX_ARTIFACT_CHUNK_BYTES,
        ];
        for len in sizes {
            let input: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
            let got = encode_base64(&input);
            let legacy = legacy_encode_base64(&input);
            assert_eq!(got, legacy, "parity mismatch at len={len}");
            assert_eq!(got.len(), len.div_ceil(3) * 4);
            assert_eq!(STANDARD.decode(&got).unwrap(), input);
        }

        let all_bytes: Vec<u8> = (0..=255u8).collect();
        let all_enc = encode_base64(&all_bytes);
        assert_eq!(all_enc.len(), 344);
        assert!(all_enc.contains('+'));
        assert!(all_enc.contains('/'));
        assert!(all_enc.ends_with("/P3+/w=="));

        let max_chunk_enc = encode_base64(&vec![0u8; MAX_ARTIFACT_CHUNK_BYTES]);
        assert_eq!(max_chunk_enc.len(), 43_692);
        assert_eq!(
            encode_base64(&vec![0u8; MAX_ARTIFACT_CHUNK_BYTES - 1]).len(),
            43_692
        );
        assert_eq!(
            encode_base64(&vec![0u8; MAX_ARTIFACT_CHUNK_BYTES - 2]).len(),
            43_688
        );
    }

    #[test]
    fn multi_chunk_and_exact_boundary_reads_preserve_integrity() {
        let mut store = ArtifactStore::new();
        let data: Vec<u8> = (0..(MAX_ARTIFACT_CHUNK_BYTES * 2 + 17))
            .map(|i| (i % 251) as u8)
            .collect();
        let desc = store
            .put("gui_win", "chatgpt", "image/png", data.clone())
            .unwrap();
        assert_eq!(desc.total_bytes, data.len());
        assert_eq!(desc.max_chunk_bytes, MAX_ARTIFACT_CHUNK_BYTES);
        assert!(valid_artifact_id(&desc.artifact_id));

        let c1 = store
            .read_chunk(
                &desc.artifact_id,
                "gui_win",
                "chatgpt",
                0,
                MAX_ARTIFACT_CHUNK_BYTES,
            )
            .unwrap();
        assert_eq!(c1.offset, 0);
        assert_eq!(c1.chunk_bytes, MAX_ARTIFACT_CHUNK_BYTES);
        assert_eq!(c1.next_offset, MAX_ARTIFACT_CHUNK_BYTES);
        assert!(!c1.eof);

        let c2 = store
            .read_chunk(
                &desc.artifact_id,
                "gui_win",
                "chatgpt",
                c1.next_offset,
                MAX_ARTIFACT_CHUNK_BYTES,
            )
            .unwrap();
        assert_eq!(c2.chunk_bytes, MAX_ARTIFACT_CHUNK_BYTES);
        assert!(!c2.eof);

        let c3 = store
            .read_chunk(
                &desc.artifact_id,
                "gui_win",
                "chatgpt",
                c2.next_offset,
                MAX_ARTIFACT_CHUNK_BYTES,
            )
            .unwrap();
        assert_eq!(c3.chunk_bytes, 17);
        assert_eq!(c3.next_offset, data.len());
        assert!(c3.eof);
        assert_eq!(c3.artifact_sha256, desc.sha256);

        // Exact single-chunk boundary
        let exact = vec![0xABu8; MAX_ARTIFACT_CHUNK_BYTES];
        let exact_desc = store
            .put("gui_win", "chatgpt", "application/octet-stream", exact)
            .unwrap();
        let exact_chunk = store
            .read_chunk(
                &exact_desc.artifact_id,
                "gui_win",
                "chatgpt",
                0,
                MAX_ARTIFACT_CHUNK_BYTES,
            )
            .unwrap();
        assert_eq!(exact_chunk.chunk_bytes, MAX_ARTIFACT_CHUNK_BYTES);
        assert!(exact_chunk.eof);
    }

    #[test]
    fn cross_owner_and_cross_plugin_reads_are_denied() {
        let mut store = ArtifactStore::new();
        let desc = store
            .put("gui_win", "chatgpt", "image/png", vec![1, 2, 3, 4])
            .unwrap();
        let err_owner = store
            .read_chunk(&desc.artifact_id, "gui_win", "gemini", 0, 1024)
            .unwrap_err();
        assert!(err_owner.contains("unauthorized"));
        let err_plugin = store
            .read_chunk(&desc.artifact_id, "other_plugin", "chatgpt", 0, 1024)
            .unwrap_err();
        assert!(err_plugin.contains("unauthorized"));
    }

    #[test]
    fn expired_artifacts_are_pruned_and_rejected() {
        let mut store = ArtifactStore::new();
        let desc = store
            .put_with_ttl(
                "gui_win",
                "chatgpt",
                "image/png",
                vec![9, 8, 7],
                Duration::from_millis(20),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let err = store
            .read_chunk(&desc.artifact_id, "gui_win", "chatgpt", 0, 1024)
            .unwrap_err();
        assert!(err.contains("expired") || err.contains("not found"));
        assert_eq!(store.total_bytes(), 0);
    }

    #[test]
    fn oversized_and_traversal_staged_files_are_rejected() {
        let guard = StagingDirGuard::create().unwrap();
        assert!(read_staged_file(guard.path(), "../escape.bin").is_err());
        assert!(read_staged_file(guard.path(), ".hidden.bin").is_err());
        assert!(read_staged_file(guard.path(), "sub/file.bin").is_err());
        assert!(read_staged_file(guard.path(), "sub\\file.bin").is_err());

        let big_path = guard.path().join("too_big.bin");
        fs::write(&big_path, vec![0u8; MAX_ARTIFACT_BYTES + 1]).unwrap();
        let err = read_staged_file(guard.path(), "too_big.bin").unwrap_err();
        assert!(err.contains("exceeds maximum size"));
    }
}
