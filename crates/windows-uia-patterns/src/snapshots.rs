//! Mechanical, bounded, short-lived UIA snapshot-bound element reference store.
//!
//! Shared between per-RPC `windows-gui-read` and `windows-gui-input` plugin processes.
//! Refs are NEVER permission grants: every action still enforces consent, owner/timed
//! session validity, stop switch, target fencing, preflight, deadline, and fresh UIA
//! re-resolution before any mutation.

use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_SNAPSHOT_TTL_MS: u64 = 120_000;
pub const MIN_SNAPSHOT_TTL_MS: u64 = 5_000;
pub const MAX_SNAPSHOT_TTL_MS: u64 = 300_000;
pub const MAX_STORED_SNAPSHOTS: usize = 16;
pub const MAX_SNAPSHOT_BYTES: u64 = 256 * 1024;
pub const MAX_REFS_PER_SNAPSHOT: usize = 200;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRefRecord {
    pub ref_id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_id: Option<Vec<i32>>,
    pub bounds_px: [i32; 4],
    pub is_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub version: u32,
    pub snapshot_id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub hwnd: u64,
    pub pid: u32,
    pub process_creation_time_100ns: u64,
    #[serde(default)]
    pub window_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_root: Option<String>,
    pub filtered: bool,
    pub refs: Vec<SnapshotRefRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotResolveError {
    InvalidId(String),
    NotFound(String),
    Malformed(String),
    Expired(String),
    TargetMismatch(String),
    ProcessReused(String),
    RefNotFound(String),
}

impl std::fmt::Display for SnapshotResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidId(m)
            | Self::NotFound(m)
            | Self::Malformed(m)
            | Self::Expired(m)
            | Self::TargetMismatch(m)
            | Self::ProcessReused(m)
            | Self::RefNotFound(m) => f.write_str(m),
        }
    }
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn default_snapshot_dir() -> PathBuf {
    if let Ok(raw) = env::var("SMH_UIA_SNAPSHOT_DIR") {
        let t = raw.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    env::temp_dir().join("smh-uia-snapshots")
}

pub fn generate_snapshot_id(now_ms: u64) -> String {
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("snap_{now_ms}_{}_{}", std::process::id(), seq)
}

pub fn validate_snapshot_id(id: &str) -> Result<&str, SnapshotResolveError> {
    let t = id.trim();
    if t.len() < 8 || t.len() > 64 {
        return Err(SnapshotResolveError::InvalidId(
            "snapshot_id must be 8..=64 ASCII alphanumeric/'_'/'-' characters".to_string(),
        ));
    }
    if !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err(SnapshotResolveError::InvalidId(
            "snapshot_id contains invalid characters".to_string(),
        ));
    }
    Ok(t)
}

pub fn normalize_ref_id(raw: &str) -> Result<String, SnapshotResolveError> {
    let t = raw.trim();
    let stripped = t.strip_prefix('@').unwrap_or(t);
    let Some(num_part) = stripped.strip_prefix('e') else {
        return Err(SnapshotResolveError::InvalidId(
            "ref must have format 'e<N>' or '@e<N>' (e.g. 'e1')".to_string(),
        ));
    };
    let n: usize = num_part.parse().map_err(|_| {
        SnapshotResolveError::InvalidId("ref index must be a positive integer".to_string())
    })?;
    if n == 0 || n > MAX_REFS_PER_SNAPSHOT {
        return Err(SnapshotResolveError::InvalidId(format!(
            "ref index must be between 1 and {MAX_REFS_PER_SNAPSHOT}"
        )));
    }
    Ok(format!("e{n}"))
}

fn snapshot_file_path(dir: &Path, snapshot_id: &str) -> PathBuf {
    dir.join(format!("{snapshot_id}.json"))
}

pub fn prune_snapshots(dir: &Path, now_ms: u64, max_keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut live: Vec<(u64, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let mut remove = false;
        let mut created = 0u64;
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > MAX_SNAPSHOT_BYTES {
                remove = true;
            } else if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(snap) = serde_json::from_str::<UiSnapshot>(&raw) {
                    if snap.version != SNAPSHOT_SCHEMA_VERSION || now_ms >= snap.expires_at_ms {
                        remove = true;
                    } else {
                        created = snap.created_at_ms;
                    }
                } else {
                    remove = true;
                }
            } else {
                remove = true;
            }
        } else {
            remove = true;
        }
        if remove {
            let _ = fs::remove_file(&path);
        } else {
            live.push((created, path));
        }
    }
    if live.len() > max_keep {
        live.sort_by_key(|(c, _)| *c);
        let to_drop = live.len() - max_keep;
        for (_, p) in live.into_iter().take(to_drop) {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn save_snapshot(dir: &Path, snapshot: &UiSnapshot, now_ms: u64) -> Result<(), String> {
    validate_snapshot_id(&snapshot.snapshot_id).map_err(|e| e.to_string())?;
    if snapshot.refs.len() > MAX_REFS_PER_SNAPSHOT {
        return Err(format!("snapshot exceeds max ref limit ({MAX_REFS_PER_SNAPSHOT})"));
    }
    fs::create_dir_all(dir).map_err(|e| format!("failed to create snapshot dir: {e}"))?;
    prune_snapshots(dir, now_ms, MAX_STORED_SNAPSHOTS.saturating_sub(1));

    let payload = serde_json::to_vec(snapshot)
        .map_err(|e| format!("failed to serialize UI snapshot: {e}"))?;
    if payload.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(format!(
            "serialized snapshot exceeds cap ({} > {MAX_SNAPSHOT_BYTES} bytes)",
            payload.len()
        ));
    }
    let final_path = snapshot_file_path(dir, &snapshot.snapshot_id);
    let tmp_path = dir.join(format!("{}.tmp.{}", snapshot.snapshot_id, std::process::id()));
    fs::write(&tmp_path, &payload).map_err(|e| format!("failed to write snapshot temp file: {e}"))?;
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to commit snapshot file: {e}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn load_and_resolve_ref(
    dir: &Path,
    snapshot_id: &str,
    raw_ref_id: &str,
    now_ms: u64,
    expected_hwnd: u64,
    expected_pid: u32,
    live_process_creation_time_100ns: Option<u64>,
    expected_window_class: Option<&str>,
) -> Result<(UiSnapshot, SnapshotRefRecord), SnapshotResolveError> {
    let clean_sid = validate_snapshot_id(snapshot_id)?;
    let clean_ref = normalize_ref_id(raw_ref_id)?;
    let path = snapshot_file_path(dir, clean_sid);

    let meta = fs::metadata(&path).map_err(|_| {
        SnapshotResolveError::NotFound(format!("snapshot '{clean_sid}' not found or pruned"))
    })?;
    if meta.is_dir() || meta.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotResolveError::Malformed(format!(
            "snapshot '{clean_sid}' is invalid or exceeds size cap"
        )));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_SNAPSHOT_BYTES as usize) + 1);
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut buf))
        .map_err(|e| SnapshotResolveError::Malformed(format!("failed to read snapshot '{clean_sid}': {e}")))?;
    if buf.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotResolveError::Malformed(format!(
            "snapshot '{clean_sid}' exceeds size cap"
        )));
    }
    let snap: UiSnapshot = serde_json::from_slice(&buf)
        .map_err(|e| SnapshotResolveError::Malformed(format!("malformed snapshot '{clean_sid}': {e}")))?;
    if snap.version != SNAPSHOT_SCHEMA_VERSION || snap.snapshot_id != clean_sid {
        return Err(SnapshotResolveError::Malformed(format!(
            "snapshot '{clean_sid}' schema version or id mismatch"
        )));
    }
    if now_ms >= snap.expires_at_ms {
        let _ = fs::remove_file(&path);
        return Err(SnapshotResolveError::Expired(format!(
            "snapshot '{clean_sid}' has expired; take a fresh snapshot before acting"
        )));
    }
    if snap.hwnd != expected_hwnd || snap.pid != expected_pid {
        return Err(SnapshotResolveError::TargetMismatch(format!(
            "snapshot '{clean_sid}' is bound to hwnd={} pid={}, not target hwnd={} pid={}",
            snap.hwnd, snap.pid, expected_hwnd, expected_pid
        )));
    }
    if let Some(live_ct) = live_process_creation_time_100ns {
        if snap.process_creation_time_100ns == 0 || live_ct == 0 || snap.process_creation_time_100ns != live_ct {
            return Err(SnapshotResolveError::ProcessReused(format!(
                "snapshot '{clean_sid}' process identity mismatch for pid={} (process restarted or PID reused)",
                expected_pid
            )));
        }
    } else if snap.process_creation_time_100ns != 0 {
        return Err(SnapshotResolveError::ProcessReused(format!(
            "snapshot '{clean_sid}' process creation time could not be verified for pid={}",
            expected_pid
        )));
    }
    if let Some(exp_cls) = expected_window_class {
        if !snap.window_class.is_empty() && !exp_cls.is_empty() && snap.window_class != exp_cls {
            return Err(SnapshotResolveError::TargetMismatch(format!(
                "snapshot '{clean_sid}' window class '{}' does not match live class '{}'",
                snap.window_class, exp_cls
            )));
        }
    }
    let rec = snap
        .refs
        .iter()
        .find(|r| r.ref_id == clean_ref)
        .cloned()
        .ok_or_else(|| {
            SnapshotResolveError::RefNotFound(format!(
                "ref '{clean_ref}' not found in snapshot '{clean_sid}'"
            ))
        })?;
    Ok((snap, rec))
}

#[cfg(windows)]
pub fn query_process_creation_time_100ns(pid: u32) -> Option<u64> {
    use std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetProcessTimes(
            handle: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    if pid == 0 {
        return None;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut c = FileTime::default();
    let mut e = FileTime::default();
    let mut k = FileTime::default();
    let mut u = FileTime::default();
    let ok = unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) };
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return None;
    }
    let ct = ((c.high as u64) << 32) | (c.low as u64);
    if ct == 0 { None } else { Some(ct) }
}

#[cfg(not(windows))]
pub fn query_process_creation_time_100ns(_pid: u32) -> Option<u64> {
    None
}

/// Reads `IUIAutomationElement::GetRuntimeId` (vtable index 4) from a valid COM element pointer.
/// Returns `None` on failure or empty/oversized SAFEARRAY. Never assumed permanent.
///
/// # Safety
/// `elem_ptr` must be a valid non-null `IUIAutomationElement*` COM pointer.
#[cfg(windows)]
pub unsafe fn read_uia_runtime_id(elem_ptr: *mut std::ffi::c_void) -> Option<Vec<i32>> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct ComObj {
        vtbl: *const *const c_void,
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn SafeArrayGetLBound(psa: *mut c_void, n_dim: u32, lbound: *mut i32) -> i32;
        fn SafeArrayGetUBound(psa: *mut c_void, n_dim: u32, ubound: *mut i32) -> i32;
        fn SafeArrayAccessData(psa: *mut c_void, ppv_data: *mut *mut c_void) -> i32;
        fn SafeArrayUnaccessData(psa: *mut c_void) -> i32;
        fn SafeArrayDestroy(psa: *mut c_void) -> i32;
    }

    if elem_ptr.is_null() {
        return None;
    }
    let mut psa: *mut c_void = ptr::null_mut();
    let vtbl = (*(elem_ptr as *const ComObj)).vtbl;
    let get_rt: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*vtbl.add(4));
    if get_rt(elem_ptr, &mut psa) < 0 || psa.is_null() {
        return None;
    }
    struct SaGuard(*mut c_void);
    impl Drop for SaGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { SafeArrayDestroy(self.0); }
            }
        }
    }
    let _guard = SaGuard(psa);

    let mut lb: i32 = 0;
    let mut ub: i32 = -1;
    if SafeArrayGetLBound(psa, 1, &mut lb) < 0 || SafeArrayGetUBound(psa, 1, &mut ub) < 0 {
        return None;
    }
    let count = (ub as i64) - (lb as i64) + 1;
    if count <= 0 || count > 32 {
        return None;
    }
    let mut data_ptr: *mut c_void = ptr::null_mut();
    if SafeArrayAccessData(psa, &mut data_ptr) < 0 || data_ptr.is_null() {
        return None;
    }
    let slice = std::slice::from_raw_parts(data_ptr as *const i32, count as usize);
    let out = slice.to_vec();
    let _ = SafeArrayUnaccessData(psa);
    Some(out)
}

/// Best-effort Win32 window class name lookup for snapshot binding verification.
#[cfg(windows)]
pub fn query_window_class_name(hwnd: u64) -> Option<String> {
    if hwnd == 0 {
        return None;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetClassNameW(hwnd: *mut std::ffi::c_void, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    }
    let mut buf = [0u16; 256];
    let len = unsafe { GetClassNameW(hwnd as usize as *mut std::ffi::c_void, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

#[cfg(not(windows))]
pub fn query_window_class_name(_hwnd: u64) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_save_load_expiry_eviction_and_target_guards() {
        let dir = env::temp_dir().join(format!("smh-snap-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let now = 1_700_000_000_000u64;
        let snap = UiSnapshot {
            version: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: "snap_test_0001".to_string(),
            created_at_ms: now,
            expires_at_ms: now + 60_000,
            hwnd: 1001,
            pid: 4242,
            process_creation_time_100ns: 134_000_000_000_000_000,
            window_class: "Chrome_WidgetWin_1".to_string(),
            scope_root: Some("Group \"Conversation\"".to_string()),
            filtered: true,
            refs: vec![SnapshotRefRecord {
                ref_id: "e1".to_string(),
                role: "Edit".to_string(),
                name: Some("Ask ChatGPT".to_string()),
                automation_id: Some("composer".to_string()),
                runtime_id: Some(vec![42, 1001, 7]),
                bounds_px: [10, 20, 300, 40],
                is_enabled: true,
            }],
        };
        save_snapshot(&dir, &snap, now).unwrap();

        let (_, rec) = load_and_resolve_ref(
            &dir,
            "snap_test_0001",
            "@e1",
            now + 1000,
            1001,
            4242,
            Some(134_000_000_000_000_000),
            Some("Chrome_WidgetWin_1"),
        )
        .unwrap();
        assert_eq!(rec.ref_id, "e1");
        assert_eq!(rec.runtime_id, Some(vec![42, 1001, 7]));

        assert!(matches!(
            load_and_resolve_ref(&dir, "../evil", "e1", now + 1000, 1001, 4242, Some(134_000_000_000_000_000), None),
            Err(SnapshotResolveError::InvalidId(_))
        ));
        assert!(matches!(
            load_and_resolve_ref(&dir, "snap_test_0001", "e1", now + 1000, 9999, 4242, Some(134_000_000_000_000_000), None),
            Err(SnapshotResolveError::TargetMismatch(_))
        ));
        assert!(matches!(
            load_and_resolve_ref(&dir, "snap_test_0001", "e1", now + 1000, 1001, 4242, Some(999), None),
            Err(SnapshotResolveError::ProcessReused(_))
        ));
        assert!(matches!(
            load_and_resolve_ref(&dir, "snap_test_0001", "e99", now + 1000, 1001, 4242, Some(134_000_000_000_000_000), None),
            Err(SnapshotResolveError::RefNotFound(_))
        ));
        assert!(matches!(
            load_and_resolve_ref(&dir, "snap_test_0001", "e1", now + 60_001, 1001, 4242, Some(134_000_000_000_000_000), None),
            Err(SnapshotResolveError::Expired(_))
        ));

        for i in 0..(MAX_STORED_SNAPSHOTS + 4) {
            let mut s2 = snap.clone();
            s2.snapshot_id = format!("snap_evict_{i:04}");
            s2.created_at_ms = now + (i as u64) * 10;
            s2.expires_at_ms = now + 120_000;
            save_snapshot(&dir, &s2, now + (i as u64) * 10).unwrap();
        }
        let count = fs::read_dir(&dir).unwrap().filter_map(Result::ok).count();
        assert!(count <= MAX_STORED_SNAPSHOTS);

        let _ = fs::remove_dir_all(&dir);
    }
}
