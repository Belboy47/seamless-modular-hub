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
pub const SNAPSHOT_OWNER_TAG: &str = "smh-uia-snapshot-v1";
pub const SNAPSHOT_FILENAME_PREFIX: &str = "snap_";
pub const DEFAULT_SNAPSHOT_TTL_MS: u64 = 120_000;
pub const MIN_SNAPSHOT_TTL_MS: u64 = 5_000;
pub const MAX_SNAPSHOT_TTL_MS: u64 = 300_000;
pub const MAX_STORED_SNAPSHOTS: usize = 16;
pub const MAX_SNAPSHOT_BYTES: u64 = 256 * 1024;
pub const MAX_REFS_PER_SNAPSHOT: usize = 200;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SnapshotQuerySignature {
    #[serde(default)]
    pub include_offscreen: bool,
    #[serde(default)]
    pub include_control_states: bool,
    #[serde(default)]
    pub interactive_only: bool,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_selector: Option<String>,
    #[serde(default)]
    pub max_nodes: usize,
    #[serde(default)]
    pub max_text_chars: usize,
    #[serde(default)]
    pub max_total_chars: usize,
}

impl SnapshotQuerySignature {
    pub fn canonicalize(mut self) -> Self {
        for r in &mut self.roles {
            *r = r.trim().to_ascii_lowercase();
        }
        self.roles.sort();
        self.roles.dedup();
        self
    }
}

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
    #[serde(default)]
    pub focused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub version: u32,
    #[serde(default)]
    pub owner: String,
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
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_signature: Option<SnapshotQuerySignature>,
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

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn read_bounded_regular_file(path: &Path) -> Result<Vec<u8>, SnapshotResolveError> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        SnapshotResolveError::NotFound(format!("snapshot file '{}' not found", path.display()))
    })?;
    if !meta.is_file() || is_reparse_or_symlink(&meta) || meta.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotResolveError::Malformed(
            "snapshot path is not a bounded regular file".to_string(),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_SNAPSHOT_BYTES as usize) + 1);
    fs::File::open(path)
        .and_then(|f| f.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut buf))
        .map_err(|e| SnapshotResolveError::Malformed(format!("failed to read snapshot: {e}")))?;
    if buf.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotResolveError::Malformed("snapshot exceeds size cap".to_string()));
    }
    Ok(buf)
}

/// Prunes ONLY verified SMH-owned snapshot files (`snap_<id>.json` with `owner == SNAPSHOT_OWNER_TAG`).
/// Unrelated `.json` files, malformed/non-owned files, directories, and symlinks/reparse points are preserved.
pub fn prune_snapshots(dir: &Path, now_ms: u64, max_keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut live: Vec<(u64, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !file_name.starts_with(SNAPSHOT_FILENAME_PREFIX) || !file_name.ends_with(".json") {
            continue;
        }
        let stem = &file_name[..file_name.len() - 5];
        if validate_snapshot_id(stem).is_err() {
            continue;
        }
        let Ok(buf) = read_bounded_regular_file(&path) else { continue };
        let Ok(snap) = serde_json::from_slice::<UiSnapshot>(&buf) else { continue };
        if snap.version != SNAPSHOT_SCHEMA_VERSION
            || snap.owner != SNAPSHOT_OWNER_TAG
            || snap.snapshot_id != stem
        {
            continue;
        }
        if now_ms >= snap.expires_at_ms {
            let _ = fs::remove_file(&path);
        } else {
            live.push((snap.created_at_ms, path));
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

    let mut owned = snapshot.clone();
    if owned.owner.is_empty() {
        owned.owner = SNAPSHOT_OWNER_TAG.to_string();
    }
    let payload = serde_json::to_vec(&owned)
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
pub fn load_baseline_snapshot(
    dir: &Path,
    snapshot_id: &str,
    now_ms: u64,
    expected_hwnd: u64,
    expected_pid: u32,
    live_process_creation_time_100ns: Option<u64>,
    expected_window_class: Option<&str>,
) -> Result<UiSnapshot, SnapshotResolveError> {
    let clean_sid = validate_snapshot_id(snapshot_id)?;
    let path = snapshot_file_path(dir, clean_sid);
    let buf = read_bounded_regular_file(&path)?;
    let snap: UiSnapshot = serde_json::from_slice(&buf)
        .map_err(|e| SnapshotResolveError::Malformed(format!("malformed snapshot '{clean_sid}': {e}")))?;
    if snap.version != SNAPSHOT_SCHEMA_VERSION
        || snap.snapshot_id != clean_sid
        || (!snap.owner.is_empty() && snap.owner != SNAPSHOT_OWNER_TAG)
    {
        return Err(SnapshotResolveError::Malformed(format!(
            "snapshot '{clean_sid}' schema version, owner, or id mismatch"
        )));
    }
    if now_ms >= snap.expires_at_ms {
        if snap.owner == SNAPSHOT_OWNER_TAG {
            let _ = fs::remove_file(&path);
        }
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
    Ok(snap)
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
    let snap = load_baseline_snapshot(
        dir, clean_sid, now_ms, expected_hwnd, expected_pid,
        live_process_creation_time_100ns, expected_window_class,
    )?;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotAddedItem {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    pub bounds_px: [i32; 4],
    pub is_enabled: bool,
    pub focused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotRemovedItem {
    pub previous_ref: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    pub bounds_px: [i32; 4],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotChangedItem {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub previous_ref: String,
    pub changed_fields: Vec<&'static str>,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    pub bounds_px: [i32; 4],
    pub is_enabled: bool,
    pub focused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotDeltaPayload {
    pub added: Vec<SnapshotAddedItem>,
    pub removed: Vec<SnapshotRemovedItem>,
    pub changed: Vec<SnapshotChangedItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDiffOutcome {
    pub mode: &'static str,
    pub fallback_reason: Option<&'static str>,
    pub unchanged_count: usize,
    pub delta: Option<SnapshotDeltaPayload>,
}

pub fn compute_snapshot_diff(prev: &UiSnapshot, curr: &UiSnapshot) -> SnapshotDiffOutcome {
    let full = |reason: &'static str| SnapshotDiffOutcome {
        mode: "full",
        fallback_reason: Some(reason),
        unchanged_count: 0,
        delta: None,
    };
    if !prev.complete || prev.truncated || prev.timed_out || !curr.complete || curr.truncated || curr.timed_out {
        return full("incomplete_or_truncated_read");
    }
    if prev.query_signature.is_none() || prev.query_signature != curr.query_signature {
        return full("incompatible_query_parameters");
    }
    if prev.scope_root != curr.scope_root {
        return full("incompatible_scope_root");
    }

    use std::collections::BTreeMap;
    let mut prev_by_rt: BTreeMap<&[i32], &SnapshotRefRecord> = BTreeMap::new();
    for r in &prev.refs {
        let Some(rt) = r.runtime_id.as_deref().filter(|v| !v.is_empty()) else {
            return full("missing_or_duplicate_runtime_id");
        };
        if prev_by_rt.insert(rt, r).is_some() {
            return full("missing_or_duplicate_runtime_id");
        }
    }
    let mut curr_by_rt: BTreeMap<&[i32], &SnapshotRefRecord> = BTreeMap::new();
    for r in &curr.refs {
        let Some(rt) = r.runtime_id.as_deref().filter(|v| !v.is_empty()) else {
            return full("missing_or_duplicate_runtime_id");
        };
        if curr_by_rt.insert(rt, r).is_some() {
            return full("missing_or_duplicate_runtime_id");
        }
    }

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged_count = 0usize;
    let mut ref_order_shifted = false;

    for c in &curr.refs {
        let rt = c.runtime_id.as_deref().unwrap();
        match prev_by_rt.get(rt) {
            None => added.push(SnapshotAddedItem {
                ref_id: c.ref_id.clone(),
                role: c.role.clone(),
                name: c.name.clone(),
                automation_id: c.automation_id.clone(),
                bounds_px: c.bounds_px,
                is_enabled: c.is_enabled,
                focused: c.focused,
                toggle_state: c.toggle_state.clone(),
                is_selected: c.is_selected,
            }),
            Some(p) => {
                let mut fields: Vec<&'static str> = Vec::new();
                if p.role != c.role { fields.push("role"); }
                if p.name != c.name { fields.push("name"); }
                if p.automation_id != c.automation_id { fields.push("automation_id"); }
                if p.bounds_px != c.bounds_px { fields.push("bounds_px"); }
                if p.is_enabled != c.is_enabled { fields.push("is_enabled"); }
                if p.focused != c.focused { fields.push("focused"); }
                if p.toggle_state != c.toggle_state { fields.push("toggle_state"); }
                if p.is_selected != c.is_selected { fields.push("is_selected"); }
                if p.value_sha256 != c.value_sha256 { fields.push("value"); }
                if !fields.is_empty() {
                    changed.push(SnapshotChangedItem {
                        ref_id: c.ref_id.clone(),
                        previous_ref: p.ref_id.clone(),
                        changed_fields: fields,
                        role: c.role.clone(),
                        name: c.name.clone(),
                        automation_id: c.automation_id.clone(),
                        bounds_px: c.bounds_px,
                        is_enabled: c.is_enabled,
                        focused: c.focused,
                        toggle_state: c.toggle_state.clone(),
                        is_selected: c.is_selected,
                    });
                } else {
                    if p.ref_id != c.ref_id {
                        ref_order_shifted = true;
                    }
                    unchanged_count += 1;
                }
            }
        }
    }

    let mut removed = Vec::new();
    for p in &prev.refs {
        let rt = p.runtime_id.as_deref().unwrap();
        if !curr_by_rt.contains_key(rt) {
            removed.push(SnapshotRemovedItem {
                previous_ref: p.ref_id.clone(),
                role: p.role.clone(),
                name: p.name.clone(),
                automation_id: p.automation_id.clone(),
                bounds_px: p.bounds_px,
            });
        }
    }

    if added.is_empty() && removed.is_empty() && changed.is_empty() {
        if ref_order_shifted {
            return full("ref_order_changed");
        }
        return SnapshotDiffOutcome {
            mode: "unchanged",
            fallback_reason: None,
            unchanged_count,
            delta: None,
        };
    }

    let total_delta_items = added.len() + removed.len() + changed.len();
    let curr_len = curr.refs.len();
    if (curr_len >= 4 && (added.len() + changed.len()) * 100 >= curr_len * 75)
        || (curr_len > 0 && total_delta_items > curr_len)
    {
        return full("excessive_delta");
    }

    SnapshotDiffOutcome {
        mode: "delta",
        fallback_reason: None,
        unchanged_count,
        delta: Some(SnapshotDeltaPayload { added, removed, changed }),
    }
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

/// Minimal Win32 `VARIANT` layout (24 bytes on 64-bit Windows, 16 bytes on 32-bit Windows)
/// for reading cached `SAFEARRAY` of `i32` (`VT_ARRAY | VT_I4` = `0x2003`).
#[cfg(windows)]
#[repr(C)]
pub struct VariantRaw {
    pub vt: u16,
    pub w_reserved1: u16,
    pub w_reserved2: u16,
    pub w_reserved3: u16,
    pub data0: *mut std::ffi::c_void,
    pub data1: *mut std::ffi::c_void,
}

#[cfg(windows)]
const VT_ARRAY_I4: u16 = 0x2000 | 3;

/// Reads a cached UIA runtime ID via `IUIAutomationElement::GetCachedPropertyValueEx` (vtable slot 13)
/// for `UIA_RuntimeIdPropertyId` (30000). Returns `None` if unavailable or not `VT_ARRAY | VT_I4`.
///
/// # Safety
/// `elem_ptr` must be a valid non-null `IUIAutomationElement*` COM pointer with a populated cache.
#[cfg(windows)]
pub unsafe fn read_uia_cached_runtime_id(elem_ptr: *mut std::ffi::c_void) -> Option<Vec<i32>> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct ComObj {
        vtbl: *const *const c_void,
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn VariantInit(pvarg: *mut VariantRaw);
        fn VariantClear(pvarg: *mut VariantRaw) -> i32;
        fn SafeArrayGetLBound(psa: *mut c_void, n_dim: u32, lbound: *mut i32) -> i32;
        fn SafeArrayGetUBound(psa: *mut c_void, n_dim: u32, ubound: *mut i32) -> i32;
        fn SafeArrayAccessData(psa: *mut c_void, ppv_data: *mut *mut c_void) -> i32;
        fn SafeArrayUnaccessData(psa: *mut c_void) -> i32;
    }

    if elem_ptr.is_null() {
        return None;
    }

    let mut var = VariantRaw {
        vt: 0,
        w_reserved1: 0,
        w_reserved2: 0,
        w_reserved3: 0,
        data0: ptr::null_mut(),
        data1: ptr::null_mut(),
    };
    VariantInit(&mut var);

    struct VarGuard(*mut VariantRaw);
    impl Drop for VarGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = VariantClear(self.0);
            }
        }
    }
    let _guard = VarGuard(&mut var as *mut VariantRaw);

    let vtbl = (*(elem_ptr as *const ComObj)).vtbl;
    let get_cached_prop_ex: unsafe extern "system" fn(
        *mut c_void,
        i32,
        i32,
        *mut VariantRaw,
    ) -> i32 = std::mem::transmute(*vtbl.add(crate::VTBL_ELEM_GET_CACHED_PROPERTY_VALUE_EX));
    let hr = get_cached_prop_ex(elem_ptr, crate::UIA_RUNTIME_ID_PROPERTY_ID, 1, &mut var);
    if hr < 0 || var.vt != VT_ARRAY_I4 || var.data0.is_null() {
        return None;
    }

    let psa = var.data0;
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
            owner: SNAPSHOT_OWNER_TAG.to_string(),
            snapshot_id: "snap_test_0001".to_string(),
            created_at_ms: now,
            expires_at_ms: now + 60_000,
            hwnd: 1001,
            pid: 4242,
            process_creation_time_100ns: 134_000_000_000_000_000,
            window_class: "Chrome_WidgetWin_1".to_string(),
            scope_root: Some("Group \"Conversation\"".to_string()),
            filtered: true,
            complete: true,
            truncated: false,
            timed_out: false,
            query_signature: Some(SnapshotQuerySignature::default()),
            refs: vec![SnapshotRefRecord {
                ref_id: "e1".to_string(),
                role: "Edit".to_string(),
                name: Some("Ask ChatGPT".to_string()),
                automation_id: Some("composer".to_string()),
                runtime_id: Some(vec![42, 1001, 7]),
                bounds_px: [10, 20, 300, 40],
                is_enabled: true,
                focused: false,
                toggle_state: None,
                is_selected: None,
                value_sha256: None,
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

    #[test]
    fn prune_preserves_unrelated_malformed_and_non_owned_files() {
        let dir = env::temp_dir().join(format!("smh_snap_prune_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let unrelated = dir.join("config.json");
        let malformed_snap = dir.join("snap_malformed_1234.json");
        let non_owned_snap = dir.join("snap_otherapp_1234.json");
        let subdir = dir.join("snap_subdir_1234.json");
        fs::write(&unrelated, r#"{"keep":true}"#).unwrap();
        fs::write(&malformed_snap, "{not valid json").unwrap();
        fs::write(
            &non_owned_snap,
            r#"{"version":1,"owner":"other-tool","snapshot_id":"snap_otherapp_1234","created_at_ms":1,"expires_at_ms":2,"hwnd":1,"pid":1,"process_creation_time_100ns":0,"filtered":false,"refs":[]}"#,
        )
        .unwrap();
        fs::create_dir_all(&subdir).unwrap();

        let expired = UiSnapshot {
            version: SNAPSHOT_SCHEMA_VERSION,
            owner: SNAPSHOT_OWNER_TAG.to_string(),
            snapshot_id: "snap_owned_expired_1".to_string(),
            created_at_ms: 100,
            expires_at_ms: 500,
            hwnd: 1,
            pid: 1,
            process_creation_time_100ns: 0,
            window_class: "Test".to_string(),
            scope_root: None,
            filtered: false,
            complete: true,
            truncated: false,
            timed_out: false,
            query_signature: None,
            refs: vec![],
        };
        let live = UiSnapshot {
            snapshot_id: "snap_owned_live_2".to_string(),
            created_at_ms: 600,
            expires_at_ms: 5_000,
            ..expired.clone()
        };
        fs::write(dir.join("snap_owned_expired_1.json"), serde_json::to_vec(&expired).unwrap()).unwrap();
        fs::write(dir.join("snap_owned_live_2.json"), serde_json::to_vec(&live).unwrap()).unwrap();

        prune_snapshots(&dir, 1_000, 1);

        assert!(unrelated.exists(), "unrelated .json must be preserved");
        assert!(malformed_snap.exists(), "malformed snap_*.json must be preserved");
        assert!(non_owned_snap.exists(), "non-owned snap_*.json must be preserved");
        assert!(subdir.is_dir(), "directory named snap_*.json must be preserved");
        assert!(!dir.join("snap_owned_expired_1.json").exists(), "expired owned snapshot must be pruned");
        assert!(dir.join("snap_owned_live_2.json").exists(), "live owned snapshot must remain");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_snapshot_diff_handles_unchanged_delta_and_fallbacks() {
        let mk_rec = |id: &str, rt: Vec<i32>, name: &str, val_hash: Option<&str>| SnapshotRefRecord {
            ref_id: id.to_string(),
            role: "Button".to_string(),
            name: Some(name.to_string()),
            automation_id: None,
            runtime_id: Some(rt),
            bounds_px: [0, 0, 50, 30],
            is_enabled: true,
            focused: false,
            toggle_state: None,
            is_selected: None,
            value_sha256: val_hash.map(|v| v.to_string()),
        };
        let sig = SnapshotQuerySignature {
            interactive_only: true,
            roles: vec!["button".into()],
            max_nodes: 20,
            ..Default::default()
        };
        let base = UiSnapshot {
            version: SNAPSHOT_SCHEMA_VERSION,
            owner: SNAPSHOT_OWNER_TAG.to_string(),
            snapshot_id: "snap_diff_base_1".into(),
            created_at_ms: 1000,
            expires_at_ms: 5000,
            hwnd: 10,
            pid: 20,
            process_creation_time_100ns: 99,
            window_class: "Win".into(),
            scope_root: None,
            filtered: true,
            complete: true,
            truncated: false,
            timed_out: false,
            query_signature: Some(sig.clone()),
            refs: vec![
                mk_rec("e1", vec![42, 1], "One", None),
                mk_rec("e2", vec![42, 2], "Two", None),
                mk_rec("e3", vec![42, 3], "Three", None),
                mk_rec("e4", vec![42, 4], "Four", None),
            ],
        };

        let same = UiSnapshot { snapshot_id: "snap_diff_same_2".into(), ..base.clone() };
        let d_same = compute_snapshot_diff(&base, &same);
        assert_eq!(d_same.mode, "unchanged");
        assert_eq!(d_same.unchanged_count, 4);

        let mut changed_snap = UiSnapshot { snapshot_id: "snap_diff_delta_3".into(), ..base.clone() };
        changed_snap.refs = vec![
            mk_rec("e1", vec![42, 1], "One", None),
            mk_rec("e2", vec![42, 2], "Two", Some("abc123")),
            mk_rec("e3", vec![42, 3], "Three", None),
            mk_rec("e4", vec![42, 5], "Five", None),
        ];
        let d_delta = compute_snapshot_diff(&base, &changed_snap);
        assert_eq!(d_delta.mode, "delta");
        assert_eq!(d_delta.unchanged_count, 2);
        let payload = d_delta.delta.unwrap();
        assert_eq!(payload.added.len(), 1);
        assert_eq!(payload.added[0].ref_id, "e4");
        assert_eq!(payload.removed.len(), 1);
        assert_eq!(payload.removed[0].previous_ref, "e4");
        assert_eq!(payload.changed.len(), 1);
        assert_eq!(payload.changed[0].changed_fields, vec!["value"]);

        let mut trunc = changed_snap.clone();
        trunc.complete = false;
        trunc.truncated = true;
        assert_eq!(compute_snapshot_diff(&base, &trunc).fallback_reason, Some("incomplete_or_truncated_read"));

        let mut no_rt = base.clone();
        no_rt.refs[0].runtime_id = None;
        assert_eq!(compute_snapshot_diff(&base, &no_rt).fallback_reason, Some("missing_or_duplicate_runtime_id"));

        let mut diff_q = base.clone();
        diff_q.query_signature = Some(SnapshotQuerySignature { max_nodes: 99, ..sig });
        assert_eq!(compute_snapshot_diff(&base, &diff_q).fallback_reason, Some("incompatible_query_parameters"));

        let mut big = base.clone();
        big.refs = vec![
            mk_rec("e1", vec![42, 10], "A", None),
            mk_rec("e2", vec![42, 11], "B", None),
            mk_rec("e3", vec![42, 12], "C", None),
            mk_rec("e4", vec![42, 13], "D", None),
        ];
        assert_eq!(compute_snapshot_diff(&base, &big).fallback_reason, Some("excessive_delta"));
    }
}
