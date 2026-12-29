use super::DB;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_AUDIT_ROWS: i64 = 200;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: String,
}

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL
        )",
    )
    .map_err(io::Error::other)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn record_in(
    db: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail: &str,
) -> io::Result<()> {
    db.execute(
        "INSERT INTO audit_log(ts, actor, action, target, outcome, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            now_unix(),
            truncate(actor, 64),
            truncate(action, 64),
            truncate(target, 64),
            truncate(outcome, 32),
            truncate(detail, 256),
        ],
    )
    .map_err(io::Error::other)?;
    db.execute(
        "DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT ?1)",
        params![MAX_AUDIT_ROWS],
    )
    .map_err(io::Error::other)?;
    Ok(())
}

/// Best-effort audit record using an already-locked `Connection`.
pub fn record_in_db(
    db: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail: &str,
) {
    let _ = record_in(db, actor, action, target, outcome, detail);
}

/// Strict audit record returning any database error (for transactional callers).
pub fn record_in_db_strict(
    db: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail: &str,
) -> io::Result<()> {
    record_in(db, actor, action, target, outcome, detail)
}

/// Recent audit entries using an already-locked `Connection`.
pub fn list_recent_in_db(db: &Connection, limit: usize) -> Vec<AuditEntry> {
    recent_in(db, limit).unwrap_or_default()
}

/// Best-effort audit record. Caller MUST NOT hold the `DB` mutex.
pub fn record(actor: &str, action: &str, target: &str, outcome: &str, detail: &str) {
    let Some(lock) = DB.get() else {
        return;
    };
    if let Ok(db) = lock.lock() {
        let _ = record_in(&db, actor, action, target, outcome, detail);
    }
}

fn recent_in(db: &Connection, limit: usize) -> io::Result<Vec<AuditEntry>> {
    let cap = (limit.min(MAX_AUDIT_ROWS as usize)) as i64;
    let mut stmt = db
        .prepare(
            "SELECT id, ts, actor, action, target, outcome, detail FROM audit_log ORDER BY id DESC LIMIT ?1",
        )
        .map_err(io::Error::other)?;
    let mut out = Vec::new();
    for row in stmt
        .query_map(params![cap], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                ts: r.get(1)?,
                actor: r.get(2)?,
                action: r.get(3)?,
                target: r.get(4)?,
                outcome: r.get(5)?,
                detail: r.get(6)?,
            })
        })
        .map_err(io::Error::other)?
    {
        out.push(row.map_err(io::Error::other)?);
    }
    Ok(out)
}

pub fn recent(limit: usize) -> io::Result<Vec<AuditEntry>> {
    let Some(lock) = DB.get() else {
        return Ok(Vec::new());
    };
    let db = lock.lock().unwrap();
    recent_in(&db, limit)
}

pub fn recent_json(limit: usize) -> String {
    let entries = recent(limit).unwrap_or_default();
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn html_rows(limit: usize) -> String {
    let entries = recent(limit).unwrap_or_default();
    if entries.is_empty() {
        return "<tr><td colspan=5>No audit events recorded yet.</td></tr>".into();
    }
    let mut out = String::new();
    for e in entries {
        let actor = escape_html(&e.actor);
        let action = escape_html(&e.action);
        let target = escape_html(&e.target);
        let outcome = escape_html(&e.outcome);
        let detail = escape_html(&e.detail);
        out.push_str(&format!(
            "<tr><td>{actor}</td><td><code>{action}</code></td><td>{target}</td><td><span>{outcome}</span></td><td>{detail}</td></tr>"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_records_and_prunes() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        for i in 0..205 {
            record_in(&db, "bot-1", "list_files", "dev-a", "ok", &format!("n={i}")).unwrap();
        }
        let rows = recent_in(&db, 250).unwrap();
        assert_eq!(rows.len(), MAX_AUDIT_ROWS as usize);
        assert_eq!(rows[0].detail, "n=204");
        assert_eq!(rows.last().unwrap().detail, "n=5");
    }
}
