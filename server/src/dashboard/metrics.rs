use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::json;
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_METRICS_ROWS: i64 = 5_000;
static ENABLED: AtomicBool = AtomicBool::new(true);

pub fn set_enabled(flag: bool) {
    ENABLED.store(flag, Ordering::Relaxed);
}

pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Emit a structured JSON log line to stderr with correlation metadata (no secrets/payloads).
pub fn log_event(
    level: &str,
    event: &str,
    agent_id: Option<&str>,
    task_id: Option<&str>,
    message_id: Option<&str>,
    correlation_id: Option<&str>,
    detail: &str,
) {
    let line = json!({
        "ts_ms": now_ms(),
        "level": level,
        "event": event,
        "agent_id": agent_id,
        "task_id": task_id,
        "message_id": message_id,
        "correlation_id": correlation_id,
        "detail": detail,
    });
    eprintln!("{line}");
}

pub fn init(db: &Connection) -> io::Result<()> {
    if std::env::var("SMH_METRICS").ok().as_deref() == Some("0") {
        set_enabled(false);
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS metrics_events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            metric TEXT NOT NULL,
            value_ms INTEGER NOT NULL DEFAULT 0,
            agent_id TEXT,
            task_id TEXT,
            message_id TEXT,
            correlation_id TEXT,
            detail TEXT NOT NULL DEFAULT ''
        );",
    )
    .map_err(io::Error::other)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn record_in_db(
    db: &Connection,
    metric: &str,
    value_ms: i64,
    agent_id: Option<&str>,
    task_id: Option<&str>,
    message_id: Option<&str>,
    correlation_id: Option<&str>,
    detail: &str,
) {
    if !is_enabled() {
        return;
    }
    let _ = db.execute(
        "INSERT INTO metrics_events(ts_ms, metric, value_ms, agent_id, task_id, message_id, correlation_id, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            now_ms(),
            metric,
            value_ms,
            agent_id,
            task_id,
            message_id,
            correlation_id,
            detail
        ],
    );
    let _ = db.execute(
        "DELETE FROM metrics_events WHERE id NOT IN (
            SELECT id FROM metrics_events ORDER BY id DESC LIMIT ?1
        )",
        [MAX_METRICS_ROWS],
    );
}

#[derive(Debug, Serialize)]
pub struct LatencySummary {
    pub count: usize,
    pub mean_ms: f64,
    pub p50_ms: i64,
    pub p95_ms: i64,
    pub max_ms: i64,
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub enabled: bool,
    pub message_delivery_latency: LatencySummary,
    pub task_assignment_latency: LatencySummary,
    pub task_completion_time: LatencySummary,
    pub recovery_time: LatencySummary,
    pub failure_count: u64,
    pub completed_count: u64,
    pub failure_rate: f64,
    pub retry_count: u64,
    pub session_continuity_failures: u64,
    pub human_intervention_count: u64,
}

fn summarize_values(mut vals: Vec<i64>) -> LatencySummary {
    if vals.is_empty() {
        return LatencySummary {
            count: 0,
            mean_ms: 0.0,
            p50_ms: 0,
            p95_ms: 0,
            max_ms: 0,
        };
    }
    vals.sort_unstable();
    let count = vals.len();
    let sum: i64 = vals.iter().copied().sum();
    let p50_idx = (count - 1) / 2;
    let p95_idx = ((count - 1) * 95) / 100;
    LatencySummary {
        count,
        mean_ms: (sum as f64) / (count as f64),
        p50_ms: vals[p50_idx],
        p95_ms: vals[p95_idx],
        max_ms: vals[count - 1],
    }
}

fn query_values(db: &Connection, metric: &str) -> Vec<i64> {
    let Ok(mut stmt) = db.prepare("SELECT value_ms FROM metrics_events WHERE metric = ?1") else {
        return Vec::new();
    };
    stmt.query_map([metric], |r| r.get::<_, i64>(0))
        .ok()
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

fn query_count(db: &Connection, metric: &str) -> u64 {
    db.query_row(
        "SELECT COUNT(*) FROM metrics_events WHERE metric = ?1",
        [metric],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
    .max(0) as u64
}

pub fn snapshot_in_db(db: &Connection) -> MetricsSnapshot {
    let failure_count = query_count(db, "failure");
    let completed_count = query_count(db, "task_completed") + query_count(db, "message_completed");
    let denom = failure_count + completed_count;
    let failure_rate = if denom == 0 {
        0.0
    } else {
        (failure_count as f64) / (denom as f64)
    };
    MetricsSnapshot {
        enabled: is_enabled(),
        message_delivery_latency: summarize_values(query_values(db, "message_delivery_latency")),
        task_assignment_latency: summarize_values(query_values(db, "task_assignment_latency")),
        task_completion_time: summarize_values(query_values(db, "task_completion_time")),
        recovery_time: summarize_values(query_values(db, "recovery_time")),
        failure_count,
        completed_count,
        failure_rate,
        retry_count: query_count(db, "retry"),
        session_continuity_failures: query_count(db, "session_continuity_failure"),
        human_intervention_count: query_count(db, "human_intervention"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_summarizes_metrics() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        set_enabled(true);
        record_in_db(
            &db,
            "message_delivery_latency",
            10,
            Some("a1"),
            None,
            Some("m1"),
            None,
            "",
        );
        record_in_db(
            &db,
            "message_delivery_latency",
            30,
            Some("a1"),
            None,
            Some("m2"),
            None,
            "",
        );
        record_in_db(
            &db,
            "message_delivery_latency",
            50,
            Some("a1"),
            None,
            Some("m3"),
            None,
            "",
        );
        record_in_db(
            &db,
            "retry",
            0,
            Some("a1"),
            None,
            Some("m2"),
            None,
            "backoff",
        );
        record_in_db(
            &db,
            "session_continuity_failure",
            0,
            Some("gh"),
            None,
            None,
            None,
            "unsupported",
        );
        record_in_db(&db, "failure", 0, Some("a1"), Some("t1"), None, None, "err");
        record_in_db(
            &db,
            "task_completed",
            0,
            Some("a1"),
            Some("t2"),
            None,
            None,
            "ok",
        );

        let snap = snapshot_in_db(&db);
        assert_eq!(snap.message_delivery_latency.count, 3);
        assert_eq!(snap.message_delivery_latency.p50_ms, 30);
        assert_eq!(snap.message_delivery_latency.max_ms, 50);
        assert_eq!(snap.retry_count, 1);
        assert_eq!(snap.session_continuity_failures, 1);
        assert_eq!(snap.failure_count, 1);
        assert_eq!(snap.completed_count, 1);
        assert!((snap.failure_rate - 0.5).abs() < 1e-6);
    }
}
