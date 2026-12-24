use super::{
    adapters::{
        resolve_adapter, SessionRouteOutcome, SessionRouteRequest, WakeupRequest, WakeupResult,
    },
    audit,
    metrics::{self, now_secs},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_sessions(
            smh_session_id TEXT PRIMARY KEY NOT NULL,
            agent_id TEXT NOT NULL,
            adapter_kind TEXT NOT NULL,
            external_session_id TEXT,
            binding_status TEXT NOT NULL,
            continuation_status TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );",
    )
    .map_err(io::Error::other)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSession {
    pub smh_session_id: String,
    pub agent_id: String,
    pub adapter_kind: String,
    pub external_session_id: Option<String>,
    pub binding_status: String,
    pub continuation_status: String,
    pub metadata: Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub session: AgentSession,
    pub outcome: SessionRouteOutcome,
    pub message_preserved: bool,
}

pub fn valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn random_session_id() -> io::Result<String> {
    let mut buf = [0u8; 12];
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("rng failed"))?;
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("sess_{hex}"))
}

pub fn create_session_in_db(
    db: &Connection,
    agent_id: &str,
    adapter_kind: &str,
    requested_session_id: Option<&str>,
    external_session_id: Option<&str>,
    metadata: Value,
) -> io::Result<AgentSession> {
    if !super::agents::valid_agent_id(agent_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent_id",
        ));
    }
    let Some(adapter) = resolve_adapter(adapter_kind) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown adapter_kind: {adapter_kind}"),
        ));
    };
    let smh_session_id = match requested_session_id {
        Some(s) if valid_session_id(s) => s.to_string(),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid smh_session_id",
            ))
        }
        None => random_session_id()?,
    };
    let now = now_secs();
    let binding_status = if external_session_id.is_some() {
        "bound"
    } else {
        "unbound"
    };
    let continuation_status = if adapter.capabilities().session_continuation {
        "idle"
    } else {
        "unsupported"
    };
    let meta_str = serde_json::to_string(&metadata).unwrap_or_else(|_| "{}".into());
    db.execute(
        "INSERT INTO agent_sessions(smh_session_id, agent_id, adapter_kind, external_session_id, binding_status, continuation_status, metadata_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
        params![
            smh_session_id,
            agent_id,
            adapter_kind,
            external_session_id,
            binding_status,
            continuation_status,
            meta_str,
            now
        ],
    )
    .map_err(io::Error::other)?;
    audit::record_in_db(
        db,
        agent_id,
        "session_create",
        &smh_session_id,
        "ok",
        &format!("adapter={adapter_kind} binding={binding_status}"),
    );
    metrics::log_event(
        "info",
        "session_create",
        Some(agent_id),
        None,
        None,
        None,
        &format!("smh_session_id={smh_session_id} adapter={adapter_kind}"),
    );
    get_session_in_db(db, &smh_session_id)?
        .ok_or_else(|| io::Error::other("failed to read created session"))
}

pub fn get_session_in_db(
    db: &Connection,
    smh_session_id: &str,
) -> io::Result<Option<AgentSession>> {
    db.query_row(
        "SELECT smh_session_id, agent_id, adapter_kind, external_session_id, binding_status, continuation_status, metadata_json, created_at, updated_at
         FROM agent_sessions WHERE smh_session_id = ?1",
        [smh_session_id],
        |r| {
            let meta_raw: String = r.get(6)?;
            Ok(AgentSession {
                smh_session_id: r.get(0)?,
                agent_id: r.get(1)?,
                adapter_kind: r.get(2)?,
                external_session_id: r.get(3)?,
                binding_status: r.get(4)?,
                continuation_status: r.get(5)?,
                metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Object(Default::default())),
                created_at: r.get(7)?,
                updated_at: r.get(8)?,
            })
        },
    )
    .optional()
    .map_err(io::Error::other)
}

pub fn list_sessions_in_db(
    db: &Connection,
    agent_filter: Option<&str>,
) -> io::Result<Vec<AgentSession>> {
    let sql = if agent_filter.is_some() {
        "SELECT smh_session_id, agent_id, adapter_kind, external_session_id, binding_status, continuation_status, metadata_json, created_at, updated_at
         FROM agent_sessions WHERE agent_id = ?1 ORDER BY updated_at DESC"
    } else {
        "SELECT smh_session_id, agent_id, adapter_kind, external_session_id, binding_status, continuation_status, metadata_json, created_at, updated_at
         FROM agent_sessions ORDER BY updated_at DESC"
    };
    let mut stmt = db.prepare(sql).map_err(io::Error::other)?;
    let map_row = |r: &rusqlite::Row| {
        let meta_raw: String = r.get(6)?;
        Ok(AgentSession {
            smh_session_id: r.get(0)?,
            agent_id: r.get(1)?,
            adapter_kind: r.get(2)?,
            external_session_id: r.get(3)?,
            binding_status: r.get(4)?,
            continuation_status: r.get(5)?,
            metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Object(Default::default())),
            created_at: r.get(7)?,
            updated_at: r.get(8)?,
        })
    };
    let rows = if let Some(a) = agent_filter {
        stmt.query_map([a], map_row).map_err(io::Error::other)?
    } else {
        stmt.query_map([], map_row).map_err(io::Error::other)?
    };
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(io::Error::other)?);
    }
    Ok(out)
}

/// Route a message/turn to an existing SMH session.
/// Never silently treats a new external conversation as continuation of an existing session.
pub fn route_session_in_db(
    db: &Connection,
    smh_session_id: &str,
    expected_agent_id: &str,
    observed_external_id: Option<&str>,
    message_id: Option<&str>,
) -> io::Result<RouteDecision> {
    let Some(mut session) = get_session_in_db(db, smh_session_id)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown smh_session_id: {smh_session_id}"),
        ));
    };
    if session.agent_id != expected_agent_id {
        metrics::record_in_db(
            db,
            "session_continuity_failure",
            0,
            Some(expected_agent_id),
            None,
            message_id,
            None,
            "agent_mismatch",
        );
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "session {smh_session_id} belongs to {}, not {expected_agent_id}",
                session.agent_id
            ),
        ));
    }
    let Some(adapter) = resolve_adapter(&session.adapter_kind) else {
        return Err(io::Error::other(format!(
            "missing adapter {}",
            session.adapter_kind
        )));
    };
    let outcome = adapter.route_session(&SessionRouteRequest {
        agent_id: session.agent_id.clone(),
        smh_session_id: session.smh_session_id.clone(),
        expected_external_id: session.external_session_id.clone(),
        observed_external_id: observed_external_id.map(str::to_string),
        message_id: message_id.map(str::to_string),
    });
    let now = now_secs();
    let (new_ext, new_binding, new_cont, preserved) = match &outcome {
        SessionRouteOutcome::Continued {
            external_session_id,
        } => (
            Some(external_session_id.clone()),
            "bound".to_string(),
            "resumed".to_string(),
            false,
        ),
        SessionRouteOutcome::UnsupportedContinuation { reason, .. } => {
            metrics::record_in_db(
                db,
                "session_continuity_failure",
                0,
                Some(&session.agent_id),
                None,
                message_id,
                None,
                reason,
            );
            audit::record_in_db(
                db,
                &session.agent_id,
                "session_route",
                &session.smh_session_id,
                "unsupported_continuation",
                reason,
            );
            (
                session.external_session_id.clone(),
                "unsupported_continuation".to_string(),
                "unsupported".to_string(),
                true,
            )
        }
        SessionRouteOutcome::Unavailable { reason } => {
            metrics::record_in_db(
                db,
                "session_continuity_failure",
                0,
                Some(&session.agent_id),
                None,
                message_id,
                None,
                reason,
            );
            (
                session.external_session_id.clone(),
                session.binding_status.clone(),
                "unavailable".to_string(),
                true,
            )
        }
        SessionRouteOutcome::BindingMismatch {
            expected,
            actual,
            reason,
        } => {
            metrics::record_in_db(
                db,
                "session_continuity_failure",
                0,
                Some(&session.agent_id),
                None,
                message_id,
                None,
                &format!("expected={expected} actual={actual}"),
            );
            audit::record_in_db(
                db,
                &session.agent_id,
                "session_route",
                &session.smh_session_id,
                "binding_mismatch",
                reason,
            );
            (
                session.external_session_id.clone(),
                "verification_failed".to_string(),
                "diverged".to_string(),
                true,
            )
        }
    };
    db.execute(
        "UPDATE agent_sessions SET external_session_id = ?1, binding_status = ?2, continuation_status = ?3, updated_at = ?4
         WHERE smh_session_id = ?5",
        params![new_ext, new_binding, new_cont, now, session.smh_session_id],
    )
    .map_err(io::Error::other)?;
    session.external_session_id = new_ext;
    session.binding_status = new_binding;
    session.continuation_status = new_cont;
    session.updated_at = now;
    Ok(RouteDecision {
        session,
        outcome,
        message_preserved: preserved,
    })
}

/// Separate wake-up trigger (distinct from session continuation).
pub fn wake_up_in_db(
    db: &Connection,
    agent_id: &str,
    adapter_kind: &str,
    message_id: &str,
    correlation_id: &str,
    reason: &str,
    target_ref: Option<&str>,
) -> io::Result<WakeupResult> {
    let Some(adapter) = resolve_adapter(adapter_kind) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown adapter_kind: {adapter_kind}"),
        ));
    };
    let res = adapter.wake_up(&WakeupRequest {
        agent_id: agent_id.to_string(),
        message_id: message_id.to_string(),
        correlation_id: correlation_id.to_string(),
        reason: reason.to_string(),
        target_ref: target_ref.map(str::to_string),
    });
    let outcome_str = match &res {
        WakeupResult::Triggered { .. } => "triggered",
        WakeupResult::Unsupported { .. } => "unsupported",
        WakeupResult::Unavailable { .. } => "unavailable",
    };
    audit::record_in_db(
        db,
        agent_id,
        "agent_wakeup",
        message_id,
        outcome_str,
        reason,
    );
    metrics::log_event(
        "info",
        "agent_wakeup",
        Some(agent_id),
        None,
        Some(message_id),
        Some(correlation_id),
        outcome_str,
    );
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unsupported_continuation_and_binding_mismatch() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        init(&db).unwrap();

        let gh = create_session_in_db(
            &db,
            "chatgpt-gh",
            "github_events",
            Some("sess-gh-1"),
            Some("conv-original"),
            Value::Object(Default::default()),
        )
        .unwrap();
        let dec = route_session_in_db(
            &db,
            &gh.smh_session_id,
            "chatgpt-gh",
            Some("conv-new"),
            Some("msg-1"),
        )
        .unwrap();
        assert!(dec.message_preserved);
        assert_eq!(dec.session.continuation_status, "unsupported");
        assert!(matches!(
            dec.outcome,
            SessionRouteOutcome::UnsupportedContinuation { .. }
        ));

        let cli = create_session_in_db(
            &db,
            "codex-local",
            "codex_cli",
            Some("sess-cli-1"),
            Some("ext-abc"),
            Value::Object(Default::default()),
        )
        .unwrap();
        let ok = route_session_in_db(
            &db,
            &cli.smh_session_id,
            "codex-local",
            Some("ext-abc"),
            None,
        )
        .unwrap();
        assert!(!ok.message_preserved);
        assert!(matches!(ok.outcome, SessionRouteOutcome::Continued { .. }));

        let bad = route_session_in_db(
            &db,
            &cli.smh_session_id,
            "codex-local",
            Some("ext-wrong"),
            None,
        )
        .unwrap();
        assert!(bad.message_preserved);
        assert_eq!(bad.session.binding_status, "verification_failed");
        assert!(matches!(
            bad.outcome,
            SessionRouteOutcome::BindingMismatch { .. }
        ));
    }
}
