use super::{
    adapters::{
        resolve_adapter, BindingState, ContinuationEvidence, SessionRouteOutcome,
        SessionRouteRequest, WakeupRequest, WakeupResult,
    },
    audit,
    metrics::{self, now_secs},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;

pub fn init(db: &Connection) -> io::Result<()> {
    let tx = db.unchecked_transaction().map_err(io::Error::other)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_sessions(
            smh_session_id TEXT PRIMARY KEY NOT NULL,
            agent_id TEXT NOT NULL,
            adapter_kind TEXT NOT NULL,
            mcp_transport_session_id TEXT,
            event_subscription_id TEXT,
            provider_thread_id TEXT,
            binding_status TEXT NOT NULL,
            continuation_status TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );",
    )
    .map_err(io::Error::other)?;
    // Non-destructive migration for pre-existing databases that used external_session_id.
    let cols = super::mcp::table_columns(&tx, "agent_sessions")?;
    if !cols.iter().any(|c| c == "mcp_transport_session_id") {
        tx.execute(
            "ALTER TABLE agent_sessions ADD COLUMN mcp_transport_session_id TEXT",
            [],
        )
        .map_err(io::Error::other)?;
    }
    if !cols.iter().any(|c| c == "event_subscription_id") {
        tx.execute(
            "ALTER TABLE agent_sessions ADD COLUMN event_subscription_id TEXT",
            [],
        )
        .map_err(io::Error::other)?;
    }
    if !cols.iter().any(|c| c == "provider_thread_id") {
        tx.execute(
            "ALTER TABLE agent_sessions ADD COLUMN provider_thread_id TEXT",
            [],
        )
        .map_err(io::Error::other)?;
        if cols.iter().any(|c| c == "external_session_id") {
            tx.execute(
                "UPDATE agent_sessions SET provider_thread_id = external_session_id WHERE provider_thread_id IS NULL",
                [],
            )
            .map_err(io::Error::other)?;
        }
    }
    tx.commit().map_err(io::Error::other)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSession {
    pub smh_session_id: String,
    pub agent_id: String,
    pub adapter_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_transport_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_thread_id: Option<String>,
    pub binding_status: String,
    pub continuation_status: String,
    pub metadata: Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionInput {
    pub agent_id: String,
    pub adapter_kind: String,
    #[serde(default)]
    pub smh_session_id: Option<String>,
    #[serde(default)]
    pub mcp_transport_session_id: Option<String>,
    #[serde(default)]
    pub event_subscription_id: Option<String>,
    #[serde(default, alias = "external_session_id")]
    pub provider_thread_id: Option<String>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteSessionInput {
    pub smh_session_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub mcp_transport_session_id: Option<String>,
    #[serde(default)]
    pub event_subscription_id: Option<String>,
    #[serde(default, alias = "observed_external_id")]
    pub observed_provider_thread_id: Option<String>,
    #[serde(default)]
    pub evidence: Option<ContinuationEvidence>,
    #[serde(default)]
    pub message_id: Option<String>,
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
    input: CreateSessionInput,
) -> io::Result<AgentSession> {
    if !super::agents::valid_agent_id(&input.agent_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent_id",
        ));
    }
    let Some(adapter) = resolve_adapter(&input.adapter_kind) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown adapter_kind: {}", input.adapter_kind),
        ));
    };
    let smh_session_id = match input.smh_session_id.as_deref() {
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
    // A caller-supplied provider_thread_id is ONLY "claimed" until verified by provider evidence.
    let binding_status = if input.provider_thread_id.is_some() {
        BindingState::Claimed.as_str()
    } else {
        BindingState::Unverified.as_str()
    };
    let continuation_status = if adapter.capabilities().session_continuation {
        "idle"
    } else {
        "unverified"
    };
    let meta = if input.metadata.is_null() {
        Value::Object(Default::default())
    } else {
        input.metadata
    };
    let meta_str = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into());
    db.execute(
        "INSERT INTO agent_sessions(
            smh_session_id, agent_id, adapter_kind,
            mcp_transport_session_id, event_subscription_id, provider_thread_id,
            binding_status, continuation_status, metadata_json, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
        params![
            smh_session_id,
            input.agent_id,
            input.adapter_kind,
            input.mcp_transport_session_id,
            input.event_subscription_id,
            input.provider_thread_id,
            binding_status,
            continuation_status,
            meta_str,
            now
        ],
    )
    .map_err(io::Error::other)?;
    audit::record_in_db(
        db,
        &input.agent_id,
        "session_create",
        &smh_session_id,
        "ok",
        &format!("adapter={} binding={}", input.adapter_kind, binding_status),
    );
    metrics::log_event(
        "info",
        "session_create",
        Some(&input.agent_id),
        None,
        None,
        None,
        &format!(
            "smh_session_id={} adapter={} binding={}",
            smh_session_id, input.adapter_kind, binding_status
        ),
    );
    get_session_in_db(db, &smh_session_id)?
        .ok_or_else(|| io::Error::other("failed to read created session"))
}

fn map_session_row(r: &rusqlite::Row) -> rusqlite::Result<AgentSession> {
    let meta_raw: String = r.get(8)?;
    Ok(AgentSession {
        smh_session_id: r.get(0)?,
        agent_id: r.get(1)?,
        adapter_kind: r.get(2)?,
        mcp_transport_session_id: r.get(3)?,
        event_subscription_id: r.get(4)?,
        provider_thread_id: r.get(5)?,
        binding_status: r.get(6)?,
        continuation_status: r.get(7)?,
        metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Object(Default::default())),
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

pub fn get_session_in_db(
    db: &Connection,
    smh_session_id: &str,
) -> io::Result<Option<AgentSession>> {
    db.query_row(
        "SELECT smh_session_id, agent_id, adapter_kind,
                mcp_transport_session_id, event_subscription_id, provider_thread_id,
                binding_status, continuation_status, metadata_json, created_at, updated_at
         FROM agent_sessions WHERE smh_session_id = ?1",
        [smh_session_id],
        map_session_row,
    )
    .optional()
    .map_err(io::Error::other)
}

pub fn list_sessions_in_db(
    db: &Connection,
    agent_filter: Option<&str>,
) -> io::Result<Vec<AgentSession>> {
    let sql = if agent_filter.is_some() {
        "SELECT smh_session_id, agent_id, adapter_kind,
                mcp_transport_session_id, event_subscription_id, provider_thread_id,
                binding_status, continuation_status, metadata_json, created_at, updated_at
         FROM agent_sessions WHERE agent_id = ?1 ORDER BY updated_at DESC"
    } else {
        "SELECT smh_session_id, agent_id, adapter_kind,
                mcp_transport_session_id, event_subscription_id, provider_thread_id,
                binding_status, continuation_status, metadata_json, created_at, updated_at
         FROM agent_sessions ORDER BY updated_at DESC"
    };
    let mut stmt = db.prepare(sql).map_err(io::Error::other)?;
    let rows = if let Some(a) = agent_filter {
        stmt.query_map([a], map_session_row)
            .map_err(io::Error::other)?
    } else {
        stmt.query_map([], map_session_row)
            .map_err(io::Error::other)?
    };
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(io::Error::other)?);
    }
    Ok(out)
}

/// Route a message/turn to an existing SMH session.
/// Never treats MCP-Session-Id or a bare expected ID as verified provider conversation continuation.
pub fn route_session_in_db(db: &Connection, input: RouteSessionInput) -> io::Result<RouteDecision> {
    let Some(mut session) = get_session_in_db(db, &input.smh_session_id)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown smh_session_id: {}", input.smh_session_id),
        ));
    };
    if session.agent_id != input.agent_id {
        metrics::record_in_db(
            db,
            "session_continuity_failure",
            0,
            Some(&input.agent_id),
            None,
            input.message_id.as_deref(),
            None,
            "agent_mismatch",
        );
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "session {} belongs to {}, not {}",
                input.smh_session_id, session.agent_id, input.agent_id
            ),
        ));
    }
    let Some(adapter) = resolve_adapter(&session.adapter_kind) else {
        return Err(io::Error::other(format!(
            "missing adapter {}",
            session.adapter_kind
        )));
    };
    let effective_mcp_sid = input
        .mcp_transport_session_id
        .clone()
        .or_else(|| session.mcp_transport_session_id.clone());
    let effective_sub_id = input
        .event_subscription_id
        .clone()
        .or_else(|| session.event_subscription_id.clone());

    let outcome = adapter.route_session(&SessionRouteRequest {
        agent_id: session.agent_id.clone(),
        smh_session_id: session.smh_session_id.clone(),
        mcp_transport_session_id: effective_mcp_sid.clone(),
        event_subscription_id: effective_sub_id.clone(),
        expected_provider_thread_id: session.provider_thread_id.clone(),
        observed_provider_thread_id: input.observed_provider_thread_id.clone(),
        evidence: input.evidence.clone(),
        message_id: input.message_id.clone(),
    });

    let now = now_secs();
    let (new_thread, new_binding, new_cont, preserved) = match &outcome {
        SessionRouteOutcome::Continued {
            provider_thread_id,
            binding_state,
            ..
        } => (
            Some(provider_thread_id.clone()),
            binding_state.as_str().to_string(),
            "verified_continued".to_string(),
            false,
        ),
        SessionRouteOutcome::UnverifiedContinuation {
            binding_state,
            reason,
            observed_provider_thread_id,
            ..
        } => {
            metrics::record_in_db(
                db,
                "session_continuity_failure",
                0,
                Some(&session.agent_id),
                None,
                input.message_id.as_deref(),
                None,
                reason,
            );
            audit::record_in_db(
                db,
                &session.agent_id,
                "session_route",
                &session.smh_session_id,
                "unverified_continuation",
                reason,
            );
            (
                session
                    .provider_thread_id
                    .clone()
                    .or_else(|| observed_provider_thread_id.clone()),
                binding_state.as_str().to_string(),
                "unverified".to_string(),
                true,
            )
        }
        SessionRouteOutcome::UnsupportedContinuation { reason, .. } => {
            metrics::record_in_db(
                db,
                "session_continuity_failure",
                0,
                Some(&session.agent_id),
                None,
                input.message_id.as_deref(),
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
                session.provider_thread_id.clone(),
                BindingState::Unverified.as_str().to_string(),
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
                input.message_id.as_deref(),
                None,
                reason,
            );
            (
                session.provider_thread_id.clone(),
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
                input.message_id.as_deref(),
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
                session.provider_thread_id.clone(),
                BindingState::Mismatched.as_str().to_string(),
                "diverged".to_string(),
                true,
            )
        }
    };
    db.execute(
        "UPDATE agent_sessions
         SET mcp_transport_session_id = ?1,
             event_subscription_id = ?2,
             provider_thread_id = ?3,
             binding_status = ?4,
             continuation_status = ?5,
             updated_at = ?6
         WHERE smh_session_id = ?7",
        params![
            effective_mcp_sid,
            effective_sub_id,
            new_thread,
            new_binding,
            new_cont,
            now,
            session.smh_session_id
        ],
    )
    .map_err(io::Error::other)?;
    session.mcp_transport_session_id = effective_mcp_sid;
    session.event_subscription_id = effective_sub_id;
    session.provider_thread_id = new_thread;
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
        WakeupResult::LiveTriggered { .. } => "live_triggered",
        WakeupResult::Simulated { .. } => "simulated",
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
    fn distinguishes_claimed_unverified_verified_and_mismatched_bindings() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        init(&db).unwrap();

        // 1. GitHub events -> unsupported continuation
        let gh = create_session_in_db(
            &db,
            CreateSessionInput {
                agent_id: "chatgpt-gh".into(),
                adapter_kind: "github_events".into(),
                smh_session_id: Some("sess-gh-1".into()),
                mcp_transport_session_id: None,
                event_subscription_id: None,
                provider_thread_id: Some("conv-original".into()),
                metadata: Value::Object(Default::default()),
            },
        )
        .unwrap();
        assert_eq!(gh.binding_status, "claimed");
        let dec = route_session_in_db(
            &db,
            RouteSessionInput {
                smh_session_id: gh.smh_session_id.clone(),
                agent_id: "chatgpt-gh".into(),
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: Some("conv-new".into()),
                evidence: None,
                message_id: Some("msg-1".into()),
            },
        )
        .unwrap();
        assert!(dec.message_preserved);
        assert_eq!(dec.session.continuation_status, "unsupported");
        assert!(matches!(
            dec.outcome,
            SessionRouteOutcome::UnsupportedContinuation { .. }
        ));

        // 2. Local CLI: expected ID alone -> claimed/unverified; verified evidence -> verified; wrong ID -> mismatched
        let cli = create_session_in_db(
            &db,
            CreateSessionInput {
                agent_id: "codex-local".into(),
                adapter_kind: "codex_cli".into(),
                smh_session_id: Some("sess-cli-1".into()),
                mcp_transport_session_id: None,
                event_subscription_id: None,
                provider_thread_id: Some("ext-abc".into()),
                metadata: Value::Object(Default::default()),
            },
        )
        .unwrap();
        let no_ev = route_session_in_db(
            &db,
            RouteSessionInput {
                smh_session_id: cli.smh_session_id.clone(),
                agent_id: "codex-local".into(),
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: Some("ext-abc".into()),
                evidence: None,
                message_id: None,
            },
        )
        .unwrap();
        assert!(no_ev.message_preserved);
        assert_eq!(no_ev.session.binding_status, "claimed");

        let ok = route_session_in_db(
            &db,
            RouteSessionInput {
                smh_session_id: cli.smh_session_id.clone(),
                agent_id: "codex-local".into(),
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: Some("ext-abc".into()),
                evidence: Some(ContinuationEvidence {
                    kind: "cli_resume_confirmed".into(),
                    verified: true,
                    detail: None,
                }),
                message_id: None,
            },
        )
        .unwrap();
        assert!(!ok.message_preserved);
        assert_eq!(ok.session.binding_status, "verified");
        assert!(matches!(ok.outcome, SessionRouteOutcome::Continued { .. }));

        let bad = route_session_in_db(
            &db,
            RouteSessionInput {
                smh_session_id: cli.smh_session_id.clone(),
                agent_id: "codex-local".into(),
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: Some("ext-wrong".into()),
                evidence: None,
                message_id: None,
            },
        )
        .unwrap();
        assert!(bad.message_preserved);
        assert_eq!(bad.session.binding_status, "mismatched");
        assert!(matches!(
            bad.outcome,
            SessionRouteOutcome::BindingMismatch { .. }
        ));
    }

    #[test]
    fn init_migrates_legacy_partial_and_fails_closed_on_ddl_error() {
        // Fresh DB idempotent
        let fresh = Connection::open_in_memory().unwrap();
        init(&fresh).unwrap();
        init(&fresh).unwrap();
        let cols = super::super::mcp::table_columns(&fresh, "agent_sessions").unwrap();
        assert!(cols.iter().any(|c| c == "mcp_transport_session_id"));
        assert!(cols.iter().any(|c| c == "event_subscription_id"));
        assert!(cols.iter().any(|c| c == "provider_thread_id"));

        // Legacy DB with external_session_id backfills provider_thread_id
        let legacy = Connection::open_in_memory().unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE agent_sessions(
                    smh_session_id TEXT PRIMARY KEY NOT NULL,
                    agent_id TEXT NOT NULL,
                    adapter_kind TEXT NOT NULL,
                    external_session_id TEXT,
                    binding_status TEXT NOT NULL,
                    continuation_status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO agent_sessions VALUES ('s1','a1','local_cli','ext-legacy','verified','new','{}',1,1);",
            )
            .unwrap();
        init(&legacy).unwrap();
        let backfilled: Option<String> = legacy
            .query_row(
                "SELECT provider_thread_id FROM agent_sessions WHERE smh_session_id='s1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(backfilled.as_deref(), Some("ext-legacy"));

        // Partial DB keeps newer provider_thread_id value untouched
        let partial = Connection::open_in_memory().unwrap();
        partial
            .execute_batch(
                "CREATE TABLE agent_sessions(
                    smh_session_id TEXT PRIMARY KEY NOT NULL,
                    agent_id TEXT NOT NULL,
                    adapter_kind TEXT NOT NULL,
                    external_session_id TEXT,
                    provider_thread_id TEXT,
                    binding_status TEXT NOT NULL,
                    continuation_status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO agent_sessions VALUES ('s2','a1','local_cli','ext-old','thread-new','verified','new','{}',1,1);",
            )
            .unwrap();
        init(&partial).unwrap();
        let preserved: Option<String> = partial
            .query_row(
                "SELECT provider_thread_id FROM agent_sessions WHERE smh_session_id='s2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(preserved.as_deref(), Some("thread-new"));
        let pcols = super::super::mcp::table_columns(&partial, "agent_sessions").unwrap();
        assert!(pcols.iter().any(|c| c == "mcp_transport_session_id"));
        assert!(pcols.iter().any(|c| c == "event_subscription_id"));

        // Read-only DB fails closed and rolls back without adding columns
        let ro = Connection::open_in_memory().unwrap();
        ro.execute_batch(
            "CREATE TABLE agent_sessions(
                smh_session_id TEXT PRIMARY KEY NOT NULL,
                agent_id TEXT NOT NULL,
                adapter_kind TEXT NOT NULL,
                binding_status TEXT NOT NULL,
                continuation_status TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            PRAGMA query_only = ON;",
        )
        .unwrap();
        assert!(init(&ro).is_err());
        let ro_cols = super::super::mcp::table_columns(&ro, "agent_sessions").unwrap();
        assert!(!ro_cols.iter().any(|c| c == "mcp_transport_session_id"));
    }
}
