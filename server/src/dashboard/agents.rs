use super::{
    adapters::{resolve_adapter, AdapterCapabilities, ContinuationEvidence, SessionRouteOutcome},
    audit, mcp_events,
    metrics::{self, now_ms, now_secs},
    sessions::{self, RouteSessionInput},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io;
use subtle::ConstantTimeEq;

pub const MAX_PAYLOAD_BYTES: usize = 65_536;
pub const DEFAULT_TTL_SECS: i64 = 3_600;
pub const DEFAULT_MAX_RETRIES: i64 = 3;
pub const DEFAULT_RETRY_BACKOFF_SECS: i64 = 5;

pub fn valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn valid_status(s: &str) -> bool {
    matches!(s, "online" | "offline" | "busy" | "unavailable")
}

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS agents(
            agent_id TEXT PRIMARY KEY NOT NULL,
            display_name TEXT NOT NULL,
            adapter_kind TEXT NOT NULL,
            status TEXT NOT NULL,
            capabilities_json TEXT NOT NULL,
            adapter_caps_json TEXT NOT NULL,
            token_hash BLOB NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            last_heartbeat INTEGER NOT NULL,
            registered_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_messages(
            message_id TEXT PRIMARY KEY NOT NULL,
            correlation_id TEXT NOT NULL,
            session_id TEXT,
            task_id TEXT,
            from_agent TEXT NOT NULL,
            to_agent TEXT NOT NULL,
            kind TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            state TEXT NOT NULL,
            result_json TEXT,
            error_text TEXT,
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_retries INTEGER NOT NULL DEFAULT 3,
            retry_backoff_secs INTEGER NOT NULL DEFAULT 5,
            next_retry_at INTEGER,
            expires_at INTEGER NOT NULL,
            accepted_at INTEGER NOT NULL,
            delivered_at INTEGER,
            acknowledged_at INTEGER,
            started_at INTEGER,
            completed_at INTEGER,
            updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_agent_messages_to ON agent_messages(to_agent, state);
        CREATE INDEX IF NOT EXISTS idx_agent_messages_corr ON agent_messages(correlation_id);",
    )
    .map_err(io::Error::other)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub display_name: String,
    pub adapter_kind: String,
    pub status: String,
    pub capabilities: Vec<String>,
    pub adapter_capabilities: AdapterCapabilities,
    pub metadata: Value,
    pub last_heartbeat: i64,
    pub registered_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredAgent {
    pub agent: AgentRecord,
    pub token: String,
}

/// Shared, typed message envelope usable across all SMH adapters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageEnvelope {
    pub message_id: String,
    pub correlation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub from_agent: String,
    pub to_agent: String,
    pub kind: String,
    pub payload: Value,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub attempt_count: i64,
    pub max_retries: i64,
    pub retry_backoff_secs: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_retry_at: Option<i64>,
    pub expires_at: i64,
    pub accepted_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendOutcome {
    pub duplicate: bool,
    pub message: MessageEnvelope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_route: Option<SessionRouteOutcome>,
}

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("rng failed"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn register_agent_in_db(
    db: &Connection,
    agent_id: &str,
    display_name: &str,
    adapter_kind: &str,
    capabilities: Vec<String>,
    metadata: Value,
    initial_status: Option<&str>,
) -> io::Result<RegisteredAgent> {
    if !valid_agent_id(agent_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent_id must be 1-64 ASCII letters, digits, ., _, or -",
        ));
    }
    let Some(adapter) = resolve_adapter(adapter_kind) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown adapter_kind: {adapter_kind}"),
        ));
    };
    let status = initial_status.unwrap_or("online");
    if !valid_status(status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid status: {status}"),
        ));
    }
    let token = format!("smh_ag_{}", random_hex(24)?);
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    let now = now_secs();
    let caps_json = serde_json::to_string(&capabilities).unwrap_or_else(|_| "[]".into());
    let adapter_caps = adapter.capabilities();
    let adapter_caps_json = serde_json::to_string(&adapter_caps).unwrap_or_else(|_| "{}".into());
    let meta_json = serde_json::to_string(&metadata).unwrap_or_else(|_| "{}".into());
    let name = if display_name.trim().is_empty() {
        agent_id
    } else {
        display_name.trim()
    };
    db.execute(
        "INSERT INTO agents(agent_id, display_name, adapter_kind, status, capabilities_json, adapter_caps_json, token_hash, metadata_json, last_heartbeat, registered_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?9)
         ON CONFLICT(agent_id) DO UPDATE SET
           display_name = excluded.display_name,
           adapter_kind = excluded.adapter_kind,
           status = excluded.status,
           capabilities_json = excluded.capabilities_json,
           adapter_caps_json = excluded.adapter_caps_json,
           token_hash = excluded.token_hash,
           metadata_json = excluded.metadata_json,
           last_heartbeat = excluded.last_heartbeat,
           updated_at = excluded.updated_at",
        params![
            agent_id,
            name,
            adapter_kind,
            status,
            caps_json,
            adapter_caps_json,
            hash,
            meta_json,
            now
        ],
    )
    .map_err(io::Error::other)?;
    audit::record_in_db(
        db,
        "admin",
        "agent_register",
        agent_id,
        "ok",
        &format!("adapter={adapter_kind} status={status}"),
    );
    metrics::log_event(
        "info",
        "agent_register",
        Some(agent_id),
        None,
        None,
        None,
        &format!("adapter={adapter_kind} status={status}"),
    );
    let agent = get_agent_in_db(db, agent_id)?
        .ok_or_else(|| io::Error::other("failed to read registered agent"))?;
    Ok(RegisteredAgent { agent, token })
}

pub fn authenticate_agent_in_db(db: &Connection, bearer: &str) -> io::Result<Option<String>> {
    if !bearer.starts_with("smh_ag_") {
        return Ok(None);
    }
    let digest = Sha256::digest(bearer.as_bytes());
    let mut stmt = db
        .prepare("SELECT agent_id, token_hash FROM agents")
        .map_err(io::Error::other)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(io::Error::other)?;
    for row in rows {
        let (agent_id, stored) = row.map_err(io::Error::other)?;
        if stored.len() == digest.len() && bool::from(stored.as_slice().ct_eq(digest.as_slice())) {
            return Ok(Some(agent_id));
        }
    }
    Ok(None)
}

fn row_to_agent(r: &rusqlite::Row) -> rusqlite::Result<AgentRecord> {
    let caps_raw: String = r.get(4)?;
    let acaps_raw: String = r.get(5)?;
    let meta_raw: String = r.get(6)?;
    Ok(AgentRecord {
        agent_id: r.get(0)?,
        display_name: r.get(1)?,
        adapter_kind: r.get(2)?,
        status: r.get(3)?,
        capabilities: serde_json::from_str(&caps_raw).unwrap_or_default(),
        adapter_capabilities: serde_json::from_str(&acaps_raw).unwrap_or(AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: false,
            session_continuation: false,
            streaming: false,
            cancellation: false,
            health_check: true,
            reconnection: true,
            concurrent_execution: false,
        }),
        metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Object(Default::default())),
        last_heartbeat: r.get(7)?,
        registered_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

pub fn get_agent_in_db(db: &Connection, agent_id: &str) -> io::Result<Option<AgentRecord>> {
    db.query_row(
        "SELECT agent_id, display_name, adapter_kind, status, capabilities_json, adapter_caps_json, metadata_json, last_heartbeat, registered_at, updated_at
         FROM agents WHERE agent_id = ?1",
        [agent_id],
        row_to_agent,
    )
    .optional()
    .map_err(io::Error::other)
}

pub fn list_agents_in_db(
    db: &Connection,
    status_filter: Option<&str>,
    capability_filter: Option<&str>,
) -> io::Result<Vec<AgentRecord>> {
    let mut stmt = db
        .prepare(
            "SELECT agent_id, display_name, adapter_kind, status, capabilities_json, adapter_caps_json, metadata_json, last_heartbeat, registered_at, updated_at
             FROM agents ORDER BY agent_id ASC",
        )
        .map_err(io::Error::other)?;
    let rows = stmt.query_map([], row_to_agent).map_err(io::Error::other)?;
    let mut out = Vec::new();
    for row in rows {
        let a = row.map_err(io::Error::other)?;
        if let Some(st) = status_filter {
            if a.status != st {
                continue;
            }
        }
        if let Some(cap) = capability_filter {
            if !a.capabilities.iter().any(|c| c == cap) {
                continue;
            }
        }
        out.push(a);
    }
    Ok(out)
}

pub fn update_agent_status_in_db(
    db: &Connection,
    agent_id: &str,
    status: &str,
) -> io::Result<AgentRecord> {
    if !valid_status(status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid status: {status}"),
        ));
    }
    let now = now_secs();
    let changed = db
        .execute(
            "UPDATE agents SET status = ?1, last_heartbeat = ?2, updated_at = ?2 WHERE agent_id = ?3",
            params![status, now, agent_id],
        )
        .map_err(io::Error::other)?;
    if changed == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown agent: {agent_id}"),
        ));
    }
    get_agent_in_db(db, agent_id)?.ok_or_else(|| io::Error::other("agent disappeared"))
}

fn row_to_message(r: &rusqlite::Row) -> rusqlite::Result<MessageEnvelope> {
    let payload_raw: String = r.get(7)?;
    let result_raw: Option<String> = r.get(9)?;
    Ok(MessageEnvelope {
        message_id: r.get(0)?,
        correlation_id: r.get(1)?,
        session_id: r.get(2)?,
        task_id: r.get(3)?,
        from_agent: r.get(4)?,
        to_agent: r.get(5)?,
        kind: r.get(6)?,
        payload: serde_json::from_str(&payload_raw).unwrap_or(Value::Null),
        state: r.get(8)?,
        result: result_raw.and_then(|s| serde_json::from_str(&s).ok()),
        error: r.get(10)?,
        attempt_count: r.get(11)?,
        max_retries: r.get(12)?,
        retry_backoff_secs: r.get(13)?,
        next_retry_at: r.get(14)?,
        expires_at: r.get(15)?,
        accepted_at: r.get(16)?,
        delivered_at: r.get(17)?,
        acknowledged_at: r.get(18)?,
        started_at: r.get(19)?,
        completed_at: r.get(20)?,
        updated_at: r.get(21)?,
    })
}

pub fn get_message_in_db(db: &Connection, message_id: &str) -> io::Result<Option<MessageEnvelope>> {
    db.query_row(
        "SELECT message_id, correlation_id, session_id, task_id, from_agent, to_agent, kind, payload_json, state, result_json, error_text, attempt_count, max_retries, retry_backoff_secs, next_retry_at, expires_at, accepted_at, delivered_at, acknowledged_at, started_at, completed_at, updated_at
         FROM agent_messages WHERE message_id = ?1",
        [message_id],
        row_to_message,
    )
    .optional()
    .map_err(io::Error::other)
}

#[derive(Debug, Deserialize)]
pub struct SendMessageInput {
    pub message_id: Option<String>,
    pub correlation_id: Option<String>,
    pub session_id: Option<String>,
    #[serde(default)]
    pub mcp_transport_session_id: Option<String>,
    #[serde(default)]
    pub event_subscription_id: Option<String>,
    #[serde(default, alias = "observed_external_session_id")]
    pub observed_provider_thread_id: Option<String>,
    #[serde(default)]
    pub evidence: Option<ContinuationEvidence>,
    pub task_id: Option<String>,
    pub from_agent: String,
    pub to_agent: String,
    pub kind: Option<String>,
    pub payload: Value,
    pub ttl_secs: Option<i64>,
    pub max_retries: Option<i64>,
    pub retry_backoff_secs: Option<i64>,
}

pub fn send_message_in_db(db: &Connection, input: SendMessageInput) -> io::Result<SendOutcome> {
    if !valid_agent_id(&input.from_agent) || !valid_agent_id(&input.to_agent) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid from_agent or to_agent",
        ));
    }
    if get_agent_in_db(db, &input.to_agent)?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("recipient agent not registered: {}", input.to_agent),
        ));
    }
    let payload_str = serde_json::to_string(&input.payload).map_err(io::Error::other)?;
    if payload_str.len() > MAX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("payload exceeds {MAX_PAYLOAD_BYTES} bytes"),
        ));
    }
    let message_id = match input.message_id {
        Some(id) if !id.is_empty() && id.len() <= 96 => id,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid message_id",
            ))
        }
        None => format!("msg_{}", random_hex(12)?),
    };
    // Duplicate detection by message_id (idempotent send)
    if let Some(existing) = get_message_in_db(db, &message_id)? {
        return Ok(SendOutcome {
            duplicate: true,
            message: existing,
            session_route: None,
        });
    }
    let correlation_id = input
        .correlation_id
        .filter(|s| !s.is_empty() && s.len() <= 96)
        .unwrap_or_else(|| format!("corr_{message_id}"));
    let kind = input.kind.unwrap_or_else(|| "direct".into());
    if !matches!(
        kind.as_str(),
        "direct" | "task_assign" | "task_result" | "status_update" | "wakeup" | "ack"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid message kind: {kind}"),
        ));
    }
    let now = now_ms();
    let ttl_ms = input
        .ttl_secs
        .unwrap_or(DEFAULT_TTL_SECS)
        .clamp(1, 86_400 * 7)
        * 1000;
    let max_retries = input
        .max_retries
        .unwrap_or(DEFAULT_MAX_RETRIES)
        .clamp(0, 20);
    let retry_backoff_secs = input
        .retry_backoff_secs
        .unwrap_or(DEFAULT_RETRY_BACKOFF_SECS)
        .clamp(0, 3600);

    // Optional session-routing check if session_id is explicitly selected
    let mut initial_state = "accepted".to_string();
    let mut initial_error: Option<String> = None;
    let mut route_outcome: Option<SessionRouteOutcome> = None;
    if let Some(ref sid) = input.session_id {
        let dec = sessions::route_session_in_db(
            db,
            RouteSessionInput {
                smh_session_id: sid.clone(),
                agent_id: input.to_agent.clone(),
                mcp_transport_session_id: input.mcp_transport_session_id.clone(),
                event_subscription_id: input.event_subscription_id.clone(),
                observed_provider_thread_id: input.observed_provider_thread_id.clone(),
                evidence: input.evidence.clone(),
                message_id: Some(message_id.clone()),
            },
        )?;
        if dec.message_preserved {
            initial_state = "unsupported_continuation".into();
            initial_error = Some(match &dec.outcome {
                SessionRouteOutcome::UnsupportedContinuation { reason, .. } => reason.clone(),
                SessionRouteOutcome::UnverifiedContinuation { reason, .. } => reason.clone(),
                SessionRouteOutcome::Unavailable { reason } => reason.clone(),
                SessionRouteOutcome::BindingMismatch { reason, .. } => reason.clone(),
                SessionRouteOutcome::Continued { .. } => String::new(),
            });
        }
        route_outcome = Some(dec.outcome);
    }

    db.execute(
        "INSERT INTO agent_messages(
            message_id, correlation_id, session_id, task_id, from_agent, to_agent, kind,
            payload_json, state, error_text, attempt_count, max_retries, retry_backoff_secs,
            expires_at, accepted_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14, ?14)",
        params![
            message_id,
            correlation_id,
            input.session_id,
            input.task_id,
            input.from_agent,
            input.to_agent,
            kind,
            payload_str,
            initial_state,
            initial_error,
            max_retries,
            retry_backoff_secs,
            now + ttl_ms,
            now
        ],
    )
    .map_err(io::Error::other)?;
    audit::record_in_db(
        db,
        &input.from_agent,
        "agent_message_send",
        &input.to_agent,
        &initial_state,
        &format!("msg={message_id} corr={correlation_id}"),
    );
    metrics::log_event(
        "info",
        "message_accepted",
        Some(&input.from_agent),
        input.task_id.as_deref(),
        Some(&message_id),
        Some(&correlation_id),
        &format!("to={} state={initial_state}", input.to_agent),
    );
    let message = get_message_in_db(db, &message_id)?
        .ok_or_else(|| io::Error::other("failed to read accepted message"))?;
    if initial_state == "accepted" {
        let _ = mcp_events::enqueue_event_in_db(
            db,
            "agent.message.received",
            Some(&input.to_agent),
            input.session_id.as_deref(),
            &format!("evt_{message_id}"),
            serde_json::json!({
                "message_id": message.message_id,
                "correlation_id": message.correlation_id,
                "from_agent": message.from_agent,
                "to_agent": message.to_agent,
                "kind": message.kind
            }),
        );
        mcp_events::notify_dispatcher();
    }
    Ok(SendOutcome {
        duplicate: false,
        message,
        session_route: route_outcome,
    })
}

/// Expire stale messages and deliver pending inbox messages for an online/busy agent.
/// Transitions `accepted` (or retry-due) -> `delivered` (stage 2 of 5).
pub fn poll_inbox_in_db(
    db: &Connection,
    agent_id: &str,
    limit: usize,
) -> io::Result<Vec<MessageEnvelope>> {
    let now = now_ms();
    // Expire overdue undelivered/uncompleted messages
    db.execute(
        "UPDATE agent_messages SET state = 'expired', error_text = 'message TTL expired', updated_at = ?1
         WHERE to_agent = ?2 AND state IN ('accepted', 'delivered') AND expires_at <= ?1",
        params![now, agent_id],
    )
    .map_err(io::Error::other)?;

    let mut stmt = db
        .prepare(
            "SELECT message_id FROM agent_messages
             WHERE to_agent = ?1
               AND state = 'accepted'
               AND expires_at > ?2
               AND (next_retry_at IS NULL OR next_retry_at <= ?2)
             ORDER BY accepted_at ASC
             LIMIT ?3",
        )
        .map_err(io::Error::other)?;
    let ids: Vec<String> = stmt
        .query_map(params![agent_id, now, limit.clamp(1, 100) as i64], |r| {
            r.get(0)
        })
        .map_err(io::Error::other)?
        .filter_map(Result::ok)
        .collect();

    let mut delivered = Vec::new();
    for id in ids {
        db.execute(
            "UPDATE agent_messages
             SET state = 'delivered', attempt_count = attempt_count + 1, delivered_at = COALESCE(delivered_at, ?1), updated_at = ?1
             WHERE message_id = ?2",
            params![now, id],
        )
        .map_err(io::Error::other)?;
        if let Some(msg) = get_message_in_db(db, &id)? {
            let latency = (now - msg.accepted_at).max(0);
            metrics::record_in_db(
                db,
                "message_delivery_latency",
                latency,
                Some(agent_id),
                msg.task_id.as_deref(),
                Some(&msg.message_id),
                Some(&msg.correlation_id),
                "delivered",
            );
            metrics::log_event(
                "info",
                "message_delivered",
                Some(agent_id),
                msg.task_id.as_deref(),
                Some(&msg.message_id),
                Some(&msg.correlation_id),
                &format!("attempt={}", msg.attempt_count),
            );
            delivered.push(msg);
        }
    }
    Ok(delivered)
}

/// Stage 3 of 5: Recipient acknowledges receipt.
pub fn ack_message_in_db(
    db: &Connection,
    message_id: &str,
    actor: &str,
) -> io::Result<MessageEnvelope> {
    let Some(msg) = get_message_in_db(db, message_id)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown message_id",
        ));
    };
    if msg.to_agent != actor && actor != "admin" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not recipient",
        ));
    }
    if !matches!(msg.state.as_str(), "delivered" | "accepted") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot acknowledge message in state {}", msg.state),
        ));
    }
    let now = now_ms();
    db.execute(
        "UPDATE agent_messages SET state = 'acknowledged', acknowledged_at = ?1, updated_at = ?1 WHERE message_id = ?2",
        params![now, message_id],
    )
    .map_err(io::Error::other)?;
    get_message_in_db(db, message_id)?.ok_or_else(|| io::Error::other("message disappeared"))
}

/// Stage 4 of 5: Recipient begins work.
pub fn start_message_in_db(
    db: &Connection,
    message_id: &str,
    actor: &str,
) -> io::Result<MessageEnvelope> {
    let Some(msg) = get_message_in_db(db, message_id)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown message_id",
        ));
    };
    if msg.to_agent != actor && actor != "admin" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not recipient",
        ));
    }
    if !matches!(msg.state.as_str(), "acknowledged" | "delivered") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot start work on message in state {}", msg.state),
        ));
    }
    let now = now_ms();
    db.execute(
        "UPDATE agent_messages SET state = 'in_progress', acknowledged_at = COALESCE(acknowledged_at, ?1), started_at = ?1, updated_at = ?1 WHERE message_id = ?2",
        params![now, message_id],
    )
    .map_err(io::Error::other)?;
    get_message_in_db(db, message_id)?.ok_or_else(|| io::Error::other("message disappeared"))
}

/// Stage 5 of 5: Recipient completes work and returns a result.
pub fn complete_message_in_db(
    db: &Connection,
    message_id: &str,
    actor: &str,
    result: Value,
) -> io::Result<MessageEnvelope> {
    let Some(msg) = get_message_in_db(db, message_id)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown message_id",
        ));
    };
    if msg.to_agent != actor && actor != "admin" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not recipient",
        ));
    }
    let res_str = serde_json::to_string(&result).map_err(io::Error::other)?;
    if res_str.len() > MAX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "result too large",
        ));
    }
    let now = now_ms();
    db.execute(
        "UPDATE agent_messages
         SET state = 'completed', result_json = ?1, error_text = NULL, completed_at = ?2, updated_at = ?2
         WHERE message_id = ?3",
        params![res_str, now, message_id],
    )
    .map_err(io::Error::other)?;
    metrics::record_in_db(
        db,
        "message_completed",
        (now - msg.accepted_at).max(0),
        Some(&msg.to_agent),
        msg.task_id.as_deref(),
        Some(message_id),
        Some(&msg.correlation_id),
        "completed",
    );
    get_message_in_db(db, message_id)?.ok_or_else(|| io::Error::other("message disappeared"))
}

/// Report delivery/processing failure; retries with configurable backoff until `max_retries` exhausted.
pub fn fail_message_in_db(
    db: &Connection,
    message_id: &str,
    actor: &str,
    error: &str,
    retryable: bool,
) -> io::Result<MessageEnvelope> {
    let Some(msg) = get_message_in_db(db, message_id)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown message_id",
        ));
    };
    if msg.to_agent != actor && msg.from_agent != actor && actor != "admin" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unauthorized",
        ));
    }
    let now = now_ms();
    if retryable && msg.attempt_count <= msg.max_retries {
        let backoff_ms = msg.retry_backoff_secs * 1000 * msg.attempt_count.max(1);
        db.execute(
            "UPDATE agent_messages
             SET state = 'accepted', error_text = ?1, next_retry_at = ?2, updated_at = ?3
             WHERE message_id = ?4",
            params![error, now + backoff_ms, now, message_id],
        )
        .map_err(io::Error::other)?;
        metrics::record_in_db(
            db,
            "retry",
            backoff_ms,
            Some(&msg.to_agent),
            msg.task_id.as_deref(),
            Some(message_id),
            Some(&msg.correlation_id),
            error,
        );
    } else {
        db.execute(
            "UPDATE agent_messages
             SET state = 'failed', error_text = ?1, next_retry_at = NULL, updated_at = ?2
             WHERE message_id = ?3",
            params![error, now, message_id],
        )
        .map_err(io::Error::other)?;
        metrics::record_in_db(
            db,
            "failure",
            0,
            Some(&msg.to_agent),
            msg.task_id.as_deref(),
            Some(message_id),
            Some(&msg.correlation_id),
            error,
        );
        audit::record_in_db(
            db,
            actor,
            "agent_message_failed",
            message_id,
            "failed",
            error,
        );
    }
    get_message_in_db(db, message_id)?.ok_or_else(|| io::Error::other("message disappeared"))
}

pub fn list_messages_in_db(
    db: &Connection,
    agent_filter: Option<&str>,
    correlation_filter: Option<&str>,
    limit: usize,
) -> io::Result<Vec<MessageEnvelope>> {
    let cap = limit.clamp(1, 200) as i64;
    let mut out = Vec::new();
    if let Some(corr) = correlation_filter {
        let mut stmt = db
            .prepare(
                "SELECT message_id, correlation_id, session_id, task_id, from_agent, to_agent, kind, payload_json, state, result_json, error_text, attempt_count, max_retries, retry_backoff_secs, next_retry_at, expires_at, accepted_at, delivered_at, acknowledged_at, started_at, completed_at, updated_at
                 FROM agent_messages WHERE correlation_id = ?1 ORDER BY accepted_at DESC LIMIT ?2",
            )
            .map_err(io::Error::other)?;
        for r in stmt
            .query_map(params![corr, cap], row_to_message)
            .map_err(io::Error::other)?
        {
            out.push(r.map_err(io::Error::other)?);
        }
    } else if let Some(ag) = agent_filter {
        let mut stmt = db
            .prepare(
                "SELECT message_id, correlation_id, session_id, task_id, from_agent, to_agent, kind, payload_json, state, result_json, error_text, attempt_count, max_retries, retry_backoff_secs, next_retry_at, expires_at, accepted_at, delivered_at, acknowledged_at, started_at, completed_at, updated_at
                 FROM agent_messages WHERE to_agent = ?1 OR from_agent = ?1 ORDER BY accepted_at DESC LIMIT ?2",
            )
            .map_err(io::Error::other)?;
        for r in stmt
            .query_map(params![ag, cap], row_to_message)
            .map_err(io::Error::other)?
        {
            out.push(r.map_err(io::Error::other)?);
        }
    } else {
        let mut stmt = db
            .prepare(
                "SELECT message_id, correlation_id, session_id, task_id, from_agent, to_agent, kind, payload_json, state, result_json, error_text, attempt_count, max_retries, retry_backoff_secs, next_retry_at, expires_at, accepted_at, delivered_at, acknowledged_at, started_at, completed_at, updated_at
                 FROM agent_messages ORDER BY accepted_at DESC LIMIT ?1",
            )
            .map_err(io::Error::other)?;
        for r in stmt
            .query_map([cap], row_to_message)
            .map_err(io::Error::other)?
        {
            out.push(r.map_err(io::Error::other)?);
        }
    }
    Ok(out)
}

/// Mechanical startup recovery for persisted agent messages:
/// 1. Expires overdue `accepted`/`delivered` messages whose TTL elapsed while the hub was down.
/// 2. Requeues unacknowledged `delivered` messages back to `accepted` when retries remain,
///    or marks them `failed` when retries are exhausted.
///
/// `acknowledged` and `in_progress` messages are never requeued to preserve idempotency.
pub fn reconcile_on_startup(db: &Connection) -> io::Result<(usize, usize, usize)> {
    let now = now_ms();
    let tx = db.unchecked_transaction().map_err(io::Error::other)?;
    let expired = tx
        .execute(
            "UPDATE agent_messages
             SET state = 'expired', error_text = 'message TTL expired', next_retry_at = NULL, updated_at = ?1
             WHERE state IN ('accepted', 'delivered') AND expires_at <= ?1",
            [now],
        )
        .map_err(io::Error::other)?;
    let requeued = tx
        .execute(
            "UPDATE agent_messages
             SET state = 'accepted', next_retry_at = ?1, updated_at = ?1
             WHERE state = 'delivered' AND acknowledged_at IS NULL AND expires_at > ?1 AND attempt_count <= max_retries",
            [now],
        )
        .map_err(io::Error::other)?;
    let exhausted = tx
        .execute(
            "UPDATE agent_messages
             SET state = 'failed', error_text = 'delivery interrupted on hub restart; max retries exhausted', next_retry_at = NULL, updated_at = ?1
             WHERE state = 'delivered' AND acknowledged_at IS NULL AND expires_at > ?1 AND attempt_count > max_retries",
            [now],
        )
        .map_err(io::Error::other)?;
    tx.commit().map_err(io::Error::other)?;
    Ok((expired, requeued, exhausted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn full_five_stage_delivery_duplicate_offline_and_retry_exhaustion() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        mcp_events::init(&db).unwrap();
        sessions::init(&db).unwrap();
        init(&db).unwrap();

        let planner = register_agent_in_db(
            &db,
            "planner",
            "Planner",
            "mock",
            vec!["plan".into()],
            json!({}),
            Some("online"),
        )
        .unwrap();
        let _worker = register_agent_in_db(
            &db,
            "worker",
            "Worker",
            "mock",
            vec!["code".into()],
            json!({}),
            Some("offline"),
        )
        .unwrap();
        assert_eq!(
            authenticate_agent_in_db(&db, &planner.token)
                .unwrap()
                .as_deref(),
            Some("planner")
        );

        // 1. Accepted while worker is offline
        let sent = send_message_in_db(
            &db,
            SendMessageInput {
                message_id: Some("msg-idemp-1".into()),
                correlation_id: Some("corr-1".into()),
                session_id: None,
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: None,
                evidence: None,
                task_id: None,
                from_agent: "planner".into(),
                to_agent: "worker".into(),
                kind: Some("direct".into()),
                payload: json!({"step": 1}),
                ttl_secs: Some(60),
                max_retries: Some(1),
                retry_backoff_secs: Some(0),
            },
        )
        .unwrap();
        assert!(!sent.duplicate);
        assert_eq!(sent.message.state, "accepted");

        // Duplicate detection
        let dup = send_message_in_db(
            &db,
            SendMessageInput {
                message_id: Some("msg-idemp-1".into()),
                correlation_id: None,
                session_id: None,
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: None,
                evidence: None,
                task_id: None,
                from_agent: "planner".into(),
                to_agent: "worker".into(),
                kind: None,
                payload: json!({"step": 999}),
                ttl_secs: None,
                max_retries: None,
                retry_backoff_secs: None,
            },
        )
        .unwrap();
        assert!(dup.duplicate);
        assert_eq!(dup.message.payload, json!({"step": 1}));

        // 2. Worker reconnects and polls -> delivered
        update_agent_status_in_db(&db, "worker", "online").unwrap();
        let inbox = poll_inbox_in_db(&db, "worker", 10).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].state, "delivered");

        // 3. Acknowledged -> 4. In progress -> 5. Completed
        let acked = ack_message_in_db(&db, "msg-idemp-1", "worker").unwrap();
        assert_eq!(acked.state, "acknowledged");
        let started = start_message_in_db(&db, "msg-idemp-1", "worker").unwrap();
        assert_eq!(started.state, "in_progress");
        let done =
            complete_message_in_db(&db, "msg-idemp-1", "worker", json!({"ok": true})).unwrap();
        assert_eq!(done.state, "completed");

        // Retry exhaustion test
        send_message_in_db(
            &db,
            SendMessageInput {
                message_id: Some("msg-retry-1".into()),
                correlation_id: None,
                session_id: None,
                mcp_transport_session_id: None,
                event_subscription_id: None,
                observed_provider_thread_id: None,
                evidence: None,
                task_id: None,
                from_agent: "planner".into(),
                to_agent: "worker".into(),
                kind: None,
                payload: json!({"try": true}),
                ttl_secs: Some(60),
                max_retries: Some(1),
                retry_backoff_secs: Some(0),
            },
        )
        .unwrap();
        poll_inbox_in_db(&db, "worker", 10).unwrap(); // attempt 1
        let f1 = fail_message_in_db(&db, "msg-retry-1", "worker", "temp err", true).unwrap();
        assert_eq!(f1.state, "accepted"); // scheduled for retry
        poll_inbox_in_db(&db, "worker", 10).unwrap(); // attempt 2 (> max_retries=1)
        let f2 = fail_message_in_db(&db, "msg-retry-1", "worker", "still failing", true).unwrap();
        assert_eq!(f2.state, "failed"); // exhausted!
    }

    #[test]
    fn startup_reconcile_expires_and_requeues_unacked_delivered_only() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        mcp_events::init(&db).unwrap();
        sessions::init(&db).unwrap();
        init(&db).unwrap();

        register_agent_in_db(&db, "a1", "A1", "mock", vec![], json!({}), Some("online")).unwrap();
        register_agent_in_db(&db, "a2", "A2", "mock", vec![], json!({}), Some("online")).unwrap();

        let make_msg = |id: &str, max_retries: i64| {
            send_message_in_db(
                &db,
                SendMessageInput {
                    message_id: Some(id.into()),
                    correlation_id: None,
                    session_id: None,
                    mcp_transport_session_id: None,
                    event_subscription_id: None,
                    observed_provider_thread_id: None,
                    evidence: None,
                    task_id: None,
                    from_agent: "a1".into(),
                    to_agent: "a2".into(),
                    kind: Some("direct".into()),
                    payload: json!({"id": id}),
                    ttl_secs: Some(300),
                    max_retries: Some(max_retries),
                    retry_backoff_secs: Some(0),
                },
            )
            .unwrap();
        };

        make_msg("msg-expired", 2);
        make_msg("msg-requeue", 2);
        make_msg("msg-exhausted", 0);
        make_msg("msg-acked", 2);

        // Deliver all 4
        poll_inbox_in_db(&db, "a2", 10).unwrap();
        // Ack only msg-acked
        ack_message_in_db(&db, "msg-acked", "a2").unwrap();
        // Force msg-expired into past TTL
        db.execute(
            "UPDATE agent_messages SET expires_at = 1 WHERE message_id = 'msg-expired'",
            [],
        )
        .unwrap();

        let (expired, requeued, exhausted) = reconcile_on_startup(&db).unwrap();
        assert_eq!(expired, 1);
        assert_eq!(requeued, 1);
        assert_eq!(exhausted, 1);

        assert_eq!(
            get_message_in_db(&db, "msg-expired")
                .unwrap()
                .unwrap()
                .state,
            "expired"
        );
        assert_eq!(
            get_message_in_db(&db, "msg-requeue")
                .unwrap()
                .unwrap()
                .state,
            "accepted"
        );
        assert_eq!(
            get_message_in_db(&db, "msg-exhausted")
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
        assert_eq!(
            get_message_in_db(&db, "msg-acked").unwrap().unwrap().state,
            "acknowledged"
        );
    }

    #[test]
    fn reconcile_on_startup_rolls_back_all_updates_on_trigger_failure() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let future = now_ms() + 60_000;
        let past = 1i64;
        for (id, state, att, max_r, exp) in [
            ("m-exp", "accepted", 0i64, 3i64, past),
            ("m-req", "delivered", 1i64, 3i64, future),
            ("m-exh", "delivered", 4i64, 3i64, future),
            ("m-ip", "in_progress", 1i64, 3i64, future),
            ("m-ack", "acknowledged", 1i64, 3i64, future),
        ] {
            db.execute(
                "INSERT INTO agent_messages(message_id, correlation_id, from_agent, to_agent, kind, payload_json, state, attempt_count, max_retries, expires_at, accepted_at, updated_at)
                 VALUES (?1, 'c1', 'a1', 'a2', 'task', '{}', ?2, ?3, ?4, ?5, 100, 100)",
                params![id, state, att, max_r, exp],
            )
            .unwrap();
        }
        // Fail on the 3rd UPDATE (marking exhausted row 'failed').
        db.execute_batch(
            "CREATE TRIGGER fail_exhausted BEFORE UPDATE ON agent_messages
             WHEN NEW.state = 'failed'
             BEGIN SELECT RAISE(ABORT, 'forced failure'); END;",
        )
        .unwrap();

        assert!(reconcile_on_startup(&db).is_err());

        // Every prior UPDATE MUST be rolled back; m-ip and m-ack untouched.
        for (id, want) in [
            ("m-exp", "accepted"),
            ("m-req", "delivered"),
            ("m-exh", "delivered"),
            ("m-ip", "in_progress"),
            ("m-ack", "acknowledged"),
        ] {
            assert_eq!(get_message_in_db(&db, id).unwrap().unwrap().state, want, "{id}");
        }
    }
}
