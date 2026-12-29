use super::{
    agents::{valid_agent_id, MAX_PAYLOAD_BYTES},
    audit,
    metrics::{self, now_ms, now_secs},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;

pub const VALID_TASK_STATES: &[&str] = &[
    "created",
    "queued",
    "assigned",
    "accepted",
    "running",
    "awaiting_input",
    "completed",
    "failed",
    "cancelled",
    "interrupted",
];

pub fn valid_task_state(s: &str) -> bool {
    VALID_TASK_STATES.contains(&s)
}

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS tasks(
            task_id TEXT PRIMARY KEY NOT NULL,
            parent_task_id TEXT,
            owner_agent TEXT NOT NULL,
            assigned_agent TEXT,
            title TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            depends_on_json TEXT NOT NULL DEFAULT '[]',
            state TEXT NOT NULL,
            progress_pct INTEGER NOT NULL DEFAULT 0,
            progress_note TEXT NOT NULL DEFAULT '',
            result_json TEXT,
            error_text TEXT,
            timeout_secs INTEGER NOT NULL DEFAULT 300,
            lease_owner TEXT,
            lease_expires_at INTEGER,
            session_id TEXT,
            created_at INTEGER NOT NULL,
            assigned_at INTEGER,
            started_at INTEGER,
            completed_at INTEGER,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS task_checkpoints(
            checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            assigned_agent TEXT,
            execution_state TEXT NOT NULL,
            last_confirmed_op TEXT NOT NULL,
            pending_ops_json TEXT NOT NULL DEFAULT '[]',
            session_ids_json TEXT NOT NULL DEFAULT '[]',
            partial_results_json TEXT NOT NULL DEFAULT '{}',
            error_details TEXT,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state);
        CREATE INDEX IF NOT EXISTS idx_checkpoints_task ON task_checkpoints(task_id, checkpoint_id DESC);",
    )
    .map_err(io::Error::other)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    pub owner_agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_agent: Option<String>,
    pub title: String,
    pub payload: Value,
    pub depends_on: Vec<String>,
    pub state: String,
    pub progress_pct: i64,
    pub progress_note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub timeout_secs: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskCheckpoint {
    pub checkpoint_id: i64,
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_agent: Option<String>,
    pub execution_state: String,
    pub last_confirmed_op: String,
    pub pending_ops: Vec<String>,
    pub session_ids: Vec<String>,
    pub partial_results: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_details: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskWithCheckpoints {
    pub task: TaskRecord,
    pub checkpoints: Vec<TaskCheckpoint>,
}

fn random_task_id() -> io::Result<String> {
    let mut buf = [0u8; 10];
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("rng failed"))?;
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("task_{hex}"))
}

fn row_to_task(r: &rusqlite::Row) -> rusqlite::Result<TaskRecord> {
    let payload_raw: String = r.get(5)?;
    let deps_raw: String = r.get(6)?;
    let result_raw: Option<String> = r.get(10)?;
    Ok(TaskRecord {
        task_id: r.get(0)?,
        parent_task_id: r.get(1)?,
        owner_agent: r.get(2)?,
        assigned_agent: r.get(3)?,
        title: r.get(4)?,
        payload: serde_json::from_str(&payload_raw).unwrap_or(Value::Null),
        depends_on: serde_json::from_str(&deps_raw).unwrap_or_default(),
        state: r.get(7)?,
        progress_pct: r.get(8)?,
        progress_note: r.get(9)?,
        result: result_raw.and_then(|s| serde_json::from_str(&s).ok()),
        error: r.get(11)?,
        timeout_secs: r.get(12)?,
        lease_owner: r.get(13)?,
        lease_expires_at: r.get(14)?,
        session_id: r.get(15)?,
        created_at: r.get(16)?,
        assigned_at: r.get(17)?,
        started_at: r.get(18)?,
        completed_at: r.get(19)?,
        updated_at: r.get(20)?,
    })
}

fn row_to_checkpoint(r: &rusqlite::Row) -> rusqlite::Result<TaskCheckpoint> {
    let pending_raw: String = r.get(5)?;
    let sessions_raw: String = r.get(6)?;
    let partial_raw: String = r.get(7)?;
    Ok(TaskCheckpoint {
        checkpoint_id: r.get(0)?,
        task_id: r.get(1)?,
        assigned_agent: r.get(2)?,
        execution_state: r.get(3)?,
        last_confirmed_op: r.get(4)?,
        pending_ops: serde_json::from_str(&pending_raw).unwrap_or_default(),
        session_ids: serde_json::from_str(&sessions_raw).unwrap_or_default(),
        partial_results: serde_json::from_str(&partial_raw)
            .unwrap_or(Value::Object(Default::default())),
        error_details: r.get(8)?,
        created_at: r.get(9)?,
    })
}

pub fn get_task_in_db(db: &Connection, task_id: &str) -> io::Result<Option<TaskRecord>> {
    db.query_row(
        "SELECT task_id, parent_task_id, owner_agent, assigned_agent, title, payload_json, depends_on_json, state, progress_pct, progress_note, result_json, error_text, timeout_secs, lease_owner, lease_expires_at, session_id, created_at, assigned_at, started_at, completed_at, updated_at
         FROM tasks WHERE task_id = ?1",
        [task_id],
        row_to_task,
    )
    .optional()
    .map_err(io::Error::other)
}

pub fn list_checkpoints_in_db(db: &Connection, task_id: &str) -> io::Result<Vec<TaskCheckpoint>> {
    let mut stmt = db
        .prepare(
            "SELECT checkpoint_id, task_id, assigned_agent, execution_state, last_confirmed_op, pending_ops_json, session_ids_json, partial_results_json, error_details, created_at
             FROM task_checkpoints WHERE task_id = ?1 ORDER BY checkpoint_id DESC LIMIT 50",
        )
        .map_err(io::Error::other)?;
    let mut out = Vec::new();
    for r in stmt
        .query_map([task_id], row_to_checkpoint)
        .map_err(io::Error::other)?
    {
        out.push(r.map_err(io::Error::other)?);
    }
    Ok(out)
}

pub fn list_tasks_in_db(
    db: &Connection,
    state_filter: Option<&str>,
    agent_filter: Option<&str>,
) -> io::Result<Vec<TaskRecord>> {
    let mut stmt = db
        .prepare(
            "SELECT task_id, parent_task_id, owner_agent, assigned_agent, title, payload_json, depends_on_json, state, progress_pct, progress_note, result_json, error_text, timeout_secs, lease_owner, lease_expires_at, session_id, created_at, assigned_at, started_at, completed_at, updated_at
             FROM tasks ORDER BY updated_at DESC LIMIT 200",
        )
        .map_err(io::Error::other)?;
    let mut out = Vec::new();
    for r in stmt.query_map([], row_to_task).map_err(io::Error::other)? {
        let t = r.map_err(io::Error::other)?;
        if let Some(st) = state_filter {
            if t.state != st {
                continue;
            }
        }
        if let Some(ag) = agent_filter {
            if t.owner_agent != ag && t.assigned_agent.as_deref() != Some(ag) {
                continue;
            }
        }
        out.push(t);
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
pub struct CreateTaskInput {
    pub task_id: Option<String>,
    pub parent_task_id: Option<String>,
    pub owner_agent: String,
    pub title: String,
    pub payload: Value,
    #[serde(default)]
    pub depends_on: Vec<String>,
    pub timeout_secs: Option<i64>,
    pub session_id: Option<String>,
    #[serde(default)]
    pub queue_immediately: bool,
}

pub fn create_task_in_db(db: &Connection, input: CreateTaskInput) -> io::Result<TaskRecord> {
    if !valid_agent_id(&input.owner_agent) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid owner_agent",
        ));
    }
    if input.title.trim().is_empty() || input.title.len() > 200 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid title"));
    }
    let payload_str = serde_json::to_string(&input.payload).map_err(io::Error::other)?;
    if payload_str.len() > MAX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload too large",
        ));
    }
    if let Some(ref parent) = input.parent_task_id {
        if get_task_in_db(db, parent)?.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "unknown parent_task_id",
            ));
        }
    }
    for dep in &input.depends_on {
        if get_task_in_db(db, dep)?.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown dependency task_id: {dep}"),
            ));
        }
    }
    let task_id = match input.task_id {
        Some(id) if !id.is_empty() && id.len() <= 64 => id,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid task_id",
            ))
        }
        None => random_task_id()?,
    };
    let deps_json = serde_json::to_string(&input.depends_on).unwrap_or_else(|_| "[]".into());
    let timeout_secs = input.timeout_secs.unwrap_or(300).clamp(1, 86_400);
    let state = if input.queue_immediately {
        "queued"
    } else {
        "created"
    };
    let now = now_ms();
    db.execute(
        "INSERT INTO tasks(task_id, parent_task_id, owner_agent, title, payload_json, depends_on_json, state, timeout_secs, session_id, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
        params![
            task_id,
            input.parent_task_id,
            input.owner_agent,
            input.title.trim(),
            payload_str,
            deps_json,
            state,
            timeout_secs,
            input.session_id,
            now
        ],
    )
    .map_err(io::Error::other)?;
    audit::record_in_db(
        db,
        &input.owner_agent,
        "task_create",
        &task_id,
        state,
        input.title.trim(),
    );
    metrics::log_event(
        "info",
        "task_created",
        Some(&input.owner_agent),
        Some(&task_id),
        None,
        None,
        state,
    );
    get_task_in_db(db, &task_id)?.ok_or_else(|| io::Error::other("task disappeared"))
}

fn dependencies_satisfied(db: &Connection, task: &TaskRecord) -> io::Result<Result<(), String>> {
    for dep_id in &task.depends_on {
        match get_task_in_db(db, dep_id)? {
            Some(dep) if dep.state == "completed" => {}
            Some(dep) => {
                return Ok(Err(format!(
                    "dependency {dep_id} is in state {}, expected completed",
                    dep.state
                )))
            }
            None => return Ok(Err(format!("missing dependency {dep_id}"))),
        }
    }
    Ok(Ok(()))
}

/// Exclusively assign a task to `assigned_agent`. Rejects double-assignment with `AlreadyExists`.
pub fn assign_task_in_db(
    db: &Connection,
    task_id: &str,
    assigned_agent: &str,
    actor: &str,
) -> io::Result<TaskRecord> {
    if !valid_agent_id(assigned_agent) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid assigned_agent",
        ));
    }
    let Some(task) = get_task_in_db(db, task_id)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "unknown task_id"));
    };
    if let Err(reason) = dependencies_satisfied(db, &task)? {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, reason));
    }
    let now_s = now_secs();
    // Prevent silently assigning the same exclusive task to multiple agents
    if let Some(ref current_owner) = task.lease_owner {
        let lease_active = task.lease_expires_at.map(|e| e > now_s).unwrap_or(true);
        if current_owner != assigned_agent
            && lease_active
            && matches!(
                task.state.as_str(),
                "assigned" | "accepted" | "running" | "awaiting_input"
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("task {task_id} is exclusively leased to {current_owner}"),
            ));
        }
    }
    if matches!(task.state.as_str(), "completed" | "cancelled") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot assign task in terminal state {}", task.state),
        ));
    }
    let now = now_ms();
    let lease_exp = now_s + task.timeout_secs;
    db.execute(
        "UPDATE tasks
         SET assigned_agent = ?1, state = 'assigned', lease_owner = ?1, lease_expires_at = ?2, assigned_at = ?3, updated_at = ?3
         WHERE task_id = ?4",
        params![assigned_agent, lease_exp, now, task_id],
    )
    .map_err(io::Error::other)?;
    metrics::record_in_db(
        db,
        "task_assignment_latency",
        (now - task.created_at).max(0),
        Some(assigned_agent),
        Some(task_id),
        None,
        None,
        "assigned",
    );
    audit::record_in_db(
        db,
        actor,
        "task_assign",
        task_id,
        "assigned",
        assigned_agent,
    );
    get_task_in_db(db, task_id)?.ok_or_else(|| io::Error::other("task disappeared"))
}

#[derive(Debug, Deserialize)]
pub struct TransitionTaskInput {
    pub task_id: String,
    pub state: String,
    pub progress_pct: Option<i64>,
    pub progress_note: Option<String>,
    pub result: Option<Value>,
    pub error: Option<String>,
}

pub fn transition_task_in_db(
    db: &Connection,
    input: TransitionTaskInput,
    actor: &str,
) -> io::Result<TaskRecord> {
    if !valid_task_state(&input.state) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid task state: {}", input.state),
        ));
    }
    let Some(task) = get_task_in_db(db, &input.task_id)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "unknown task_id"));
    };
    if actor != "admin"
        && task.owner_agent != actor
        && task.assigned_agent.as_deref() != Some(actor)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "actor is neither task owner nor assigned agent",
        ));
    }
    if input.state == "running" {
        if let Err(reason) = dependencies_satisfied(db, &task)? {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, reason));
        }
    }
    let now = now_ms();
    let now_s = now_secs();
    let progress_pct = input
        .progress_pct
        .unwrap_or(task.progress_pct)
        .clamp(0, 100);
    let progress_note = input.progress_note.unwrap_or(task.progress_note.clone());
    let result_json = match input.result {
        Some(v) => Some(serde_json::to_string(&v).map_err(io::Error::other)?),
        None => task
            .result
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok()),
    };
    let error_text = input.error.or(task.error.clone());
    let started_at = if input.state == "running" && task.started_at.is_none() {
        Some(now)
    } else {
        task.started_at
    };
    let completed_at = if matches!(input.state.as_str(), "completed" | "failed" | "cancelled") {
        Some(now)
    } else {
        task.completed_at
    };
    let (lease_owner, lease_expires_at) = if matches!(
        input.state.as_str(),
        "completed" | "failed" | "cancelled" | "interrupted"
    ) {
        (None, None)
    } else {
        (task.lease_owner.clone(), Some(now_s + task.timeout_secs))
    };

    db.execute(
        "UPDATE tasks
         SET state = ?1, progress_pct = ?2, progress_note = ?3, result_json = ?4, error_text = ?5,
             started_at = ?6, completed_at = ?7, lease_owner = ?8, lease_expires_at = ?9, updated_at = ?10
         WHERE task_id = ?11",
        params![
            input.state,
            progress_pct,
            progress_note,
            result_json,
            error_text,
            started_at,
            completed_at,
            lease_owner,
            lease_expires_at,
            now,
            input.task_id
        ],
    )
    .map_err(io::Error::other)?;

    match input.state.as_str() {
        "completed" => {
            let dur = now - started_at.unwrap_or(task.created_at);
            metrics::record_in_db(
                db,
                "task_completion_time",
                dur.max(0),
                task.assigned_agent.as_deref(),
                Some(&input.task_id),
                None,
                None,
                "completed",
            );
            metrics::record_in_db(
                db,
                "task_completed",
                0,
                task.assigned_agent.as_deref(),
                Some(&input.task_id),
                None,
                None,
                "completed",
            );
        }
        "failed" => {
            metrics::record_in_db(
                db,
                "failure",
                0,
                task.assigned_agent.as_deref(),
                Some(&input.task_id),
                None,
                None,
                error_text.as_deref().unwrap_or("failed"),
            );
        }
        "awaiting_input" => {
            metrics::record_in_db(
                db,
                "human_intervention",
                0,
                task.assigned_agent.as_deref(),
                Some(&input.task_id),
                None,
                None,
                "awaiting_input",
            );
        }
        _ => {}
    }
    audit::record_in_db(
        db,
        actor,
        "task_transition",
        &input.task_id,
        &input.state,
        &progress_note,
    );
    get_task_in_db(db, &input.task_id)?.ok_or_else(|| io::Error::other("task disappeared"))
}

#[derive(Debug, Deserialize)]
pub struct SaveCheckpointInput {
    pub task_id: String,
    pub execution_state: String,
    pub last_confirmed_op: String,
    #[serde(default)]
    pub pending_ops: Vec<String>,
    #[serde(default)]
    pub session_ids: Vec<String>,
    #[serde(default)]
    pub partial_results: Value,
    pub error_details: Option<String>,
}

pub fn save_checkpoint_in_db(
    db: &Connection,
    input: SaveCheckpointInput,
    actor: &str,
) -> io::Result<TaskCheckpoint> {
    let Some(task) = get_task_in_db(db, &input.task_id)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "unknown task_id"));
    };
    let pending_json = serde_json::to_string(&input.pending_ops).unwrap_or_else(|_| "[]".into());
    let sessions_json = serde_json::to_string(&input.session_ids).unwrap_or_else(|_| "[]".into());
    let partial_json =
        serde_json::to_string(&input.partial_results).unwrap_or_else(|_| "{}".into());
    let now = now_ms();
    db.execute(
        "INSERT INTO task_checkpoints(task_id, assigned_agent, execution_state, last_confirmed_op, pending_ops_json, session_ids_json, partial_results_json, error_details, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            input.task_id,
            task.assigned_agent.as_deref().or(Some(actor)),
            input.execution_state,
            input.last_confirmed_op,
            pending_json,
            sessions_json,
            partial_json,
            input.error_details,
            now
        ],
    )
    .map_err(io::Error::other)?;
    let id = db.last_insert_rowid();
    metrics::log_event(
        "info",
        "task_checkpoint",
        Some(actor),
        Some(&input.task_id),
        None,
        None,
        &format!(
            "checkpoint_id={id} last_confirmed_op={}",
            input.last_confirmed_op
        ),
    );
    let cps = list_checkpoints_in_db(db, &input.task_id)?;
    cps.into_iter()
        .find(|c| c.checkpoint_id == id)
        .ok_or_else(|| io::Error::other("checkpoint disappeared"))
}

/// Called automatically on hub startup: marks any task left `running` as `interrupted`
/// so a crash/restart never permanently strands a task in `running` or leaks an exclusive lease.
pub fn reconcile_on_startup(db: &Connection) -> io::Result<Vec<String>> {
    let tx = db.unchecked_transaction().map_err(io::Error::other)?;
    let stuck: Vec<(String, Option<String>)> = {
        let mut stmt = tx
            .prepare("SELECT task_id, assigned_agent FROM tasks WHERE state = 'running'")
            .map_err(io::Error::other)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(io::Error::other)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(io::Error::other)?
    };
    let now = now_ms();
    let mut interrupted = Vec::new();
    for (task_id, assigned_agent) in stuck {
        tx.execute(
            "UPDATE tasks
             SET state = 'interrupted', error_text = 'hub restarted while task was running',
                 lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1
             WHERE task_id = ?2",
            params![now, task_id],
        )
        .map_err(io::Error::other)?;
        // Preserve latest confirmed op if any checkpoint exists, else record startup_reconcile
        let last_op = list_checkpoints_in_db(&tx, &task_id)?
            .first()
            .map(|c| c.last_confirmed_op.clone())
            .unwrap_or_else(|| "none".into());
        tx.execute(
            "INSERT INTO task_checkpoints(task_id, assigned_agent, execution_state, last_confirmed_op, pending_ops_json, session_ids_json, partial_results_json, error_details, created_at)
             VALUES (?1, ?2, 'interrupted', ?3, '[]', '[]', '{}', 'hub restarted during execution', ?4)",
            params![task_id, assigned_agent, last_op, now],
        )
        .map_err(io::Error::other)?;
        audit::record_in_db_strict(
            &tx,
            "hub",
            "task_interrupted",
            &task_id,
            "interrupted",
            "startup_reconcile",
        )?;
        interrupted.push(task_id);
    }
    tx.commit().map_err(io::Error::other)?;
    Ok(interrupted)
}

/// Detect abandoned tasks whose lease has expired while in assigned/accepted/running.
pub fn detect_abandoned_tasks_in_db(db: &Connection) -> io::Result<Vec<String>> {
    let now_s = now_secs();
    let now = now_ms();
    let mut stmt = db
        .prepare(
            "SELECT task_id FROM tasks
             WHERE state IN ('assigned', 'accepted', 'running')
               AND lease_expires_at IS NOT NULL
               AND lease_expires_at <= ?1",
        )
        .map_err(io::Error::other)?;
    let expired: Vec<String> = stmt
        .query_map([now_s], |r| r.get(0))
        .map_err(io::Error::other)?
        .filter_map(Result::ok)
        .collect();
    for task_id in &expired {
        db.execute(
            "UPDATE tasks
             SET state = 'interrupted', error_text = 'execution lease expired (abandoned)',
                 lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1
             WHERE task_id = ?2",
            params![now, task_id],
        )
        .map_err(io::Error::other)?;
        audit::record_in_db(
            db,
            "hub",
            "task_abandoned",
            task_id,
            "interrupted",
            "lease_expired",
        );
    }
    Ok(expired)
}

/// Explicit recovery from `interrupted` state: re-leases task to `agent_id` and returns checkpoints
/// so the agent resumes from `last_confirmed_op` without re-executing completed steps.
pub fn recover_task_in_db(
    db: &Connection,
    task_id: &str,
    agent_id: &str,
) -> io::Result<TaskWithCheckpoints> {
    if !valid_agent_id(agent_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent_id",
        ));
    }
    let Some(task) = get_task_in_db(db, task_id)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "unknown task_id"));
    };
    if task.state != "interrupted" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "only interrupted tasks can be recovered (current: {})",
                task.state
            ),
        ));
    }
    let now = now_ms();
    let now_s = now_secs();
    let recovery_ms = (now - task.updated_at).max(0);
    db.execute(
        "UPDATE tasks
         SET assigned_agent = ?1, state = 'running', lease_owner = ?1, lease_expires_at = ?2,
             error_text = NULL, updated_at = ?3
         WHERE task_id = ?4",
        params![agent_id, now_s + task.timeout_secs, now, task_id],
    )
    .map_err(io::Error::other)?;
    metrics::record_in_db(
        db,
        "recovery_time",
        recovery_ms,
        Some(agent_id),
        Some(task_id),
        None,
        None,
        "recovered",
    );
    audit::record_in_db(
        db,
        agent_id,
        "task_recover",
        task_id,
        "running",
        "resumed_from_checkpoint",
    );
    let updated =
        get_task_in_db(db, task_id)?.ok_or_else(|| io::Error::other("task disappeared"))?;
    let checkpoints = list_checkpoints_in_db(db, task_id)?;
    Ok(TaskWithCheckpoints {
        task: updated,
        checkpoints,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exclusive_assignment_dependencies_checkpoint_and_startup_recovery() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        init(&db).unwrap();

        let parent = create_task_in_db(
            &db,
            CreateTaskInput {
                task_id: Some("task-parent".into()),
                parent_task_id: None,
                owner_agent: "planner".into(),
                title: "Parent task".into(),
                payload: json!({"step": "parent"}),
                depends_on: vec![],
                timeout_secs: Some(60),
                session_id: Some("sess-1".into()),
                queue_immediately: true,
            },
        )
        .unwrap();
        assert_eq!(parent.state, "queued");

        // Child depends on parent; cannot be assigned until parent completes
        let child = create_task_in_db(
            &db,
            CreateTaskInput {
                task_id: Some("task-child".into()),
                parent_task_id: Some("task-parent".into()),
                owner_agent: "planner".into(),
                title: "Child task".into(),
                payload: json!({"step": "child"}),
                depends_on: vec!["task-parent".into()],
                timeout_secs: Some(60),
                session_id: None,
                queue_immediately: true,
            },
        )
        .unwrap();
        assert!(assign_task_in_db(&db, &child.task_id, "worker-1", "planner").is_err());

        // Exclusive assignment to worker-1; worker-2 must be rejected
        assign_task_in_db(&db, "task-parent", "worker-1", "planner").unwrap();
        let double = assign_task_in_db(&db, "task-parent", "worker-2", "planner");
        assert!(double.is_err());

        transition_task_in_db(
            &db,
            TransitionTaskInput {
                task_id: "task-parent".into(),
                state: "running".into(),
                progress_pct: Some(50),
                progress_note: Some("step 1 done".into()),
                result: None,
                error: None,
            },
            "worker-1",
        )
        .unwrap();
        save_checkpoint_in_db(
            &db,
            SaveCheckpointInput {
                task_id: "task-parent".into(),
                execution_state: "running".into(),
                last_confirmed_op: "op_1_fetch".into(),
                pending_ops: vec!["op_2_summarize".into()],
                session_ids: vec!["sess-1".into()],
                partial_results: json!({"items": 10}),
                error_details: None,
            },
            "worker-1",
        )
        .unwrap();

        // Simulate hub restart -> running task reconciled to interrupted
        let interrupted = reconcile_on_startup(&db).unwrap();
        assert_eq!(interrupted, vec!["task-parent".to_string()]);
        let after = get_task_in_db(&db, "task-parent").unwrap().unwrap();
        assert_eq!(after.state, "interrupted");
        assert!(after.lease_owner.is_none());

        // Recover task -> checkpoints preserved with last_confirmed_op
        let rec = recover_task_in_db(&db, "task-parent", "worker-1").unwrap();
        assert_eq!(rec.task.state, "running");
        assert!(rec
            .checkpoints
            .iter()
            .any(|c| c.last_confirmed_op == "op_1_fetch"));

        // Complete parent -> child can now be assigned!
        transition_task_in_db(
            &db,
            TransitionTaskInput {
                task_id: "task-parent".into(),
                state: "completed".into(),
                progress_pct: Some(100),
                progress_note: Some("done".into()),
                result: Some(json!({"summary": "ok"})),
                error: None,
            },
            "worker-1",
        )
        .unwrap();
        let child_assigned = assign_task_in_db(&db, "task-child", "worker-1", "planner").unwrap();
        assert_eq!(child_assigned.state, "assigned");
    }

    #[test]
    fn reconcile_on_startup_rolls_back_on_checkpoint_failure_and_propagates_decode_error() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        init(&db).unwrap();

        db.execute(
            "INSERT INTO tasks(task_id, owner_agent, assigned_agent, title, payload_json, state, lease_owner, lease_expires_at, created_at, updated_at)
             VALUES ('t-run', 'planner', 'worker-1', 'run', '{}', 'running', 'worker-1', 9999999999, 100, 100)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tasks(task_id, owner_agent, assigned_agent, title, payload_json, state, created_at, updated_at)
             VALUES ('t-done', 'planner', 'worker-1', 'done', '{}', 'completed', 100, 100)",
            [],
        )
        .unwrap();

        // Force checkpoint INSERT failure -> UPDATE tasks MUST roll back completely.
        db.execute_batch(
            "CREATE TRIGGER fail_cp BEFORE INSERT ON task_checkpoints
             BEGIN SELECT RAISE(ABORT, 'forced checkpoint failure'); END;",
        )
        .unwrap();
        assert!(reconcile_on_startup(&db).is_err());

        let (st, lease): (String, Option<String>) = db
            .query_row(
                "SELECT state, lease_owner FROM tasks WHERE task_id = 't-run'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(st, "running");
        assert_eq!(lease.as_deref(), Some("worker-1"));
        let done_st: String = db
            .query_row("SELECT state FROM tasks WHERE task_id = 't-done'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(done_st, "completed");

        // Decode error on running row (BLOB in TEXT assigned_agent) MUST propagate Err rather than silently skip.
        db.execute("DROP TRIGGER fail_cp", []).unwrap();
        db.execute(
            "INSERT INTO tasks(task_id, owner_agent, assigned_agent, title, payload_json, state, created_at, updated_at)
             VALUES ('t-bad', 'planner', X'0102', 'bad', '{}', 'running', 100, 100)",
            [],
        )
        .unwrap();
        assert!(reconcile_on_startup(&db).is_err());
    }
}
