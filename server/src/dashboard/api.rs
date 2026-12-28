use super::{
    adapters,
    agents::{self, SendMessageInput},
    audit, mcp_events, metrics, plugins,
    sessions::{self, CreateSessionInput, RouteSessionInput},
    tasks::{self, CreateTaskInput, SaveCheckpointInput, TransitionTaskInput},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, Read};
use tiny_http::{Method, Request};

const MAX_API_BODY: usize = 131_072;

#[derive(Debug, Clone)]
pub enum ApiActor {
    Admin,
    Agent(String),
}

impl ApiActor {
    fn name(&self) -> &str {
        match self {
            ApiActor::Admin => "admin",
            ApiActor::Agent(id) => id.as_str(),
        }
    }

    fn is_admin(&self) -> bool {
        matches!(self, ApiActor::Admin)
    }
}

fn header<'a>(r: &'a Request, name: &str) -> Option<&'a str> {
    r.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn read_json_body(r: &mut Request) -> io::Result<Result<Value, (u16, String)>> {
    let len = r.body_length().unwrap_or(0);
    if len == 0 || len > MAX_API_BODY {
        return Ok(Err((
            400,
            format!("request body must be 1..={MAX_API_BODY} bytes"),
        )));
    }
    let mut buf = Vec::with_capacity(len);
    r.as_reader()
        .take((MAX_API_BODY + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_API_BODY {
        return Ok(Err((413, "payload too large".into())));
    }
    match serde_json::from_slice::<Value>(&buf) {
        Ok(v) => Ok(Ok(v)),
        Err(e) => Ok(Err((400, format!("invalid JSON body: {e}")))),
    }
}

fn json_err(code: u16, msg: impl Into<String>) -> (u16, String) {
    (code, json!({ "error": msg.into() }).to_string())
}

fn io_err_to_http(e: io::Error) -> (u16, String) {
    let code = match e.kind() {
        io::ErrorKind::InvalidInput => 400,
        io::ErrorKind::PermissionDenied => 403,
        io::ErrorKind::NotFound => 404,
        io::ErrorKind::AlreadyExists => 409,
        _ => 500,
    };
    json_err(code, e.to_string())
}

fn query_param(query: &str, key: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

pub fn authenticate(r: &Request, is_admin_cookie: bool) -> io::Result<Option<ApiActor>> {
    if is_admin_cookie {
        return Ok(Some(ApiActor::Admin));
    }
    let Some(auth) = header(r, "Authorization") else {
        return Ok(None);
    };
    let Some(token) = auth.strip_prefix("Bearer ") else {
        return Ok(None);
    };
    let Some(lock) = super::DB.get() else {
        return Ok(None);
    };
    let db = lock.lock().unwrap();
    Ok(agents::authenticate_agent_in_db(&db, token.trim())?.map(ApiActor::Agent))
}

pub fn handle(r: &mut Request, is_admin_cookie: bool) -> io::Result<(u16, String)> {
    let Some(actor) = authenticate(r, is_admin_cookie)? else {
        return Ok(json_err(
            401,
            "authentication required (admin session cookie or Bearer smh_ag_... agent token)",
        ));
    };
    let full_url = r.url().to_string();
    let (path, query) = full_url.split_once('?').unwrap_or((&full_url, ""));
    let Some(lock) = super::DB.get() else {
        return Ok(json_err(503, "database unavailable"));
    };

    // GET endpoints
    if r.method() == &Method::Get {
        let db = lock.lock().unwrap();
        match path {
            "/api/status" => {
                let devices = crate::DEVICES.lock().unwrap();
                let nodes_total = devices.len();
                let nodes_online = devices.values().filter(|on| **on).count();
                drop(devices);
                let ags = agents::list_agents_in_db(&db, None, None).unwrap_or_default();
                let tks = tasks::list_tasks_in_db(&db, None, None).unwrap_or_default();
                let m = metrics::snapshot_in_db(&db);
                return Ok((
                    200,
                    json!({
                        "status": "ok",
                        "hub_fingerprint": crate::tls::fingerprint_hex().unwrap_or(""),
                        "nodes": { "online": nodes_online, "total": nodes_total },
                        "agents": {
                            "total": ags.len(),
                            "online": ags.iter().filter(|a| a.status == "online").count(),
                            "busy": ags.iter().filter(|a| a.status == "busy").count(),
                            "offline": ags.iter().filter(|a| a.status == "offline").count(),
                        },
                        "tasks": {
                            "total": tks.len(),
                            "running": tks.iter().filter(|t| t.state == "running").count(),
                            "interrupted": tks.iter().filter(|t| t.state == "interrupted").count(),
                            "failed": tks.iter().filter(|t| t.state == "failed").count(),
                            "completed": tks.iter().filter(|t| t.state == "completed").count(),
                        },
                        "metrics": m
                    })
                    .to_string(),
                ));
            }
            "/api/nodes" => {
                let devices = crate::DEVICES.lock().unwrap();
                let mut list: Vec<Value> = devices
                    .iter()
                    .map(|(id, on)| json!({ "device": id, "online": *on }))
                    .collect();
                list.sort_by(|a, b| a["device"].as_str().cmp(&b["device"].as_str()));
                return Ok((200, Value::Array(list).to_string()));
            }
            "/api/plugins" => {
                let devices = crate::DEVICES.lock().unwrap();
                let ids: Vec<String> = devices.keys().cloned().collect();
                drop(devices);
                let rows: Vec<Value> = ids
                    .into_iter()
                    .map(|id| {
                        let st = plugins::device_status_json(&id);
                        json!({ "device": id, "plugins": st })
                    })
                    .collect();
                return Ok((200, Value::Array(rows).to_string()));
            }
            "/api/adapters" => {
                return Ok((200, adapters::list_adapters().to_string()));
            }
            "/api/agents" => {
                let st = query_param(query, "status");
                let cap = query_param(query, "capability");
                return Ok(
                    match agents::list_agents_in_db(&db, st.as_deref(), cap.as_deref()) {
                        Ok(list) => (
                            200,
                            serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                        ),
                        Err(e) => io_err_to_http(e),
                    },
                );
            }
            "/api/sessions" => {
                let ag = query_param(query, "agent");
                return Ok(match sessions::list_sessions_in_db(&db, ag.as_deref()) {
                    Ok(list) => (
                        200,
                        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                    ),
                    Err(e) => io_err_to_http(e),
                });
            }
            "/api/messages" => {
                let ag = query_param(query, "agent");
                let corr = query_param(query, "correlation_id");
                // Agents can only inspect messages involving themselves unless admin
                let effective_ag = if actor.is_admin() {
                    ag
                } else {
                    Some(actor.name().to_string())
                };
                return Ok(
                    match agents::list_messages_in_db(
                        &db,
                        effective_ag.as_deref(),
                        corr.as_deref(),
                        100,
                    ) {
                        Ok(list) => (
                            200,
                            serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                        ),
                        Err(e) => io_err_to_http(e),
                    },
                );
            }
            "/api/tasks" => {
                let st = query_param(query, "state");
                let ag = query_param(query, "agent");
                return Ok(
                    match tasks::list_tasks_in_db(&db, st.as_deref(), ag.as_deref()) {
                        Ok(list) => (
                            200,
                            serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                        ),
                        Err(e) => io_err_to_http(e),
                    },
                );
            }
            "/api/failures" => {
                if !actor.is_admin() {
                    return Ok(json_err(403, "admin access required for /api/failures"));
                }
                let failed_tasks =
                    tasks::list_tasks_in_db(&db, Some("failed"), None).unwrap_or_default();
                let interrupted_tasks =
                    tasks::list_tasks_in_db(&db, Some("interrupted"), None).unwrap_or_default();
                let msgs = agents::list_messages_in_db(&db, None, None, 100).unwrap_or_default();
                let failed_msgs: Vec<_> = msgs
                    .into_iter()
                    .filter(|m| {
                        matches!(
                            m.state.as_str(),
                            "failed" | "expired" | "unsupported_continuation"
                        )
                    })
                    .collect();
                let recent_audit = audit::list_recent_in_db(&db, 50);
                let audit_errors: Vec<_> = recent_audit
                    .into_iter()
                    .filter(|a| {
                        a.outcome != "ok" && a.outcome != "assigned" && a.outcome != "completed"
                    })
                    .collect();
                return Ok((
                    200,
                    json!({
                        "failed_tasks": failed_tasks,
                        "interrupted_tasks": interrupted_tasks,
                        "failed_messages": failed_msgs,
                        "audit_failures": audit_errors,
                    })
                    .to_string(),
                ));
            }
            "/api/metrics" => {
                return Ok((
                    200,
                    serde_json::to_string(&metrics::snapshot_in_db(&db))
                        .unwrap_or_else(|_| "{}".into()),
                ));
            }
            "/api/events/subscriptions" => {
                if !actor.is_admin() {
                    return Ok(json_err(
                        403,
                        "admin access required for /api/events/subscriptions",
                    ));
                }
                return Ok(match mcp_events::list_subscriptions_in_db(&db, None) {
                    Ok(list) => (
                        200,
                        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                    ),
                    Err(e) => io_err_to_http(e),
                });
            }
            "/api/events/deliveries" => {
                if !actor.is_admin() {
                    return Ok(json_err(
                        403,
                        "admin access required for /api/events/deliveries",
                    ));
                }
                let limit = query_param(query, "limit")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(50)
                    .clamp(1, 200);
                return Ok(match mcp_events::list_deliveries_in_db(&db, limit) {
                    Ok(list) => (
                        200,
                        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                    ),
                    Err(e) => io_err_to_http(e),
                });
            }
            _ => {
                if let Some(tid) = path.strip_prefix("/api/tasks/") {
                    return Ok(match tasks::get_task_in_db(&db, tid) {
                        Ok(Some(task)) => {
                            let checkpoints =
                                tasks::list_checkpoints_in_db(&db, tid).unwrap_or_default();
                            (
                                200,
                                serde_json::to_string(&tasks::TaskWithCheckpoints {
                                    task,
                                    checkpoints,
                                })
                                .unwrap_or_else(|_| "{}".into()),
                            )
                        }
                        Ok(None) => json_err(404, format!("unknown task_id: {tid}")),
                        Err(e) => io_err_to_http(e),
                    });
                }
                if let Some(mid) = path.strip_prefix("/api/messages/") {
                    return Ok(match agents::get_message_in_db(&db, mid) {
                        Ok(Some(msg)) => {
                            if !actor.is_admin()
                                && msg.from_agent != actor.name()
                                && msg.to_agent != actor.name()
                            {
                                json_err(403, "unauthorized to view message")
                            } else {
                                (
                                    200,
                                    serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into()),
                                )
                            }
                        }
                        Ok(None) => json_err(404, format!("unknown message_id: {mid}")),
                        Err(e) => io_err_to_http(e),
                    });
                }
                return Ok(json_err(404, format!("unknown API route: {path}")));
            }
        }
    }

    if r.method() != &Method::Post {
        return Ok(json_err(405, "method not allowed"));
    }

    let body = match read_json_body(r)? {
        Ok(v) => v,
        Err((code, msg)) => return Ok(json_err(code, msg)),
    };
    let db = lock.lock().unwrap();

    match path {
        "/api/agents/register" => {
            if !actor.is_admin() {
                return Ok(json_err(403, "only hub admin can register agents"));
            }
            #[derive(Deserialize)]
            struct Req {
                agent_id: String,
                #[serde(default)]
                display_name: String,
                adapter_kind: String,
                #[serde(default)]
                capabilities: Vec<String>,
                #[serde(default)]
                metadata: Value,
                status: Option<String>,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid register payload"));
            };
            Ok(
                match agents::register_agent_in_db(
                    &db,
                    &req.agent_id,
                    &req.display_name,
                    &req.adapter_kind,
                    req.capabilities,
                    if req.metadata.is_null() {
                        json!({})
                    } else {
                        req.metadata
                    },
                    req.status.as_deref(),
                ) {
                    Ok(reg) => (201, serde_json::to_string(&reg).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/agents/status" => {
            #[derive(Deserialize)]
            struct Req {
                agent_id: String,
                status: String,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid status payload"));
            };
            if !actor.is_admin() && actor.name() != req.agent_id {
                return Ok(json_err(403, "agents can only update their own status"));
            }
            Ok(
                match agents::update_agent_status_in_db(&db, &req.agent_id, &req.status) {
                    Ok(a) => (200, serde_json::to_string(&a).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/messages/send" => {
            let Ok(mut req) = serde_json::from_value::<SendMessageInput>(body) else {
                return Ok(json_err(400, "invalid send message payload"));
            };
            if !actor.is_admin() {
                if req.from_agent != actor.name() {
                    return Ok(json_err(403, "from_agent must match authenticated agent"));
                }
            } else if req.from_agent.is_empty() {
                req.from_agent = "admin".into();
            }
            Ok(match agents::send_message_in_db(&db, req) {
                Ok(out) => (200, serde_json::to_string(&out).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/messages/poll" => {
            #[derive(Deserialize)]
            struct Req {
                agent_id: String,
                limit: Option<usize>,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid poll payload"));
            };
            if !actor.is_admin() && actor.name() != req.agent_id {
                return Ok(json_err(403, "agents can only poll their own inbox"));
            }
            Ok(
                match agents::poll_inbox_in_db(&db, &req.agent_id, req.limit.unwrap_or(20)) {
                    Ok(msgs) => (200, serde_json::to_string(&msgs).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/messages/ack" | "/api/messages/start" => {
            #[derive(Deserialize)]
            struct Req {
                message_id: String,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "missing message_id"));
            };
            let res = if path == "/api/messages/ack" {
                agents::ack_message_in_db(&db, &req.message_id, actor.name())
            } else {
                agents::start_message_in_db(&db, &req.message_id, actor.name())
            };
            Ok(match res {
                Ok(m) => (200, serde_json::to_string(&m).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/messages/complete" => {
            #[derive(Deserialize)]
            struct Req {
                message_id: String,
                result: Value,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid complete payload"));
            };
            Ok(
                match agents::complete_message_in_db(&db, &req.message_id, actor.name(), req.result)
                {
                    Ok(m) => (200, serde_json::to_string(&m).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/messages/fail" => {
            #[derive(Deserialize)]
            struct Req {
                message_id: String,
                error: String,
                #[serde(default = "default_true")]
                retryable: bool,
            }
            fn default_true() -> bool {
                true
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid fail payload"));
            };
            Ok(
                match agents::fail_message_in_db(
                    &db,
                    &req.message_id,
                    actor.name(),
                    &req.error,
                    req.retryable,
                ) {
                    Ok(m) => (200, serde_json::to_string(&m).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/sessions/create" => {
            let Ok(req) = serde_json::from_value::<CreateSessionInput>(body) else {
                return Ok(json_err(400, "invalid session create payload"));
            };
            Ok(match sessions::create_session_in_db(&db, req) {
                Ok(s) => (201, serde_json::to_string(&s).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/sessions/route" => {
            let Ok(req) = serde_json::from_value::<RouteSessionInput>(body) else {
                return Ok(json_err(400, "invalid session route payload"));
            };
            Ok(match sessions::route_session_in_db(&db, req) {
                Ok(dec) => (200, serde_json::to_string(&dec).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/gemini/wakeup-preview" => {
            #[derive(Deserialize)]
            struct Req {
                message_id: String,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "missing message_id"));
            };
            let msg = match agents::get_message_in_db(&db, &req.message_id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return Ok(json_err(
                        404,
                        format!("unknown message_id: {}", req.message_id),
                    ))
                }
                Err(e) => return Ok(io_err_to_http(e)),
            };
            if !actor.is_admin() && msg.from_agent != actor.name() && msg.to_agent != actor.name() {
                return Ok(json_err(403, "unauthorized for message"));
            }
            let notif = adapters::build_gemini_gmail_wakeup(
                &msg.to_agent,
                &msg.message_id,
                &msg.correlation_id,
            );
            Ok((200, serde_json::to_string(&notif).unwrap()))
        }
        "/api/sessions/wakeup" => {
            #[derive(Deserialize)]
            struct Req {
                agent_id: String,
                adapter_kind: String,
                message_id: String,
                correlation_id: String,
                reason: String,
                target_ref: Option<String>,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid wakeup payload"));
            };
            Ok(
                match sessions::wake_up_in_db(
                    &db,
                    &req.agent_id,
                    &req.adapter_kind,
                    &req.message_id,
                    &req.correlation_id,
                    &req.reason,
                    req.target_ref.as_deref(),
                ) {
                    Ok(res) => (200, serde_json::to_string(&res).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/tasks/create" => {
            let Ok(req) = serde_json::from_value::<CreateTaskInput>(body) else {
                return Ok(json_err(400, "invalid task create payload"));
            };
            if !actor.is_admin() && req.owner_agent != actor.name() {
                return Ok(json_err(403, "owner_agent must match authenticated agent"));
            }
            Ok(match tasks::create_task_in_db(&db, req) {
                Ok(t) => (201, serde_json::to_string(&t).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/tasks/assign" => {
            #[derive(Deserialize)]
            struct Req {
                task_id: String,
                assigned_agent: String,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid task assign payload"));
            };
            Ok(
                match tasks::assign_task_in_db(&db, &req.task_id, &req.assigned_agent, actor.name())
                {
                    Ok(t) => (200, serde_json::to_string(&t).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/tasks/transition" => {
            let Ok(req) = serde_json::from_value::<TransitionTaskInput>(body) else {
                return Ok(json_err(400, "invalid task transition payload"));
            };
            Ok(match tasks::transition_task_in_db(&db, req, actor.name()) {
                Ok(t) => (200, serde_json::to_string(&t).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/tasks/checkpoint" => {
            let Ok(req) = serde_json::from_value::<SaveCheckpointInput>(body) else {
                return Ok(json_err(400, "invalid checkpoint payload"));
            };
            Ok(match tasks::save_checkpoint_in_db(&db, req, actor.name()) {
                Ok(c) => (201, serde_json::to_string(&c).unwrap()),
                Err(e) => io_err_to_http(e),
            })
        }
        "/api/tasks/recover" => {
            #[derive(Deserialize)]
            struct Req {
                task_id: String,
                agent_id: String,
            }
            let Ok(req) = serde_json::from_value::<Req>(body) else {
                return Ok(json_err(400, "invalid task recover payload"));
            };
            if !actor.is_admin() && actor.name() != req.agent_id {
                return Ok(json_err(403, "agent can only recover tasks for itself"));
            }
            Ok(
                match tasks::recover_task_in_db(&db, &req.task_id, &req.agent_id) {
                    Ok(twc) => (200, serde_json::to_string(&twc).unwrap()),
                    Err(e) => io_err_to_http(e),
                },
            )
        }
        "/api/tasks/reconcile" => {
            if !actor.is_admin() {
                return Ok(json_err(
                    403,
                    "admin access required for /api/tasks/reconcile",
                ));
            }
            Ok(match tasks::detect_abandoned_tasks_in_db(&db) {
                Ok(abandoned) => (200, json!({ "abandoned_tasks": abandoned }).to_string()),
                Err(e) => io_err_to_http(e),
            })
        }
        _ => Ok(json_err(404, format!("unknown API route: {path}"))),
    }
}
