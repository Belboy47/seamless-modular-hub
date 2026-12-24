use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterCapabilities {
    pub receive_messages: bool,
    pub send_messages: bool,
    pub async_wakeup: bool,
    pub session_continuation: bool,
    pub streaming: bool,
    pub cancellation: bool,
    pub health_check: bool,
    pub reconnection: bool,
    pub concurrent_execution: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterHealth {
    pub kind: String,
    pub available: bool,
    pub mode: String,
    pub detail: String,
    pub capabilities: AdapterCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeupRequest {
    pub agent_id: String,
    pub message_id: String,
    pub correlation_id: String,
    pub reason: String,
    pub target_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WakeupResult {
    Triggered { trigger_id: String, note: String },
    Unsupported { reason: String },
    Unavailable { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRouteRequest {
    pub agent_id: String,
    pub smh_session_id: String,
    pub expected_external_id: Option<String>,
    pub observed_external_id: Option<String>,
    pub message_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SessionRouteOutcome {
    Continued {
        external_session_id: String,
    },
    UnsupportedContinuation {
        reason: String,
        created_new_external_id: Option<String>,
    },
    Unavailable {
        reason: String,
    },
    BindingMismatch {
        expected: String,
        actual: String,
        reason: String,
    },
}

pub trait AgentAdapter: Send + Sync {
    fn kind(&self) -> &'static str;
    fn capabilities(&self) -> AdapterCapabilities;
    fn health_check(&self) -> AdapterHealth;
    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult;
    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome;
}

pub struct LocalCliAdapter {
    pub cli_kind: &'static str,
}

impl AgentAdapter for LocalCliAdapter {
    fn kind(&self) -> &'static str {
        self.cli_kind
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: true,
            session_continuation: true,
            streaming: true,
            cancellation: true,
            health_check: true,
            reconnection: true,
            concurrent_execution: true,
        }
    }

    fn health_check(&self) -> AdapterHealth {
        AdapterHealth {
            kind: self.cli_kind.into(),
            available: true,
            mode: "local_cli_interface".into(),
            detail: "Supports explicit session ID continuation via local CLI resume flags.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Triggered {
            trigger_id: format!("cli-wake-{}-{}", req.agent_id, req.message_id),
            note: "Local CLI wake-up signal queued for agent runner.".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        match (&req.expected_external_id, &req.observed_external_id) {
            (Some(exp), Some(obs)) if exp != obs => SessionRouteOutcome::BindingMismatch {
                expected: exp.clone(),
                actual: obs.clone(),
                reason: "Observed external session ID does not match bound SMH session.".into(),
            },
            (Some(exp), _) => SessionRouteOutcome::Continued {
                external_session_id: exp.clone(),
            },
            (None, Some(obs)) => SessionRouteOutcome::Continued {
                external_session_id: obs.clone(),
            },
            (None, None) => SessionRouteOutcome::Continued {
                external_session_id: format!("{}:{}", self.cli_kind, req.smh_session_id),
            },
        }
    }
}

pub struct McpAdapter;

impl AgentAdapter for McpAdapter {
    fn kind(&self) -> &'static str {
        "mcp"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: false,
            session_continuation: true,
            streaming: true,
            cancellation: false,
            health_check: true,
            reconnection: true,
            concurrent_execution: true,
        }
    }

    fn health_check(&self) -> AdapterHealth {
        AdapterHealth {
            kind: "mcp".into(),
            available: true,
            mode: "live".into(),
            detail: "MCP Streamable HTTP adapter; uses MCP-Session-Id for session continuity; no server-push async wake-up.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, _req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Unsupported {
            reason:
                "MCP clients initiate requests; hub cannot asynchronously wake an idle MCP client."
                    .into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        match (&req.expected_external_id, &req.observed_external_id) {
            (Some(exp), Some(obs)) if exp != obs => SessionRouteOutcome::BindingMismatch {
                expected: exp.clone(),
                actual: obs.clone(),
                reason: "MCP-Session-Id mismatch for bound SMH session.".into(),
            },
            (Some(exp), _) => SessionRouteOutcome::Continued {
                external_session_id: exp.clone(),
            },
            (None, Some(obs)) => SessionRouteOutcome::Continued {
                external_session_id: obs.clone(),
            },
            (None, None) => SessionRouteOutcome::Unavailable {
                reason: "No active MCP-Session-Id bound yet; waiting for client reconnect.".into(),
            },
        }
    }
}

/// Models GitHub event-based wake-up (verified by SMH-GH-ACK-001 / PR #1 SMH-WAKE-TEST-007):
/// wake-up triggers processing, but does NOT resume an existing ChatGPT conversation.
pub struct GitHubEventAdapter;

impl AgentAdapter for GitHubEventAdapter {
    fn kind(&self) -> &'static str {
        "github_events"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: true,
            session_continuation: false,
            streaming: false,
            cancellation: false,
            health_check: true,
            reconnection: true,
            concurrent_execution: true,
        }
    }

    fn health_check(&self) -> AdapterHealth {
        AdapterHealth {
            kind: "github_events".into(),
            available: true,
            mode: "mock_verified_contract".into(),
            detail: "Async wake-up supported via PR/issue triggers (SMH-GH-ACK-001), but existing-conversation continuation is unsupported.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Triggered {
            trigger_id: format!("gh-wake-{}", req.message_id),
            note: "GitHub event wake-up recorded (note: spawns a new external conversation, does not resume existing session).".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        SessionRouteOutcome::UnsupportedContinuation {
            reason: "GitHub event trigger starts a new external conversation rather than resuming an existing session; message preserved in SMH.".into(),
            created_new_external_id: req.observed_external_id.clone(),
        }
    }
}

pub struct AgentRelayAdapter;

impl AgentAdapter for AgentRelayAdapter {
    fn kind(&self) -> &'static str {
        "agent_relay"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: true,
            session_continuation: false,
            streaming: false,
            cancellation: false,
            health_check: true,
            reconnection: true,
            concurrent_execution: true,
        }
    }

    fn health_check(&self) -> AdapterHealth {
        AdapterHealth {
            kind: "agent_relay".into(),
            available: false,
            mode: "mock".into(),
            detail:
                "Functional mock adapter; live Agent Relay credentials/endpoint not configured."
                    .into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, _req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Unavailable {
            reason: "Agent Relay live endpoint not configured in this environment.".into(),
        }
    }

    fn route_session(&self, _req: &SessionRouteRequest) -> SessionRouteOutcome {
        SessionRouteOutcome::Unavailable {
            reason: "Agent Relay session continuation not configured or verified.".into(),
        }
    }
}

pub struct WebhookAdapter;

impl AgentAdapter for WebhookAdapter {
    fn kind(&self) -> &'static str {
        "webhook"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: true,
            session_continuation: false,
            streaming: false,
            cancellation: false,
            health_check: true,
            reconnection: false,
            concurrent_execution: true,
        }
    }

    fn health_check(&self) -> AdapterHealth {
        AdapterHealth {
            kind: "webhook".into(),
            available: true,
            mode: "mock".into(),
            detail: "Generic HTTP/webhook adapter interface; stateless delivery without guaranteed session continuation.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Triggered {
            trigger_id: format!("wh-{}", req.message_id),
            note: "Webhook wake-up event prepared.".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        SessionRouteOutcome::UnsupportedContinuation {
            reason: "Generic webhook adapter does not guarantee existing-session continuation."
                .into(),
            created_new_external_id: req.observed_external_id.clone(),
        }
    }
}

pub struct MockAgentAdapter {
    pub supports_continuation: bool,
}

impl AgentAdapter for MockAgentAdapter {
    fn kind(&self) -> &'static str {
        if self.supports_continuation {
            "mock"
        } else {
            "mock_no_continue"
        }
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            receive_messages: true,
            send_messages: true,
            async_wakeup: true,
            session_continuation: self.supports_continuation,
            streaming: false,
            cancellation: true,
            health_check: true,
            reconnection: true,
            concurrent_execution: true,
        }
    }

    fn health_check(&self) -> AdapterHealth {
        AdapterHealth {
            kind: self.kind().into(),
            available: true,
            mode: "mock".into(),
            detail: if self.supports_continuation {
                "Simulated adapter supporting deterministic session continuation.".into()
            } else {
                "Simulated adapter modeling unsupported session continuation.".into()
            },
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Triggered {
            trigger_id: format!("mock-wake-{}", req.message_id),
            note: "Mock wake-up acknowledged.".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        if !self.supports_continuation {
            return SessionRouteOutcome::UnsupportedContinuation {
                reason: "Adapter does not support resuming existing sessions.".into(),
                created_new_external_id: req.observed_external_id.clone(),
            };
        }
        match (&req.expected_external_id, &req.observed_external_id) {
            (Some(exp), Some(obs)) if exp != obs => SessionRouteOutcome::BindingMismatch {
                expected: exp.clone(),
                actual: obs.clone(),
                reason: "External session diverged from bound SMH session.".into(),
            },
            (Some(exp), _) => SessionRouteOutcome::Continued {
                external_session_id: exp.clone(),
            },
            (None, Some(obs)) => SessionRouteOutcome::Continued {
                external_session_id: obs.clone(),
            },
            (None, None) => SessionRouteOutcome::Continued {
                external_session_id: format!("mock-ext-{}", req.smh_session_id),
            },
        }
    }
}

pub fn resolve_adapter(kind: &str) -> Option<Box<dyn AgentAdapter>> {
    match kind {
        "codex_cli" => Some(Box::new(LocalCliAdapter {
            cli_kind: "codex_cli",
        })),
        "gemini_cli" => Some(Box::new(LocalCliAdapter {
            cli_kind: "gemini_cli",
        })),
        "local_cli" => Some(Box::new(LocalCliAdapter {
            cli_kind: "local_cli",
        })),
        "mcp" => Some(Box::new(McpAdapter)),
        "github_events" => Some(Box::new(GitHubEventAdapter)),
        "agent_relay" => Some(Box::new(AgentRelayAdapter)),
        "webhook" => Some(Box::new(WebhookAdapter)),
        "mock" => Some(Box::new(MockAgentAdapter {
            supports_continuation: true,
        })),
        "mock_no_continue" => Some(Box::new(MockAgentAdapter {
            supports_continuation: false,
        })),
        _ => None,
    }
}

pub fn list_adapters() -> Value {
    let kinds = [
        "codex_cli",
        "gemini_cli",
        "local_cli",
        "mcp",
        "github_events",
        "agent_relay",
        "webhook",
        "mock",
        "mock_no_continue",
    ];
    let healths: Vec<AdapterHealth> = kinds
        .iter()
        .filter_map(|k| resolve_adapter(k).map(|a| a.health_check()))
        .collect();
    serde_json::to_value(healths).unwrap_or(Value::Array(Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_adapter_never_silently_treats_new_conversation_as_continuation() {
        let adapter = resolve_adapter("github_events").unwrap();
        assert!(adapter.capabilities().async_wakeup);
        assert!(!adapter.capabilities().session_continuation);

        let wake = adapter.wake_up(&WakeupRequest {
            agent_id: "chatgpt-gh".into(),
            message_id: "msg-1".into(),
            correlation_id: "corr-1".into(),
            reason: "PR #1 SMH-WAKE-TEST-007".into(),
            target_ref: Some("pr/1".into()),
        });
        assert!(matches!(wake, WakeupResult::Triggered { .. }));

        let route = adapter.route_session(&SessionRouteRequest {
            agent_id: "chatgpt-gh".into(),
            smh_session_id: "sess-1".into(),
            expected_external_id: Some("conv-original".into()),
            observed_external_id: Some("conv-brand-new".into()),
            message_id: Some("msg-1".into()),
        });
        assert!(matches!(
            route,
            SessionRouteOutcome::UnsupportedContinuation { .. }
        ));
    }

    #[test]
    fn local_cli_adapter_detects_binding_mismatch() {
        let adapter = resolve_adapter("codex_cli").unwrap();
        let route = adapter.route_session(&SessionRouteRequest {
            agent_id: "codex-1".into(),
            smh_session_id: "sess-a".into(),
            expected_external_id: Some("ext-1".into()),
            observed_external_id: Some("ext-2".into()),
            message_id: None,
        });
        assert!(matches!(route, SessionRouteOutcome::BindingMismatch { .. }));
    }
}
