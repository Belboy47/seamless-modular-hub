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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BindingState {
    Claimed,
    Unverified,
    Verified,
    Mismatched,
}

impl BindingState {
    pub fn as_str(self) -> &'static str {
        match self {
            BindingState::Claimed => "claimed",
            BindingState::Unverified => "unverified",
            BindingState::Verified => "verified",
            BindingState::Mismatched => "mismatched",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContinuationEvidence {
    pub kind: String,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeupRequest {
    pub agent_id: String,
    pub message_id: String,
    pub correlation_id: String,
    pub reason: String,
    pub target_ref: Option<String>,
}

/// Strictly distinguishes live external delivery from simulated/mock wake-ups
/// so test or interface stubs can never be mistaken for live external delivery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WakeupResult {
    LiveTriggered {
        trigger_id: String,
        channel: String,
        note: String,
    },
    Simulated {
        trigger_id: String,
        adapter_mode: String,
        note: String,
    },
    Unsupported {
        reason: String,
    },
    Unavailable {
        reason: String,
    },
}

/// Separates all five session/routing identifiers:
/// 1. agent_id (agent identity)
/// 2. smh_session_id (SMH logical session ID)
/// 3. mcp_transport_session_id (MCP-Session-Id HTTP transport handle, NOT a provider conversation)
/// 4. event_subscription_id (MCP Events webhook subscription ID)
/// 5. expected/observed provider_thread_id (provider conversation or task thread ID)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRouteRequest {
    pub agent_id: String,
    pub smh_session_id: String,
    pub mcp_transport_session_id: Option<String>,
    pub event_subscription_id: Option<String>,
    pub expected_provider_thread_id: Option<String>,
    pub observed_provider_thread_id: Option<String>,
    pub evidence: Option<ContinuationEvidence>,
    pub message_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SessionRouteOutcome {
    Continued {
        provider_thread_id: String,
        binding_state: BindingState,
        evidence_kind: String,
    },
    UnverifiedContinuation {
        binding_state: BindingState,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        observed_provider_thread_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mcp_transport_session_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        event_subscription_id: Option<String>,
    },
    UnsupportedContinuation {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        created_new_provider_thread_id: Option<String>,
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

/// Sanitized Gmail wake-up notification for Gemini Web Tasks.
/// Contains ONLY opaque identifiers (never task contents or credentials).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GmailWakeupNotification {
    pub subject: String,
    pub body: String,
    pub opaque_message_id: String,
    pub correlation_id: String,
    pub target_agent_id: String,
    pub contains_payload: bool,
}

pub fn build_gemini_gmail_wakeup(
    agent_id: &str,
    message_id: &str,
    correlation_id: &str,
) -> GmailWakeupNotification {
    let subject = format!("[SMH-WAKE] message:{message_id}");
    let body = format!(
        "SMH wake-up signal (metadata only; no task payload or credentials included).\n\
         target_agent_id: {agent_id}\n\
         smh_message_id: {message_id}\n\
         correlation_id: {correlation_id}\n\
         action: Retrieve the message via the authenticated SMH MCP connector (smh_get_message), \
         acknowledge it (smh_ack_message), execute the authorized work, and submit the correlated result (smh_complete_message)."
    );
    GmailWakeupNotification {
        subject,
        body,
        opaque_message_id: message_id.to_string(),
        correlation_id: correlation_id.to_string(),
        target_agent_id: agent_id.to_string(),
        contains_payload: false,
    }
}

pub trait AgentAdapter: Send + Sync {
    fn kind(&self) -> &'static str;
    fn capabilities(&self) -> AdapterCapabilities;
    fn health_check(&self) -> AdapterHealth;
    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult;
    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome;
}

fn check_verified_thread_route(
    req: &SessionRouteRequest,
    accepted_evidence_kinds: &[&str],
    provider_label: &str,
) -> SessionRouteOutcome {
    if let (Some(exp), Some(obs)) = (
        &req.expected_provider_thread_id,
        &req.observed_provider_thread_id,
    ) {
        if exp != obs {
            return SessionRouteOutcome::BindingMismatch {
                expected: exp.clone(),
                actual: obs.clone(),
                reason: format!(
                    "Observed {provider_label} thread ID does not match bound SMH session."
                ),
            };
        }
    }

    let Some(obs) = req.observed_provider_thread_id.as_ref() else {
        let state = if req.expected_provider_thread_id.is_some() {
            BindingState::Claimed
        } else {
            BindingState::Unverified
        };
        return SessionRouteOutcome::UnverifiedContinuation {
            binding_state: state,
            reason: format!(
                "No observed {provider_label} thread ID or continuation evidence; expected ID alone does not prove continuation."
            ),
            observed_provider_thread_id: None,
            mcp_transport_session_id: req.mcp_transport_session_id.clone(),
            event_subscription_id: req.event_subscription_id.clone(),
        };
    };

    if let Some(ev) = &req.evidence {
        if ev.verified && accepted_evidence_kinds.iter().any(|k| *k == ev.kind) {
            return SessionRouteOutcome::Continued {
                provider_thread_id: obs.clone(),
                binding_state: BindingState::Verified,
                evidence_kind: ev.kind.clone(),
            };
        }
    }

    SessionRouteOutcome::UnverifiedContinuation {
        binding_state: BindingState::Claimed,
        reason: format!(
            "Observed {provider_label} thread ID '{obs}' is claimed but lacks verified provider continuation evidence."
        ),
        observed_provider_thread_id: Some(obs.clone()),
        mcp_transport_session_id: req.mcp_transport_session_id.clone(),
        event_subscription_id: req.event_subscription_id.clone(),
    }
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
            detail: "Interface adapter for local CLI agents; requires explicit CLI resume confirmation evidence to mark continuation verified.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Simulated {
            trigger_id: format!("sim-cli-wake-{}-{}", req.agent_id, req.message_id),
            adapter_mode: "local_cli_interface".into(),
            note: "Simulated local CLI wake-up signal (no live external CLI process spawned)."
                .into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        check_verified_thread_route(
            req,
            &["cli_resume_confirmed", "local_cli_session_ack"],
            self.cli_kind,
        )
    }
}

/// Base MCP Streamable HTTP adapter.
/// MCP-Session-Id is a transport session handle only, NOT a provider conversation ID.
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
            session_continuation: false,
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
            mode: "live_transport".into(),
            detail: "MCP Streamable HTTP transport; MCP-Session-Id tracks transport only and does not prove provider conversation continuity.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, _req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Unsupported {
            reason: "Base MCP request-response transport cannot asynchronously wake an idle client; use chatgpt_mcp_events or gemini_web_tasks.".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        if let (Some(exp), Some(obs)) = (
            &req.expected_provider_thread_id,
            &req.observed_provider_thread_id,
        ) {
            if exp != obs {
                return SessionRouteOutcome::BindingMismatch {
                    expected: exp.clone(),
                    actual: obs.clone(),
                    reason: "Observed provider thread ID diverged from bound SMH session.".into(),
                };
            }
        }
        SessionRouteOutcome::UnverifiedContinuation {
            binding_state: if req.observed_provider_thread_id.is_some()
                || req.expected_provider_thread_id.is_some()
            {
                BindingState::Claimed
            } else {
                BindingState::Unverified
            },
            reason: "MCP-Session-Id identifies an MCP HTTP transport session, not a provider conversation; provider-level continuation cannot be verified by transport alone.".into(),
            observed_provider_thread_id: req.observed_provider_thread_id.clone(),
            mcp_transport_session_id: req.mcp_transport_session_id.clone(),
            event_subscription_id: req.event_subscription_id.clone(),
        }
    }
}

/// Native MCP Events adapter for eligible ChatGPT Web/Work conversations.
/// Uses webhook subscriptions (`events/subscribe`) signed with Standard Webhooks.
/// Because ChatGPT does not expose its internal conversation ID to the MCP server,
/// delivery to a verified `event_subscription_id` is distinct from verified conversation continuity.
pub struct ChatGptMcpEventsAdapter;

impl AgentAdapter for ChatGptMcpEventsAdapter {
    fn kind(&self) -> &'static str {
        "chatgpt_mcp_events"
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
            kind: "chatgpt_mcp_events".into(),
            available: true,
            mode: "live_mcp_events".into(),
            detail: "Native MCP Events webhook adapter for eligible ChatGPT chats (events/list, events/subscribe, events/unsubscribe + Standard Webhooks).".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        if req.target_ref.as_deref() == Some("simulate") {
            return WakeupResult::Simulated {
                trigger_id: format!("sim-mcp-evt-{}", req.message_id),
                adapter_mode: "simulated_mcp_events".into(),
                note: "Simulated MCP Event wake-up (no live external webhook POST dispatched)."
                    .into(),
            };
        }
        WakeupResult::Unavailable {
            reason: "Use an active verified MCP Events subscription (events/subscribe) to dispatch live signed webhooks to ChatGPT.".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        if let (Some(exp), Some(obs)) = (
            &req.expected_provider_thread_id,
            &req.observed_provider_thread_id,
        ) {
            if exp != obs {
                return SessionRouteOutcome::BindingMismatch {
                    expected: exp.clone(),
                    actual: obs.clone(),
                    reason: "Observed ChatGPT conversation ID diverged from bound SMH session."
                        .into(),
                };
            }
        }
        if let (Some(obs), Some(ev)) = (&req.observed_provider_thread_id, &req.evidence) {
            if ev.verified && ev.kind == "chatgpt_conversation_verified" {
                return SessionRouteOutcome::Continued {
                    provider_thread_id: obs.clone(),
                    binding_state: BindingState::Verified,
                    evidence_kind: ev.kind.clone(),
                };
            }
        }
        SessionRouteOutcome::UnverifiedContinuation {
            binding_state: if req.event_subscription_id.is_some()
                || req.observed_provider_thread_id.is_some()
            {
                BindingState::Claimed
            } else {
                BindingState::Unverified
            },
            reason: "MCP Events subscription ID routes webhooks to ChatGPT, but the MCP server cannot independently verify ChatGPT conversation continuity without explicit client evidence.".into(),
            observed_provider_thread_id: req.observed_provider_thread_id.clone(),
            mcp_transport_session_id: req.mcp_transport_session_id.clone(),
            event_subscription_id: req.event_subscription_id.clone(),
        }
    }
}

/// Dedicated Gemini Web Tasks adapter (independent from gemini_cli).
/// Workflow: SMH persists message -> optional opaque-ID Gmail wake-up ->
/// Gemini Task Gmail monitor triggers -> Gemini fetches via authenticated SMH MCP connector ->
/// acknowledges, executes authorized work, and submits correlated result.
/// Does NOT claim original task-thread preservation until externally verified.
pub struct GeminiWebTasksAdapter;

impl AgentAdapter for GeminiWebTasksAdapter {
    fn kind(&self) -> &'static str {
        "gemini_web_tasks"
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
            kind: "gemini_web_tasks".into(),
            available: true,
            mode: "gmail_monitor_and_mcp".into(),
            detail: "Gemini Web Tasks adapter (independent from gemini_cli). Uses opaque-ID Gmail wake-up + authenticated MCP fetch; thread preservation unverified until live tested.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        let notif = build_gemini_gmail_wakeup(&req.agent_id, &req.message_id, &req.correlation_id);
        if req.target_ref.as_deref() == Some("simulate") {
            return WakeupResult::Simulated {
                trigger_id: format!("sim-gmail-wake-{}", req.message_id),
                adapter_mode: "gemini_web_tasks_simulated".into(),
                note: format!(
                    "Simulated opaque-ID Gmail wake-up prepared (subject='{}', no live email sent).",
                    notif.subject
                ),
            };
        }
        WakeupResult::Unavailable {
            reason: format!(
                "No live Gmail outbound transport configured in SMH; opaque wake-up descriptor prepared (subject='{}') for authorized external send or manual live test.",
                notif.subject
            ),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        if let (Some(exp), Some(obs)) = (
            &req.expected_provider_thread_id,
            &req.observed_provider_thread_id,
        ) {
            if exp != obs {
                return SessionRouteOutcome::BindingMismatch {
                    expected: exp.clone(),
                    actual: obs.clone(),
                    reason: "Observed Gemini task thread ID diverged from bound SMH session."
                        .into(),
                };
            }
        }
        if let (Some(obs), Some(ev)) = (&req.observed_provider_thread_id, &req.evidence) {
            if ev.verified && ev.kind == "gemini_task_thread_verified" {
                return SessionRouteOutcome::Continued {
                    provider_thread_id: obs.clone(),
                    binding_state: BindingState::Verified,
                    evidence_kind: ev.kind.clone(),
                };
            }
        }
        SessionRouteOutcome::UnverifiedContinuation {
            binding_state: if req.observed_provider_thread_id.is_some()
                || req.expected_provider_thread_id.is_some()
            {
                BindingState::Claimed
            } else {
                BindingState::Unverified
            },
            reason: "Gemini Web Tasks thread continuity across Gmail monitor triggers is unverified until confirmed by live testing; message preserved.".into(),
            observed_provider_thread_id: req.observed_provider_thread_id.clone(),
            mcp_transport_session_id: req.mcp_transport_session_id.clone(),
            event_subscription_id: req.event_subscription_id.clone(),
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
            detail: "Async wake-up contract verified via PR/issue triggers (SMH-GH-ACK-001), but existing-conversation continuation is unsupported.".into(),
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Simulated {
            trigger_id: format!("sim-gh-wake-{}", req.message_id),
            adapter_mode: "mock_verified_contract".into(),
            note: "Simulated GitHub event wake-up recorded (note: live GitHub triggers spawn a new external conversation and do not resume existing sessions).".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        SessionRouteOutcome::UnsupportedContinuation {
            reason: "GitHub event trigger starts a new external conversation rather than resuming an existing session; message preserved in SMH.".into(),
            created_new_provider_thread_id: req.observed_provider_thread_id.clone(),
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
        WakeupResult::Simulated {
            trigger_id: format!("sim-wh-{}", req.message_id),
            adapter_mode: "mock".into(),
            note: "Simulated generic webhook wake-up prepared (no live HTTP request sent).".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        SessionRouteOutcome::UnsupportedContinuation {
            reason: "Generic webhook adapter does not guarantee existing-session continuation."
                .into(),
            created_new_provider_thread_id: req.observed_provider_thread_id.clone(),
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
                "Simulated adapter requiring explicit mock continuation evidence.".into()
            } else {
                "Simulated adapter modeling unsupported session continuation.".into()
            },
            capabilities: self.capabilities(),
        }
    }

    fn wake_up(&self, req: &WakeupRequest) -> WakeupResult {
        WakeupResult::Simulated {
            trigger_id: format!("sim-mock-wake-{}", req.message_id),
            adapter_mode: "mock".into(),
            note: "Simulated mock wake-up acknowledged (never live external delivery).".into(),
        }
    }

    fn route_session(&self, req: &SessionRouteRequest) -> SessionRouteOutcome {
        if !self.supports_continuation {
            return SessionRouteOutcome::UnsupportedContinuation {
                reason: "Adapter does not support resuming existing sessions.".into(),
                created_new_provider_thread_id: req.observed_provider_thread_id.clone(),
            };
        }
        check_verified_thread_route(req, &["mock_verified"], "mock")
    }
}

pub fn resolve_adapter(kind: &str) -> Option<Box<dyn AgentAdapter>> {
    match kind {
        "chatgpt_mcp_events" => Some(Box::new(ChatGptMcpEventsAdapter)),
        "gemini_web_tasks" => Some(Box::new(GeminiWebTasksAdapter)),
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
        "chatgpt_mcp_events",
        "gemini_web_tasks",
        "mcp",
        "codex_cli",
        "gemini_cli",
        "local_cli",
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
        assert!(matches!(wake, WakeupResult::Simulated { .. }));

        let route = adapter.route_session(&SessionRouteRequest {
            agent_id: "chatgpt-gh".into(),
            smh_session_id: "sess-1".into(),
            mcp_transport_session_id: None,
            event_subscription_id: None,
            expected_provider_thread_id: Some("conv-original".into()),
            observed_provider_thread_id: Some("conv-brand-new".into()),
            evidence: None,
            message_id: Some("msg-1".into()),
        });
        assert!(matches!(
            route,
            SessionRouteOutcome::UnsupportedContinuation { .. }
        ));
    }

    #[test]
    fn mcp_transport_session_id_never_proves_provider_conversation_continuation() {
        let adapter = resolve_adapter("mcp").unwrap();
        assert!(!adapter.capabilities().session_continuation);

        let route = adapter.route_session(&SessionRouteRequest {
            agent_id: "chatgpt-web".into(),
            smh_session_id: "sess-mcp-1".into(),
            mcp_transport_session_id: Some("mcp-transport-abc".into()),
            event_subscription_id: None,
            expected_provider_thread_id: Some("conv-1".into()),
            observed_provider_thread_id: None,
            evidence: None,
            message_id: Some("msg-2".into()),
        });
        assert!(matches!(
            route,
            SessionRouteOutcome::UnverifiedContinuation {
                binding_state: BindingState::Claimed,
                ..
            }
        ));
    }

    #[test]
    fn local_cli_requires_verified_evidence_and_detects_mismatch() {
        let adapter = resolve_adapter("codex_cli").unwrap();
        // Expected ID alone without observed/evidence MUST NOT return Continued
        let unverified = adapter.route_session(&SessionRouteRequest {
            agent_id: "codex-1".into(),
            smh_session_id: "sess-a".into(),
            mcp_transport_session_id: None,
            event_subscription_id: None,
            expected_provider_thread_id: Some("ext-1".into()),
            observed_provider_thread_id: None,
            evidence: None,
            message_id: None,
        });
        assert!(matches!(
            unverified,
            SessionRouteOutcome::UnverifiedContinuation {
                binding_state: BindingState::Claimed,
                ..
            }
        ));

        // Observed mismatch -> BindingMismatch
        let mismatch = adapter.route_session(&SessionRouteRequest {
            agent_id: "codex-1".into(),
            smh_session_id: "sess-a".into(),
            mcp_transport_session_id: None,
            event_subscription_id: None,
            expected_provider_thread_id: Some("ext-1".into()),
            observed_provider_thread_id: Some("ext-2".into()),
            evidence: None,
            message_id: None,
        });
        assert!(matches!(
            mismatch,
            SessionRouteOutcome::BindingMismatch { .. }
        ));

        // Matching observed + verified evidence -> Continued
        let ok = adapter.route_session(&SessionRouteRequest {
            agent_id: "codex-1".into(),
            smh_session_id: "sess-a".into(),
            mcp_transport_session_id: None,
            event_subscription_id: None,
            expected_provider_thread_id: Some("ext-1".into()),
            observed_provider_thread_id: Some("ext-1".into()),
            evidence: Some(ContinuationEvidence {
                kind: "cli_resume_confirmed".into(),
                verified: true,
                detail: Some("codex resume ext-1".into()),
            }),
            message_id: None,
        });
        assert!(matches!(
            ok,
            SessionRouteOutcome::Continued {
                binding_state: BindingState::Verified,
                ..
            }
        ));
    }

    #[test]
    fn gemini_web_tasks_is_independent_uses_opaque_email_and_does_not_claim_continuation() {
        let adapter = resolve_adapter("gemini_web_tasks").unwrap();
        assert_eq!(adapter.kind(), "gemini_web_tasks");
        assert!(adapter.capabilities().async_wakeup);
        assert!(!adapter.capabilities().session_continuation);

        let notif = build_gemini_gmail_wakeup("gemini-web-1", "msg-opaque-99", "corr-99");
        assert!(!notif.contains_payload);
        assert!(notif.subject.contains("msg-opaque-99"));
        assert!(notif.body.contains("msg-opaque-99"));
        assert!(!notif.body.contains("Bearer"));
        assert!(!notif.body.contains("smh_ag_"));

        let wake = adapter.wake_up(&WakeupRequest {
            agent_id: "gemini-web-1".into(),
            message_id: "msg-opaque-99".into(),
            correlation_id: "corr-99".into(),
            reason: "new message".into(),
            target_ref: Some("simulate".into()),
        });
        assert!(matches!(wake, WakeupResult::Simulated { .. }));

        let route = adapter.route_session(&SessionRouteRequest {
            agent_id: "gemini-web-1".into(),
            smh_session_id: "sess-gem-1".into(),
            mcp_transport_session_id: Some("mcp-sid-1".into()),
            event_subscription_id: None,
            expected_provider_thread_id: Some("gem-task-1".into()),
            observed_provider_thread_id: Some("gem-task-1".into()),
            evidence: None,
            message_id: Some("msg-opaque-99".into()),
        });
        assert!(matches!(
            route,
            SessionRouteOutcome::UnverifiedContinuation {
                binding_state: BindingState::Claimed,
                ..
            }
        ));
    }
}
