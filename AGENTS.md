# SMH — Fundamental Project Rules

These are mandatory project requirements established by Sina. They apply before every SMH-related assignment, proposal, architectural decision, implementation and review.

## Rule 1 — SMH is exclusively a tool

SMH is a passive, modular extension of external AI systems. It provides connectivity, communication and execution capabilities without possessing intelligence or independently making semantic decisions.

All reasoning, planning, judgment, interpretation, task delegation and selection of objectives belong to external AIs or the human operator. SMH must not independently initiate AI workflows, call models to reason, or decide what work should be performed.

Deterministic execution, validation, synchronization, queues, caching, bounded mechanical condition checks and batches, error handling and resource management are permitted when serving explicitly requested operations. All plugins must preserve this boundary.

## Rule 2 — Research and reuse before implementation

Before proposing, implementing or delegating any new feature, idea or substantial improvement, research existing solutions on GitHub and other relevant credible sources. Examine actual implementations, official documentation and libraries rather than merely their descriptions.

Determine whether to reuse an established implementation directly, integrate a dependency or backend, adapt a portion, or independently implement an established approach. Prefer mature reusable code whenever it offers meaningful quality, performance, maintainability or development-time benefits. For simple features, independent implementation may be justified; as complexity increases, give progressively greater weight to reuse. Consider fit, portability, dependencies, maintenance, performance, reliability, license, model-weight terms and required attribution. Do not reject reuse merely because the code is external or because we already invested time developing our own alternative.

Before implementing, record the candidates examined, reuse decision and justification; benchmark when evidence is needed. Reuse existing relevant research after validating its applicability rather than repeating it unnecessarily. Never reinvent established technology without a justified engineering reason.

## Orchestrator responsibility

ChatGPT is responsible for enforcing all three rules before delegating work and when reviewing results. Every assignment starts by applying these rules; every implementation report identifies the research, reuse decision and architectural compliance. Do not approve work that violates the passive-tool architecture or unnecessarily recreates suitable existing solutions. Only Sina may approve changes to these fundamental requirements.

## Rule 3 - Boundaries once, lean development

Set the authorized development/test scope and acceptance criteria once. Within that scope, proceed without repeated discretionary consent, nonce-entry prompts, duplicate hash/provenance verification of already verified unchanged artifacts, or multi-stage paperwork. Prefer one explicit local launch for an isolated disposable fixture test; keep necessary target HWND/PID and process identity checks, stop on unexpected operator activity, focus/decoy changes or uncertain effects, and clean up only owned test processes. Use fresh private state paths for dependencies that require them. Verify relevant changed artifacts and dependencies, reuse evidence otherwise.

This rule does not weaken runtime authentication, remote integration ACLs, mandatory provider/OS controls, access to real applications or unrelated systems, or the separation of live staging/production from dev. A fixture-only runner must not become an unscoped desktop/remote capability. No unapproved staging restart, deployment, main push or change outside established scope. Ask only when a real scope/impact change or mandatory authorization requires the owner. All deterministic guardrails remain subject to Rule 1; research/reuse remains Rule 2.
