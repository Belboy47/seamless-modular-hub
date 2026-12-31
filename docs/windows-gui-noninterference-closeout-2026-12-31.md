# Windows GUI non-interference closeout (2026-12-31)

**Decision:** Keep the AutoSetFocus fix; do not adopt the experimental Legacy button route or a synthetic parent-window notification as a default. Strict background activation of the tested standard Win32 button remains unsupported by the two measured mechanisms. This does not establish a universal limitation for all Windows applications or Chromium/Electron.

| Isolated fixture case | Text delivery | Button delivery | Foreground/focus |
| --- | --- | --- | --- |
| REUSE-047, eba568a | Exact marker entered | Not attempted (guard stopped) | Target activated during SetValue |
| REUSE-048, AutoSetFocus=false | Exact marker independently verified, 109 ms | Invoke, exactly one correct action, composer cleared, 107 ms | No observed drift during set; transient target foreground/focus during button action |
| REUSE-049, AutoSetFocus=false + LegacyIAccessible.DoDefaultAction | Exact marker independently verified, 108 ms | "Press" exactly one correct action, composer cleared, 109 ms | Same transient target foreground/focus during button action |

Times are plugin-internal measurements, one trial per variant, not comparative benchmarks. In the final trial, fixture WM_SETFOCUS and WM_KILLFOCUS timestamps were separated by about 58.7 microseconds; this is **not** a measured duration of the global foreground transition. The independent WinEvent record observed foreground and button focus events, even though before/after foreground reads and the final observer state were the decoy. Both decoy states remained unchanged, cleanup passed, and no retry or fallback occurred.

## Reuse and scope
- [Microsoft AutoSetFocus documentation](https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomation2-put_autosetfocus) and [agent-desktop v1.4.0 source](https://github.com/vercel-labs/agent-desktop/blob/v1.4.0/crates/windows/src/tree/automation.rs) identify client-side implicit focus. Existing locked windows-rs 0.61.3 typed bindings are reused to create CUIAutomation8/IUIAutomation2, disable automatic focus, verify readback on that client and fail closed before resolution. No new crate version.
- [agent-desktop v1.4.1 button route](https://github.com/vercel-labs/agent-desktop/blob/v1.4.1/crates/windows/src/actions/click.rs) informed isolated Legacy testing. It did not prevent focus in this fixture. Keep that diagnostic separate, not a new production fallback. A parent WM_COMMAND notification is not equivalent to a general control action.
- Cua v0.88.0 passed schema-only evaluation; its native action was not measured. Agent-desktop v1.3.1 stopped at private state DACL checks before any GUI action, so no ranking is justified.
- No auth, runtime access policy, real-app scope, or live staging change. SMH remains passive; the caller chooses requested operations. For strict non-interference use app-supported APIs (e.g. browser DOM/extension) or a dedicated interactive environment if a provider requires focus. Native tests are disposable local fixture work with one explicit launch, no repetitive consent prompts, identity/observer/cleanup retained.

Detailed evidence retained in private project worker reports REUSE-047-NATIVE-RESULT, REUSE-048-NATIVE-RESULT and REUSE-049-NATIVE-RESULT; no private fixture logs are included in the repository.


## Integration validation
- Windows GUI input: 46 passed; strict Clippy all targets passed. Workspace default non-native suite: 247 passed, zero failed, four declared manual ignores and three explicitly filtered native GUI-read cases. No native desktop action in these regression runs.
- Portable fixture diagnostic at scripts/windows-gui-fixture: 33 source/pure/mock checks passed (no native launch). The single explicit local command uses locally built binaries, a bounded fixture-only session and an internal stop file; no repeated consent or manual artifact hashing.
