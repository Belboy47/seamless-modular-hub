# Local Windows GUI fixture diagnostic

This is a **developer diagnostic** for the standard Windows GUI plugin, not a real-app automation mode. Run from the SMH repository on Windows, with Python 3 and locally built plugin executables:

```powershell
cargo build --profile staging-opt --locked --offline -p smh-plugin-windows-gui-read -p smh-plugin-windows-gui-input
python -B scripts/windows-gui-fixture/run_fixture_diagnostic.py --run-local-fixture
```

The run command is the single local owner authorization. No additional nonce, confirmation text, hash command, pairing, live client change or ACL adjustment. When two disposable windows open, click the title bar of the **right** fixture (decoy) once and leave mouse/keyboard alone. The test runs one trial, then exits and cleans up owned processes. It stops on operator activity, focus/foreground drift, unexpected mutation, stale identity, timeout or stop file. The printed evidence directory is under `target/windows-gui-fixture-evidence/`.

The only operations are exact target UIA discovery, SetValue, fresh value readback, and one standard InvokePattern button operation **only if** the guard and exact independent text evidence are clean. No physical input, focus fallback, retries, broad scopes or real app targets. The input plugin's existing per-window authorization uses only the owned target HWND/PID, bounded expiry and run-owned stop file. Plugin binaries default to the repo's `target/staging-opt/`; `--profile debug` or `--profile release` select an explicitly built alternate Cargo profile. No arbitrary executable path. Binary hashes are captured automatically as evidence and rechecked before execution.

The REUSE-048 fixture experiment verified SetValue without focus drift after the AutoSetFocus fix, but standard InvokePattern triggered transient target foreground/button focus while delivering exactly one action; the guard correctly stopped. This diagnostic is **not a no-focus guarantee**. It cannot undo an action already issued to a provider. LegacyIAccessible remains a separate experimental implementation outside this runner. Native behavior depends on Windows accessibility providers and this Win32 fixture is not Electron/Chromium qualification.

For source-only dry validation (no executable, GUI or desktop access), run:

```powershell
python -B scripts/windows-gui-fixture/run_fixture_diagnostic.py
python -B scripts/windows-gui-fixture/test_local_slot.py
python -B scripts/windows-gui-fixture/test_oracle.py
```

Pass requires fixture-origin exact payload hash, exactly one recorded action, actual cleared field, no target focus, unchanged decoy, independently observed foreground, and complete cleanup. Raw evidence files preserve stop/failure details and partial deliveries; a guard stop is not a clean refusal or verification pass. All checks are deterministic and external to SMH.
