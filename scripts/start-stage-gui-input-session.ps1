#Requires -Version 5.1
<#
.SYNOPSIS
    DEV-ONLY opt-in local launcher for SMH staging native GUI input sessions.
.DESCRIPTION
    Reuses persistent paired device identity across restarts, supports configurable
    session durations up to the native 30-minute (1800s) ceiling, live local renewal
    (-Renew) without restarting or re-pairing, instant local stop (-Stop), and fast
    status checks (-Status). Production defaults remain unchanged and fail closed.
#>
[CmdletBinding(DefaultParameterSetName = 'Start')]
param(
    [Parameter(ParameterSetName = 'Start')]
    [Parameter(ParameterSetName = 'Renew')]
    [ValidateRange(60, 1800)]
    [int]$TtlSeconds = 1800,

    [Parameter(ParameterSetName = 'Start')]
    [Parameter(ParameterSetName = 'Status')]
    [string]$HubAddress = '127.0.0.1:17878',

    [Parameter(ParameterSetName = 'Start')]
    [Parameter(ParameterSetName = 'Status')]
    [string]$DeviceId = 'windows-stage',

    [Parameter(ParameterSetName = 'Start')]
    [string]$ExpectedHubSha256 = 'c8dd57258f981f6126f10924a6c1972bb49b7f76d87b22807911e359edd761bc',

    [Parameter(ParameterSetName = 'Start')]
    [string]$ProcessName = 'notepad',

    [Parameter(ParameterSetName = 'Start')]
    [uint32]$TargetPid = 0,

    [Parameter(ParameterSetName = 'Start')]
    [switch]$Desktop,

    [Parameter(ParameterSetName = 'Start')]
    [switch]$Terminal,

    [Parameter(ParameterSetName = 'Start')]
    [switch]$NoGui,

    [Parameter(ParameterSetName = 'Start')]
    [string]$TerminalRoot = '',

    [Parameter(ParameterSetName = 'Start')]
    [ValidateRange(1000, 300000)]
    [int]$PluginTimeoutMs = 55000,

    [Parameter(ParameterSetName = 'Start')]
    [ValidateSet('debug', 'release', 'staging-opt')]
    [string]$Profile = 'debug',

    [string]$KeyDir = (Join-Path $env:LOCALAPPDATA '.smh\keys'),
    [string]$StopFile = (Join-Path $env:TEMP 'smh-gui-stop.flag'),
    [string]$ExpiresFile = (Join-Path $env:TEMP 'smh-gui-expires.txt'),

    [Parameter(ParameterSetName = 'Renew', Mandatory = $true)]
    [switch]$Renew,

    [Parameter(ParameterSetName = 'Stop', Mandatory = $true)]
    [switch]$Stop,

    [Parameter(ParameterSetName = 'Status', Mandatory = $true)]
    [switch]$Status
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding $false

function Get-DeviceKeyPath {
    param([string]$Dir, [string]$Addr, [string]$Id)
    $label = "$Addr/$Id"
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($label)
    $hex = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    return (Join-Path $Dir "$hex.key")
}

if ($Stop) {
    $stopParent = Split-Path -Parent $StopFile
    if (-not [string]::IsNullOrWhiteSpace($stopParent) -and (Test-Path -LiteralPath $stopParent -PathType Container)) {
        New-Item -ItemType File -Path $StopFile -Force | Out-Null
    }
    if (Test-Path -LiteralPath $ExpiresFile -PathType Leaf) {
        Remove-Item -LiteralPath $ExpiresFile -Force -ErrorAction SilentlyContinue
    }
    Write-Host "STOPPED: emergency stop flag created ($StopFile) and active lease file removed." -ForegroundColor Red
    Write-Host "Native input is halted immediately. Press Ctrl+C in the launcher terminal to exit smh-client (paired identity is preserved)." -ForegroundColor Yellow
    exit 0
}

if ($Renew) {
    if (Test-Path -LiteralPath $StopFile) {
        throw "Cannot renew: emergency stop flag is engaged ($StopFile). Start a fresh session instead."
    }
    $clientProcs = @(Get-Process -Name 'smh-client' -ErrorAction SilentlyContinue)
    if ($clientProcs.Count -eq 0) {
        throw "Cannot renew: smh-client is not running. Start a session first."
    }
    if (-not (Test-Path -LiteralPath $ExpiresFile -PathType Leaf)) {
        throw "Cannot renew: no active session lease file found ($ExpiresFile). Start a session first."
    }
    $expUtc = [DateTimeOffset]::UtcNow.AddSeconds($TtlSeconds)
    $expiresAt = [int64]$expUtc.ToUnixTimeSeconds()
    [System.IO.File]::WriteAllText($ExpiresFile, "$expiresAt`n", $utf8NoBom)
    Write-Host "RENEWED: native input lease extended by $TtlSeconds s (until UTC $($expUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')) | Local $($expUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')))." -ForegroundColor Green
    exit 0
}

if ($Status) {
    $clientProcs = @(Get-Process -Name 'smh-client' -ErrorAction SilentlyContinue)
    $keyPath = Get-DeviceKeyPath -Dir $KeyDir -Addr $HubAddress -Id $DeviceId
    $hasKey = Test-Path -LiteralPath $keyPath -PathType Leaf
    $stopEngaged = Test-Path -LiteralPath $StopFile
    $leaseText = 'none'
    if (Test-Path -LiteralPath $ExpiresFile -PathType Leaf) {
        $raw = (Get-Content -LiteralPath $ExpiresFile -Raw -ErrorAction SilentlyContinue).Trim()
        [int64]$expVal = 0
        if ([int64]::TryParse($raw, [ref]$expVal)) {
            $rem = $expVal - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if ($rem -gt 0) {
                $leaseText = "active (${rem}s remaining)"
            } else {
                $leaseText = 'expired'
            }
        } else {
            $leaseText = 'malformed'
        }
    }
    $pids = if ($clientProcs.Count -gt 0) { ($clientProcs | ForEach-Object { $_.Id }) -join ',' } else { 'not running' }
    Write-Host "smh-client PID(s) : $pids"
    Write-Host "Persistent key    : $(if ($hasKey) { 'present (' + $keyPath + ')' } else { 'not created yet (first launch will print PAIR code once)' })"
    Write-Host "Native lease      : $leaseText"
    Write-Host "Emergency stop    : $(if ($stopEngaged) { 'ENGAGED (' + $StopFile + ')' } else { 'clear' })"
    exit 0
}

$repoRoot = Split-Path -Parent $PSScriptRoot

# Guard against duplicate local launches clobbering active lease/stop files
$runningClients = @(Get-Process -Name 'smh-client' -ErrorAction SilentlyContinue)
if ($runningClients.Count -gt 0) {
    $runningPids = ($runningClients | ForEach-Object { $_.Id }) -join ','
    throw "smh-client is already running (PID(s): $runningPids). Use -Renew to extend the active lease, -Status to inspect, or -Stop / Ctrl+C to end it before starting a new launch."
}

if ($NoGui -and -not $Terminal) {
    throw "-NoGui requires -Terminal (at least one capability must be selected)."
}
if ($Desktop -and $NoGui) {
    throw "-Desktop cannot be combined with -NoGui."
}

$guiEnabled = -not $NoGui
$guiScope = if ($Desktop) { 'desktop' } else { 'window' }
$profileDir = Join-Path (Join-Path $repoRoot 'target') $Profile
$clientExe = Join-Path $profileDir 'smh-client.exe'
$readExe = Join-Path $profileDir 'smh-plugin-windows-gui-read.exe'
$inputExe = Join-Path $profileDir 'smh-plugin-windows-gui-input.exe'
$terminalExe = Join-Path $profileDir 'smh-plugin-terminal.exe'
$buildProfileFlag = switch ($Profile) {
    'debug' { '' }
    'release' { '--release ' }
    'staging-opt' { '--profile staging-opt ' }
}

$requiredBins = [System.Collections.Generic.List[string]]::new()
$requiredBins.Add($clientExe)
if ($guiEnabled) {
    $requiredBins.Add($readExe)
    $requiredBins.Add($inputExe)
}
if ($Terminal) {
    $requiredBins.Add($terminalExe)
}

foreach ($bin in $requiredBins) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Required binary missing: $bin (build with: cargo build ${buildProfileFlag}-p smh-client -p smh-plugin-windows-gui-read -p smh-plugin-windows-gui-input -p smh-plugin-terminal)"
    }
}

$resolvedTerminalRoot = $null
if ($Terminal) {
    $rawRoot = if ([string]::IsNullOrWhiteSpace($TerminalRoot)) { $repoRoot } else { $TerminalRoot }
    if (-not (Test-Path -LiteralPath $rawRoot -PathType Container)) {
        throw "TerminalRoot directory does not exist: $rawRoot"
    }
    $resolvedTerminalRoot = (Resolve-Path -LiteralPath $rawRoot).ProviderPath
}

foreach ($f in @($StopFile, $ExpiresFile)) {
    $parent = Split-Path -Parent $f
    if ([string]::IsNullOrWhiteSpace($parent) -or -not (Test-Path -LiteralPath $parent -PathType Container)) {
        throw "Parent directory does not exist for: $f"
    }
}

# Verify live TLS 1.3 handshake and exact pinned hub SHA-256 over local SSH forward
$parts = $HubAddress.Split(':')
if ($parts.Count -ne 2) { throw "HubAddress must be host:port (got: $HubAddress)" }
$hubHost = $parts[0]
$hubPort = [int]$parts[1]
$tlsCheck = & python -c "import ssl,socket,hashlib,sys; ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version=ssl.TLSVersion.TLSv1_3; ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=5); ss=ctx.wrap_socket(s,server_hostname='localhost'); der=ss.getpeercert(binary_form=True); print(ss.version(), hashlib.sha256(der).hexdigest().lower()); ss.close()" $hubHost $hubPort
if ($LASTEXITCODE -ne 0) {
    throw "TLS 1.3 handshake to $HubAddress failed. Ensure your SSH forward is open."
}
$tlsFields = ($tlsCheck.Trim() -split '\s+')
if ($tlsFields.Count -lt 2 -or $tlsFields[0] -ne 'TLSv1.3' -or $tlsFields[1] -ne $ExpectedHubSha256.ToLowerInvariant()) {
    throw "Pinned TLS verification failed. Got: '$tlsCheck', expected TLSv1.3 $($ExpectedHubSha256.ToLowerInvariant())"
}

# Select and verify exactly ONE visible target window when GUI is enabled in window mode (no content inspection)
[uint32]$targetPidVal = 0
[uint64]$targetHwndVal = 0
$targetTitle = ''
if ($guiEnabled -and $guiScope -eq 'window') {
    $candidates = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero })
    if ($TargetPid -gt 0) {
        $candidates = @($candidates | Where-Object { $_.Id -eq $TargetPid })
    }
    if ($candidates.Count -eq 0) {
        throw "No visible '$ProcessName' window found$(if ($TargetPid -gt 0) { " for PID $TargetPid" }). Open one target window and retry (or pass -Desktop for full desktop mode, or -Terminal -NoGui for terminal-only)."
    }
    if ($candidates.Count -gt 1) {
        $list = ($candidates | ForEach-Object { "PID=$($_.Id) HWND=$($_.MainWindowHandle.ToInt64()) Title='$($_.MainWindowTitle)'" }) -join '; '
        throw "Ambiguous target ($($candidates.Count) visible '$ProcessName' windows): $list. Close extras or pass -TargetPid <pid>."
    }
    $target = $candidates[0]
    $targetPidVal = [uint32]$target.Id
    $targetHwndVal = [uint64]$target.MainWindowHandle.ToInt64()
    $targetTitle = [string]$target.MainWindowTitle
    if ($targetPidVal -eq 0 -or $targetHwndVal -eq 0) {
        throw "Selected window has invalid zero PID or HWND."
    }
}

$enabledPluginNames = [System.Collections.Generic.List[string]]::new()
if ($guiEnabled) {
    $enabledPluginNames.Add('windows_gui_read')
    $enabledPluginNames.Add('windows_gui_input')
}
if ($Terminal) {
    $enabledPluginNames.Add('terminal')
}

$keyPath = Get-DeviceKeyPath -Dir $KeyDir -Addr $HubAddress -Id $DeviceId
$keyStatus = if (Test-Path -LiteralPath $keyPath -PathType Leaf) {
    'present (reuses persistent paired identity; no PAIR code needed if hub remains paired)'
} else {
    'new (will generate persistent key and display a one-time PAIR code)'
}

$expUtc = [DateTimeOffset]::UtcNow.AddSeconds($TtlSeconds)

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Yellow
Write-Host " SMH DEV-ONLY STAGING NATIVE-INPUT SESSION (LOCAL CONSENT GATE)   " -ForegroundColor Yellow
Write-Host "==================================================================" -ForegroundColor Yellow
Write-Host " Hub endpoint : $HubAddress (TLSv1.3 pin verified)"
Write-Host " Hub SHA-256  : $($ExpectedHubSha256.ToLowerInvariant())"
Write-Host " Device ID    : $DeviceId"
Write-Host " Device key   : $keyStatus"
Write-Host " Plugins      : $($enabledPluginNames -join ', ') (isolated dir)"
if ($guiEnabled) {
    if ($guiScope -eq 'desktop') {
        Write-Host " GUI Scope    : DESKTOP (full interactive Windows desktop: screen capture + mouse/keyboard across ordinary apps; elevated/secure desktop blocked)" -ForegroundColor Cyan
    } else {
        Write-Host " GUI Scope    : WINDOW (pinned target)"
        Write-Host " Pinned Target: PID=$targetPidVal | HWND=$targetHwndVal | Title='$targetTitle'"
    }
    Write-Host " Initial Lease: $TtlSeconds s (UTC $($expUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')) | Local $($expUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')))"
} else {
    Write-Host " GUI Plugins  : disabled (-NoGui)"
}
if ($Terminal) {
    Write-Host " Terminal     : ENABLED (run_command + background jobs in '$resolvedTerminalRoot' under local user privileges; canonical cwd guard is NOT a sandbox)" -ForegroundColor Magenta
    Write-Host " PluginTimeout: $PluginTimeoutMs ms (run_command max: 50000 ms; use start_job/job_status/read_job_output/cancel_job for long builds)"
}
Write-Host "------------------------------------------------------------------"
if ($guiEnabled) {
    Write-Host " RENEW (while running, no restart/re-pair):" -ForegroundColor Green
    Write-Host "   .\scripts\start-stage-gui-input-session.ps1 -Renew"
}
Write-Host " STOP (immediate halt):" -ForegroundColor Red
Write-Host "   .\scripts\start-stage-gui-input-session.ps1 -Stop   (or press Ctrl+C here)"
Write-Host "==================================================================" -ForegroundColor Yellow
Write-Host ""

$consentPrompt = if ($Terminal -and $guiEnabled -and $guiScope -eq 'desktop') {
    "Confirm FULL INTERACTIVE DESKTOP capture/input/clipboard (ordinary apps; elevated/secure desktop blocked) AND local-user terminal execution in '$resolvedTerminalRoot' are approved. Type YES-CONSENT to start (anything else aborts)"
} elseif ($guiEnabled -and $guiScope -eq 'desktop') {
    "Confirm FULL INTERACTIVE DESKTOP capture/input/clipboard (ordinary apps; elevated/secure desktop blocked) is approved. Type YES-CONSENT to start (anything else aborts)"
} elseif ($Terminal -and $guiEnabled) {
    "Confirm GUI target is benign AND local-user terminal execution in '$resolvedTerminalRoot' is approved. Type YES-CONSENT to start (anything else aborts)"
} elseif ($Terminal) {
    "Confirm local-user terminal execution in '$resolvedTerminalRoot' (canonical cwd guard is NOT a sandbox) is approved. Type YES-CONSENT to start (anything else aborts)"
} else {
    "Verify target window is benign. Type YES-CONSENT to start (anything else aborts)"
}
$reply = Read-Host $consentPrompt
if ($reply -cne 'YES-CONSENT') {
    Write-Host "Aborted. No consent variables set and no client started." -ForegroundColor Cyan
    exit 1
}

# Re-check immediately before entering try/finally so a concurrent launch cannot clobber active files
if (@(Get-Process -Name 'smh-client' -ErrorAction SilentlyContinue).Count -gt 0) {
    throw "Another smh-client instance started concurrently. Aborting without touching active lease/stop files."
}

$plugRoot = Join-Path $env:TEMP ("smh-stage-gui-input-$PID")
$consentVars = @(
    'SMH_GUI_INPUT_SCOPE',
    'SMH_GUI_INPUT_CONSENT',
    'SMH_GUI_INPUT_ALLOW_NATIVE',
    'SMH_GUI_INPUT_ALLOWED_HWND',
    'SMH_GUI_INPUT_ALLOWED_PID',
    'SMH_GUI_INPUT_EXPIRES_FILE',
    'SMH_GUI_INPUT_STOP_FILE',
    'SMH_TERMINAL_ENABLE',
    'SMH_TERMINAL_ROOT',
    'SMH_PLUGIN_TIMEOUT_MS',
    'SMH_KEY_DIR'
)

try {
    Remove-Item -LiteralPath $StopFile -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $plugRoot | Out-Null

    if ($guiEnabled) {
        $readDir = Join-Path $plugRoot 'windows-gui-read'
        $inputDir = Join-Path $plugRoot 'windows-gui-input'
        New-Item -ItemType Directory -Force -Path $readDir, $inputDir | Out-Null

        $readManifest = @{
            id = 'windows_gui_read'; version = '0.1.0'; api_version = 1; min_hub_version = '0.1.0'
            description = 'Windows-first read-only GUI inspection plugin (staging isolated)'
            default_enabled = $false
            operations = @('list_displays', 'list_windows', 'capture_screen', 'inspect_window_text', 'verify_control_value', 'inspect_control_state')
            command = @($readExe)
        } | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $readDir 'plugin.json'), $readManifest, $utf8NoBom)

        $inputManifest = @{
            id = 'windows_gui_input'; version = '0.1.0'; api_version = 1; min_hub_version = '0.1.0'
            description = 'Windows-first interactive mouse/keyboard input plugin (staging isolated)'
            default_enabled = $false
            operations = @('session_status', 'focus_window', 'mouse_move', 'mouse_click', 'mouse_drag', 'mouse_scroll', 'key_press', 'type_text', 'set_clipboard_text', 'get_clipboard_text', 'input_batch', 'uia_set_value', 'uia_invoke', 'uia_toggle', 'uia_select')
            command = @($inputExe)
        } | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $inputDir 'plugin.json'), $inputManifest, $utf8NoBom)

        # Write transient local lease file (re-read live by plugin for frictionless renewal)
        $startExpUtc = [DateTimeOffset]::UtcNow.AddSeconds($TtlSeconds)
        [System.IO.File]::WriteAllText($ExpiresFile, "$([int64]$startExpUtc.ToUnixTimeSeconds())`n", $utf8NoBom)

        $env:SMH_GUI_INPUT_SCOPE = $guiScope
        $env:SMH_GUI_INPUT_CONSENT = '1'
        $env:SMH_GUI_INPUT_ALLOW_NATIVE = '1'
        if ($guiScope -eq 'window') {
            $env:SMH_GUI_INPUT_ALLOWED_HWND = [string]$targetHwndVal
            $env:SMH_GUI_INPUT_ALLOWED_PID = [string]$targetPidVal
        } else {
            Remove-Item 'Env:SMH_GUI_INPUT_ALLOWED_HWND' -ErrorAction SilentlyContinue
            Remove-Item 'Env:SMH_GUI_INPUT_ALLOWED_PID' -ErrorAction SilentlyContinue
        }
        $env:SMH_GUI_INPUT_EXPIRES_FILE = $ExpiresFile
        $env:SMH_GUI_INPUT_STOP_FILE = $StopFile
    }

    if ($Terminal) {
        $termDir = Join-Path $plugRoot 'terminal'
        New-Item -ItemType Directory -Force -Path $termDir | Out-Null
        $termManifest = @{
            id = 'terminal'; version = '0.1.0'; api_version = 1; min_hub_version = '0.1.0'
            description = 'Cross-platform bounded terminal command runner plugin (staging isolated)'
            default_enabled = $false
            operations = @('run_command', 'start_job', 'job_status', 'read_job_output', 'cancel_job', 'list_jobs')
            command = @($terminalExe)
        } | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $termDir 'plugin.json'), $termManifest, $utf8NoBom)

        # Transient process-only terminal opt-in vars (never persisted to registry/disk)
        $env:SMH_TERMINAL_ENABLE = '1'
        $env:SMH_TERMINAL_ROOT = $resolvedTerminalRoot
        $env:SMH_PLUGIN_TIMEOUT_MS = [string]$PluginTimeoutMs
    }

    $env:SMH_KEY_DIR = $KeyDir

    $clientArgs = [System.Collections.Generic.List[string]]::new()
    $clientArgs.Add($HubAddress)
    $clientArgs.Add($DeviceId)
    $clientArgs.Add('--hub-fingerprint')
    $clientArgs.Add($ExpectedHubSha256)
    $clientArgs.Add('--plugin-dir')
    $clientArgs.Add($plugRoot)
    foreach ($plugName in $enabledPluginNames) {
        $clientArgs.Add('--enable-plugin')
        $clientArgs.Add($plugName)
    }

    Write-Host "Starting smh-client (profile: $Profile; persistent key dir: $KeyDir; plugins: $($enabledPluginNames -join ', '))..." -ForegroundColor Green
    & $clientExe @clientArgs
}
finally {
    foreach ($v in $consentVars) {
        Remove-Item "Env:$v" -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $plugRoot) {
        Remove-Item -LiteralPath $plugRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $ExpiresFile) {
        Remove-Item -LiteralPath $ExpiresFile -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $StopFile) {
        Remove-Item -LiteralPath $StopFile -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Cleaned up transient consent env vars, lease file, temp plugin dir, and stop file (paired key preserved)." -ForegroundColor Cyan
}
