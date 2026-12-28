#Requires -Version 5.1
<#
.SYNOPSIS
    DEV-ONLY opt-in local launcher for SMH staging native GUI input sessions.
.DESCRIPTION
    Reuses persistent paired device identity across restarts. By default, local
    operator-started staging sessions use process-bound lifetime (owner_bound):
    consent remains valid indefinitely while this interactive foreground launcher
    terminal remains alive, and terminates immediately on Ctrl+C, terminal close
    (via Win32 Job Object JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE), explicit -Stop, or
    owner process death/PID reuse. Optional -Timed mode retains legacy finite-TTL
    leases (60-1800s) with -Renew for compatibility. Production defaults remain
    unchanged and fail closed.
#>
[CmdletBinding(DefaultParameterSetName = 'Start')]
param(
    [Parameter(ParameterSetName = 'Start')]
    [switch]$Timed,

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
    [ValidateRange(1000, 50000)]
    [int]$PluginTimeoutMs = 50000,

    [Parameter(ParameterSetName = 'Start')]
    [ValidateSet('debug', 'release', 'staging-opt')]
    [string]$Profile = 'debug',

    [string]$KeyDir = (Join-Path $env:LOCALAPPDATA '.smh\keys'),
    [string]$StopFile = (Join-Path $env:TEMP 'smh-gui-stop.flag'),
    [string]$OwnerFile = (Join-Path $env:TEMP 'smh-gui-owner.json'),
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

if (-not ('SmhOwnerLifetime' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class SmhOwnerLifetime {
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint WAIT_TIMEOUT = 0x00000102;
    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr hProcess, out FILETIME creation, out FILETIME exit, out FILETIME kernel, out FILETIME user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, uint infoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static ulong GetProcessCreationTime100ns(int pid) {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == IntPtr.Zero) return 0;
        try {
            FILETIME c, e, k, u;
            if (!GetProcessTimes(h, out c, out e, out k, out u)) return 0;
            return (((ulong)c.dwHighDateTime) << 32) | c.dwLowDateTime;
        } finally {
            CloseHandle(h);
        }
    }

    public static bool IsProcessAliveWithCreationTime(int pid, ulong expectedCreationTime) {
        if (pid <= 0 || expectedCreationTime == 0) return false;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, (uint)pid);
        if (h == IntPtr.Zero) return false;
        try {
            if (WaitForSingleObject(h, 0) != WAIT_TIMEOUT) return false;
            FILETIME c, e, k, u;
            if (!GetProcessTimes(h, out c, out e, out k, out u)) return false;
            ulong actual = (((ulong)c.dwHighDateTime) << 32) | c.dwLowDateTime;
            return actual != 0 && actual == expectedCreationTime;
        } finally {
            CloseHandle(h);
        }
    }

    public static IntPtr CreateKillOnCloseJob() {
        IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero) return IntPtr.Zero;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        uint len = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref info, len)) {
            CloseHandle(job);
            return IntPtr.Zero;
        }
        return job;
    }

    public static bool AssignProcessToJob(IntPtr job, IntPtr procHandle) {
        if (job == IntPtr.Zero || procHandle == IntPtr.Zero) return false;
        return AssignProcessToJobObject(job, procHandle);
    }

    public static void CloseJob(IntPtr job) {
        if (job != IntPtr.Zero) {
            CloseHandle(job);
        }
    }
}
"@
}

function Inspect-OwnerMarker {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    try {
        $obj = (Get-Content -LiteralPath $Path -Raw -ErrorAction Stop) | ConvertFrom-Json
        if ($obj.version -ne 1 -or $obj.mode -ne 'owner_bound') {
            return @{ state = 'malformed'; pid = 0 }
        }
        $opid = [int]$obj.owner_pid
        $oct = [uint64]$obj.owner_creation_time_100ns
        $alive = [SmhOwnerLifetime]::IsProcessAliveWithCreationTime($opid, $oct)
        return @{ state = $(if ($alive) { 'active' } else { 'stale' }); pid = $opid }
    } catch {
        return @{ state = 'malformed'; pid = 0 }
    }
}

if ($Stop) {
    $stopParent = Split-Path -Parent $StopFile
    if (-not [string]::IsNullOrWhiteSpace($stopParent) -and (Test-Path -LiteralPath $stopParent -PathType Container)) {
        New-Item -ItemType File -Path $StopFile -Force | Out-Null
    }
    foreach ($marker in @($OwnerFile, $ExpiresFile)) {
        if (Test-Path -LiteralPath $marker -PathType Leaf) {
            Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host "STOPPED: emergency stop flag created ($StopFile) and active owner/lease markers removed." -ForegroundColor Red
    Write-Host "Native input is halted immediately. Close the launcher terminal or press Ctrl+C to exit smh-client (paired identity is preserved)." -ForegroundColor Yellow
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
    $ownerInfo = Inspect-OwnerMarker -Path $OwnerFile
    if ($null -ne $ownerInfo -and -not (Test-Path -LiteralPath $ExpiresFile -PathType Leaf)) {
        if ($ownerInfo.state -eq 'active') {
            Write-Host "NO RENEWAL NEEDED: session is owner-bound (owner PID=$($ownerInfo.pid)) and stays valid indefinitely while the launcher terminal remains open." -ForegroundColor Green
            Write-Host "Use -Stop or close that launcher terminal / press Ctrl+C to end the session." -ForegroundColor Cyan
            exit 0
        }
        throw "Cannot renew: owner-bound session marker is $($ownerInfo.state) (owner PID=$($ownerInfo.pid)). Start a fresh session."
    }
    if (-not (Test-Path -LiteralPath $ExpiresFile -PathType Leaf)) {
        throw "Cannot renew: no active timed session lease file found ($ExpiresFile). Start a session first."
    }
    $expUtc = [DateTimeOffset]::UtcNow.AddSeconds($TtlSeconds)
    $expiresAt = [int64]$expUtc.ToUnixTimeSeconds()
    [System.IO.File]::WriteAllText($ExpiresFile, "$expiresAt`n", $utf8NoBom)
    Write-Host "RENEWED (timed mode): native input lease extended by $TtlSeconds s (until UTC $($expUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')) | Local $($expUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')))." -ForegroundColor Green
    exit 0
}

if ($Status) {
    $clientProcs = @(Get-Process -Name 'smh-client' -ErrorAction SilentlyContinue)
    $keyPath = Get-DeviceKeyPath -Dir $KeyDir -Addr $HubAddress -Id $DeviceId
    $hasKey = Test-Path -LiteralPath $keyPath -PathType Leaf
    $stopEngaged = Test-Path -LiteralPath $StopFile
    $ownerInfo = Inspect-OwnerMarker -Path $OwnerFile
    $hasExpires = Test-Path -LiteralPath $ExpiresFile -PathType Leaf
    $lifetimeText = 'none'
    if ($null -ne $ownerInfo -and $hasExpires) {
        $lifetimeText = 'CONFLICTING (both owner marker and timed lease exist; failing closed)'
    } elseif ($null -ne $ownerInfo) {
        $lifetimeText = switch ($ownerInfo.state) {
            'active' { "owner_bound ACTIVE (owner PID=$($ownerInfo.pid), remaining_secs=unlimited while launcher terminal stays open)" }
            'stale'  { "owner_bound STALE (owner PID=$($ownerInfo.pid) is dead or reused; failing closed)" }
            default  { 'owner_bound MALFORMED (failing closed)' }
        }
    } elseif ($hasExpires) {
        $raw = (Get-Content -LiteralPath $ExpiresFile -Raw -ErrorAction SilentlyContinue).Trim()
        [int64]$expVal = 0
        if ([int64]::TryParse($raw, [ref]$expVal)) {
            $rem = $expVal - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if ($rem -gt 0) {
                $lifetimeText = "timed ACTIVE (${rem}s remaining)"
            } else {
                $lifetimeText = 'timed EXPIRED'
            }
        } else {
            $lifetimeText = 'timed MALFORMED'
        }
    }
    $pids = if ($clientProcs.Count -gt 0) { ($clientProcs | ForEach-Object { $_.Id }) -join ',' } else { 'not running' }
    Write-Host "smh-client PID(s) : $pids"
    Write-Host "Persistent key    : $(if ($hasKey) { 'present (' + $keyPath + ')' } else { 'not created yet (first launch will print PAIR code once)' })"
    Write-Host "Native lifetime   : $lifetimeText"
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

foreach ($f in @($StopFile, $OwnerFile, $ExpiresFile)) {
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
# Align effective plugin timeout strictly below hub MAX_RPC_TIMEOUT_MS (55000 ms) with 5000 ms margin.
$hasExplicitPluginTimeout = $PSBoundParameters.ContainsKey('PluginTimeoutMs')
$effectivePluginTimeoutMs = if ($hasExplicitPluginTimeout) {
    $PluginTimeoutMs
} elseif ($Terminal) {
    50000
} else {
    35000
}
$expectedHubRpcTimeoutMs = [Math]::Min(55000, $effectivePluginTimeoutMs + 5000)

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
    if ($Timed) {
        Write-Host " Lifetime Mode: TIMED ($TtlSeconds s; UTC $($expUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')) | Local $($expUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')))"
    } else {
        Write-Host " Lifetime Mode: OWNER-BOUND (owner PID=$PID; valid indefinitely while this terminal stays open; Job Object kill-on-close active)" -ForegroundColor Green
    }
} else {
    Write-Host " GUI Plugins  : disabled (-NoGui)"
}
if ($Terminal) {
    Write-Host " Terminal     : ENABLED (run_command + background jobs in '$resolvedTerminalRoot' under local user privileges; canonical cwd guard is NOT a sandbox)" -ForegroundColor Magenta
    Write-Host " TermLimits   : run_command max 50000 ms; request <= 45000 ms at default timeout for reap margin; use start_job for longer operations"
}
Write-Host " PluginTimeout: $effectivePluginTimeoutMs ms (requires hub SMH_RPC_TIMEOUT_MS>=$expectedHubRpcTimeoutMs; set operation deadline below plugin timeout; server IDLE=60000 ms)" -ForegroundColor Cyan
Write-Host "------------------------------------------------------------------"
if ($guiEnabled -and $Timed) {
    Write-Host " RENEW (timed mode only, while running):" -ForegroundColor Green
    Write-Host "   .\scripts\start-stage-gui-input-session.ps1 -Renew"
} elseif ($guiEnabled) {
    Write-Host " LIFETIME     : No timed renewal needed; close this terminal or press Ctrl+C to end." -ForegroundColor Green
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
    'SMH_GUI_INPUT_SESSION_OWNER_FILE',
    'SMH_GUI_INPUT_EXPIRES_FILE',
    'SMH_GUI_INPUT_STOP_FILE',
    'SMH_TERMINAL_ENABLE',
    'SMH_TERMINAL_ROOT',
    'SMH_PLUGIN_TIMEOUT_MS',
    'SMH_KEY_DIR'
)

$jobHandle = [IntPtr]::Zero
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
            operations = @('list_displays', 'list_windows', 'capture_screen', 'inspect_window_text', 'verify_control_value', 'inspect_control_state', 'find_element', 'capture_element', 'wait_for_ui_state', 'list_ocr_languages', 'ocr_read', 'list_capture_backends')
            command = @($readExe)
        } | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $readDir 'plugin.json'), $readManifest, $utf8NoBom)

        $inputManifest = @{
            id = 'windows_gui_input'; version = '0.1.0'; api_version = 1; min_hub_version = '0.1.0'
            description = 'Windows-first interactive mouse/keyboard input plugin (staging isolated)'
            default_enabled = $false
            operations = @('session_status', 'focus_window', 'mouse_move', 'mouse_click', 'mouse_drag', 'mouse_scroll', 'key_press', 'type_text', 'set_clipboard_text', 'get_clipboard_text', 'input_batch', 'guarded_batch', 'uia_set_value', 'uia_invoke', 'uia_toggle', 'uia_select', 'uia_expand_collapse', 'uia_scroll', 'uia_scroll_into_view', 'uia_set_range_value', 'uia_realize_item')
            command = @($inputExe)
        } | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $inputDir 'plugin.json'), $inputManifest, $utf8NoBom)

        # Clear any stale marker from a prior mode so owner-bound and timed never conflict
        Remove-Item -LiteralPath $OwnerFile -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $ExpiresFile -Force -ErrorAction SilentlyContinue
        Remove-Item 'Env:SMH_GUI_INPUT_SESSION_OWNER_FILE' -ErrorAction SilentlyContinue
        Remove-Item 'Env:SMH_GUI_INPUT_EXPIRES_FILE' -ErrorAction SilentlyContinue
        Remove-Item 'Env:SMH_GUI_INPUT_EXPIRES_AT' -ErrorAction SilentlyContinue

        if ($Timed) {
            # Explicit legacy timed compatibility mode
            $startExpUtc = [DateTimeOffset]::UtcNow.AddSeconds($TtlSeconds)
            [System.IO.File]::WriteAllText($ExpiresFile, "$([int64]$startExpUtc.ToUnixTimeSeconds())`n", $utf8NoBom)
            $env:SMH_GUI_INPUT_EXPIRES_FILE = $ExpiresFile
        } else {
            # Default STEP-49L operator-owned process-bound lifetime (no mandatory TTL)
            $ownerCreationTime = [SmhOwnerLifetime]::GetProcessCreationTime100ns($PID)
            if ($ownerCreationTime -eq 0) {
                throw "Failed to read GetProcessTimes creation timestamp for launcher PID $PID; refusing to start unverified owner-bound session."
            }
            $ownerJson = (@{
                version = 1
                mode = 'owner_bound'
                owner_pid = [uint32]$PID
                owner_creation_time_100ns = [uint64]$ownerCreationTime
                started_at = [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            } | ConvertTo-Json -Compress)
            [System.IO.File]::WriteAllText($OwnerFile, "$ownerJson`n", $utf8NoBom)
            $env:SMH_GUI_INPUT_SESSION_OWNER_FILE = $OwnerFile
        }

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
    }

    # Always export aligned client plugin timeout (cleaned up in finally via $consentVars).
    $env:SMH_PLUGIN_TIMEOUT_MS = [string]$effectivePluginTimeoutMs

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

    $lifetimeSummary = if ($Timed) { "timed (${TtlSeconds}s)" } else { "owner_bound (owner PID=$PID, unlimited while this terminal stays open)" }
    Write-Host "Starting smh-client (profile: $Profile; lifetime: $lifetimeSummary; persistent key dir: $KeyDir; plugins: $($enabledPluginNames -join ', '))..." -ForegroundColor Green

    $jobHandle = [SmhOwnerLifetime]::CreateKillOnCloseJob()
    if ($jobHandle -eq [IntPtr]::Zero) {
        throw "Failed to create Win32 Kill-On-Close Job Object for child lifetime enforcement."
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $clientExe
    $psi.Arguments = (($clientArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
    $psi.UseShellExecute = $false
    $childProc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $childProc) {
        throw "Failed to start smh-client process ($clientExe)."
    }
    if (-not [SmhOwnerLifetime]::AssignProcessToJob($jobHandle, $childProc.Handle)) {
        try { $childProc.Kill() } catch {}
        throw "Failed to assign smh-client (PID=$($childProc.Id)) to Kill-On-Close Job Object; aborted fail-closed."
    }
    $childProc.WaitForExit()
}
finally {
    if ($null -ne $jobHandle -and $jobHandle -ne [IntPtr]::Zero) {
        [SmhOwnerLifetime]::CloseJob($jobHandle)
    }
    foreach ($v in $consentVars) {
        Remove-Item "Env:$v" -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $plugRoot) {
        Remove-Item -LiteralPath $plugRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $OwnerFile) {
        Remove-Item -LiteralPath $OwnerFile -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $ExpiresFile) {
        Remove-Item -LiteralPath $ExpiresFile -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $StopFile) {
        Remove-Item -LiteralPath $StopFile -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Cleaned up transient consent env vars, owner/lease markers, Job Object, temp plugin dir, and stop file (paired key preserved)." -ForegroundColor Cyan
}
