$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$info = New-Object System.Diagnostics.ProcessStartInfo
$info.FileName = Join-Path $root 'target\debug\smh-server.exe'
$info.Arguments = '127.0.0.1:0 --once'
$info.WorkingDirectory = $root
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.CreateNoWindow = $true
$server = [System.Diagnostics.Process]::Start($info)
try {
    $stderr = $server.StandardError.ReadToEndAsync()
    $ready = $server.StandardOutput.ReadLineAsync()
    if (!$ready.Wait(10000)) { throw 'Server did not start in time' }
    $line = $ready.Result
    if ($line -notmatch '^LISTENING (127\.0\.0\.1:\d+)$') {
        throw "Unexpected server readiness message: $line"
    }
    $address = $Matches[1]
    $stdout = $server.StandardOutput.ReadToEndAsync()
    Write-Output "SERVER_PID=$($server.Id) ADDRESS=$address"
    & (Join-Path $root 'target\debug\smh-client.exe') $address
    $clientExit = $LASTEXITCODE
    if ($clientExit -ne 0) { throw "Client exit code $clientExit" }
    if (!$server.WaitForExit(10000)) { throw 'Server did not exit after the exchange' }
    $serverLog = $line + [Environment]::NewLine + $stdout.GetAwaiter().GetResult()
    $errorLog = $stderr.GetAwaiter().GetResult()
    Write-Output 'SERVER_LOG'
    Write-Output $serverLog
    if ($errorLog) { Write-Output $errorLog }
    if ($server.ExitCode -ne 0) { throw "Server exit code $($server.ExitCode)" }
    if ($serverLog -notmatch 'HELLO received; OK sent' -or $serverLog -notmatch 'DISCONNECTED') {
        throw 'Handshake log verification failed'
    }
    Write-Output "CLIENT_EXIT=$clientExit SERVER_EXIT=$($server.ExitCode)"
    Write-Output 'LOCAL_SMOKE_PASS'
} finally {
    if (!$server.HasExited) { $server.Kill(); $server.WaitForExit() }
    $server.Dispose()
}
