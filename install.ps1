#Requires -Version 5.1
<#
.SYNOPSIS
    Install Seamless Modular Hub (SMH) client + manager from GitHub Releases.
#>
param(
    [string]$Version = '',
    [string]$Repo = 'Belboy47/seamless-modular-hub',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'smh')
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$headers = @{ 'User-Agent' = 'smh-installer' }
$apiUrl = if ($Version) {
    "https://api.github.com/repos/$Repo/releases/tags/$Version"
} else {
    "https://api.github.com/repos/$Repo/releases?per_page=10"
}

Write-Host "[*] Checking GitHub releases ($Repo)..." -ForegroundColor Cyan
$resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers
$release = if ($Version) { $resp } else { $resp | Where-Object { -not $_.draft } | Select-Object -First 1 }
if (-not $release) { throw "No published release found for $Repo." }

$tag = $release.tag_name
$asset = $release.assets | Where-Object { $_.name -match '^smh-client-.*windows-x86_64\.zip$' } | Select-Object -First 1
if (-not $asset) { throw "Release $tag does not contain a Windows client zip asset." }

$sumsAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("smh-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $zipPath = Join-Path $tmpDir $asset.name
    Write-Host "[*] Downloading $($asset.name) ($tag)..." -ForegroundColor Cyan
    $curlBin = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curlBin) {
        & curl.exe -fSL --retry 3 --retry-delay 2 -A 'smh-installer' -o $zipPath $asset.browser_download_url
        if ($LASTEXITCODE -ne 0) { throw "curl.exe failed downloading $($asset.name) (exit $LASTEXITCODE)" }
    } else {
        Invoke-WebRequest -Uri $asset.browser_download_url -Headers $headers -OutFile $zipPath -UseBasicParsing
    }

    if ($sumsAsset) {
        $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'
        if ($curlBin) {
            & curl.exe -fSL --retry 3 --retry-delay 2 -A 'smh-installer' -o $sumsPath $sumsAsset.browser_download_url
        } else {
            Invoke-WebRequest -Uri $sumsAsset.browser_download_url -Headers $headers -OutFile $sumsPath -UseBasicParsing
        }
        $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match ([regex]::Escape($asset.name) + '$') } | Select-Object -First 1
        if ($expectedLine) {
            $expected = ($expectedLine.Trim() -split '\s+')[0].ToUpperInvariant()
            $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch for $($asset.name): expected $expected, got $actual"
            }
            Write-Host "[OK] SHA-256 verified ($($actual.Substring(0,12))...)" -ForegroundColor Green
        }
    }

    $extractDir = Join-Path $tmpDir 'extract'
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    $sourceRoot = $extractDir
    if (-not (Test-Path (Join-Path $sourceRoot 'bin'))) {
        $sub = Get-ChildItem -Path $extractDir -Directory | Select-Object -First 1
        if ($sub -and (Test-Path (Join-Path $sub.FullName 'bin'))) {
            $sourceRoot = $sub.FullName
        }
    }

    $runningProcs = Get-Process -Name 'smh-client','smh-plugin-*' -ErrorAction SilentlyContinue
    if ($runningProcs) {
        Write-Host "[*] Stopping running SMH processes before updating..." -ForegroundColor Yellow
        $runningProcs | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    foreach ($item in @('bin', 'plugins', 'LICENSE')) {
        $src = Join-Path $sourceRoot $item
        if (Test-Path $src) {
            $dst = Join-Path $InstallDir $item
            if (Test-Path $src -PathType Container) {
                if (Test-Path $dst) {
                    Remove-Item -Recurse -Force $dst -ErrorAction SilentlyContinue
                }
                New-Item -ItemType Directory -Force -Path $dst | Out-Null
                $null = & robocopy.exe $src $dst /E /IS /IT /R:2 /W:1 /NFL /NDL /NJH /NJS /NC /NS /NP
                if ($LASTEXITCODE -ge 8) {
                    throw "robocopy failed copying $item to $dst (exit $LASTEXITCODE)"
                }
                $global:LASTEXITCODE = 0
            } else {
                Copy-Item -Force $src $dst
            }
        }
    }

    $binDir = Join-Path $InstallDir 'bin'
    $smhExe = Join-Path $binDir 'smh.exe'
    if (-not (Test-Path $smhExe)) {
        throw "Installed archive did not contain bin\smh.exe"
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    $parts = $userPath -split ';' | Where-Object { $_ -ne '' }
    if ($parts -notcontains $binDir) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $binDir) -join ';'), 'User')
    }

    $winAppsShim = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smh.cmd'
    if (Test-Path $winAppsShim) {
        Remove-Item -Force $winAppsShim -ErrorAction SilentlyContinue
    }

    if (($env:Path -split ';') -notcontains $binDir) {
        $env:Path = "$binDir;$env:Path"
    }

    Write-Host "`n[OK] Installed SMH $tag to $InstallDir" -ForegroundColor Green
    Write-Host "     Run:  smh  (open a new terminal if 'smh' is not yet on PATH)" -ForegroundColor White
}
finally {
    if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue }
}
