# Bootstrap for the TrustGuard Windsurf hooks (Windows).
#
# Mirror of trustguard-hook.sh: prefers a PATH-installed trustguard-windsurf,
# otherwise installs the pinned release for this arch into
# %USERPROFILE%\.trustguard\bin in the background, verifying its SHA-256
# against the table below. Every bootstrap failure fails open.
#
# Installer mode, for endpoints with nothing but what the OS ships:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File trustguard-hook.ps1 -Install   [options]
#   powershell -NoProfile -ExecutionPolicy Bypass -File trustguard-hook.ps1 -Uninstall [options]
#
# resolves the binary the same way, downloads the pinned release in the
# foreground when none is installed, and hands over to
# `trustguard-windsurf install|uninstall` - the same merge as on macOS and
# Linux. Options map one to one onto the binary's flags:
#   -AgentHost devin|cascade|both  -HooksDir DIR  -DevinConfig PATH
#   -CascadeConfig PATH  -Project DIR  -InstallBinary  -Purge  -Quiet
# Unlike a hook event, installer mode fails loudly: any problem exits non-zero
# with the binary's exit code (0 ok, 1 failed, 2 usage, 3 malformed config).

param(
    [switch]$InstallOnly,
    [switch]$Install,
    [switch]$Uninstall,
    [string]$AgentHost,
    [string]$HooksDir,
    [string]$DevinConfig,
    [string]$CascadeConfig,
    [string]$Project,
    [switch]$InstallBinary,
    [switch]$Purge,
    [switch]$Quiet
)

$Version = '0.1.3'

$Sha256 = @{
    'amd64' = 'd8978bdc90930a9297294d251b407370bd26e0df91769d87024259c018960529'
    'arm64' = 'b3508610fbb546d214603b22c11b15664922ab45058f62a2914d9da13b806266'
}

# Cascade writes the event and closes stdin; it may span several lines. The
# trailing newline is dropped because PowerShell adds its own when it pipes
# the string to the binary.
if ($Install -and $Uninstall) {
    [Console]::Error.WriteLine('trustguard-windsurf installer: use either -Install or -Uninstall')
    exit 2
}
$Mode = if ($Install) { 'install' } elseif ($Uninstall) { 'uninstall' } else { '' }

$Stdin = if ($InstallOnly -or $Mode) { $null } else { [Console]::In.ReadToEnd().TrimEnd("`r", "`n") }

function Invoke-Hook([string]$Exe) {
    $out = $Stdin | & $Exe hook
    if ($null -ne $out) { Write-Output $out }
    exit $LASTEXITCODE
}

function Invoke-Installer([string]$Exe) {
    # Trailing separators are trimmed: "C:\dir\" would escape the closing quote
    # when PowerShell 5.1 builds the native command line.
    $argv = @($Mode)
    if ($Mode -eq 'install') { $argv += @('--from', $PSScriptRoot) }
    if ($AgentHost) { $argv += @('--host', $AgentHost) }
    if ($HooksDir) { $argv += @('--hooks-dir', $HooksDir.TrimEnd('\', '/')) }
    if ($DevinConfig) { $argv += @('--devin-config', $DevinConfig) }
    if ($CascadeConfig) { $argv += @('--cascade-config', $CascadeConfig) }
    if ($Project) { $argv += @('--project', $Project.TrimEnd('\', '/')) }
    if ($InstallBinary) { $argv += '--install-binary' }
    if ($Purge) { $argv += '--purge' }
    if ($Quiet) { $argv += '--quiet' }

    & $Exe @argv
    $code = $LASTEXITCODE
    if ($code -eq 0 -and $Purge) {
        # Windows cannot delete a running executable, so the binary leaves
        # itself behind; it has exited now.
        Get-ChildItem -Path $script:binDir -Filter 'trustguard-windsurf*.exe' -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    exit $code
}

function Exit-FailOpen([string]$Message) {
    if ($Mode) {
        [Console]::Error.WriteLine("trustguard-windsurf installer: $Message")
        exit 1
    }
    [Console]::Error.WriteLine("trustguard-windsurf bootstrap: $Message - allowing without evaluation")
    # Exit 0 is allow in the Cascade contract; stdout stays empty.
    exit 0
}

function Install-Binary([string]$Url, [string]$Target, [string]$WantSha) {
    $tmp = "$Target.download.$PID"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $tmp -TimeoutSec 300
        $gotSha = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToLowerInvariant()
        if ($gotSha -ne $WantSha.ToLowerInvariant()) { throw "checksum mismatch (got $gotSha, want $WantSha)" }
        Move-Item -Force $tmp $Target
    } catch {
        Remove-Item -Force -ErrorAction SilentlyContinue $tmp
        [Console]::Error.WriteLine("trustguard-windsurf bootstrap: install failed: $($_.Exception.Message)")
    }
}

try {
    $binDir = if ($env:TRUSTGUARD_WINDSURF_BIN_DIR) { $env:TRUSTGUARD_WINDSURF_BIN_DIR } else { Join-Path $env:USERPROFILE '.trustguard\bin' }
    $baseUrl = if ($env:TRUSTGUARD_WINDSURF_DOWNLOAD_BASE) { $env:TRUSTGUARD_WINDSURF_DOWNLOAD_BASE } else { 'https://github.com/NeuralTrust/trustguard-windsurf-plugin/releases/download' }

    $onPath = Get-Command 'trustguard-windsurf' -ErrorAction SilentlyContinue
    if ($onPath -and $Mode) { Invoke-Installer $onPath.Source }
    if ($onPath -and -not $InstallOnly) { Invoke-Hook $onPath.Source }

    # Local and MDM installs use the stable, unversioned filename.
    $localBin = Join-Path $binDir 'trustguard-windsurf.exe'
    if ((Test-Path -PathType Leaf $localBin) -and $Mode) { Invoke-Installer $localBin }
    if ((Test-Path -PathType Leaf $localBin) -and -not $InstallOnly) { Invoke-Hook $localBin }

    $bin = Join-Path $binDir "trustguard-windsurf-$Version.exe"
    if ((Test-Path $bin) -and $Mode) { Invoke-Installer $bin }
    if ((Test-Path $bin) -and -not $InstallOnly) { Invoke-Hook $bin }

    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        default { Exit-FailOpen "unsupported arch $($env:PROCESSOR_ARCHITECTURE); install trustguard-windsurf manually" }
    }
    $wantSha = $Sha256[$arch]
    if (-not $wantSha) {
        Exit-FailOpen "no pinned checksum for windows/$arch (release $Version not published yet?); install trustguard-windsurf manually"
    }

    $url = "$baseUrl/v$Version/trustguard-windsurf_${Version}_windows_$arch.exe"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $lock = Join-Path $binDir "install-windsurf-$Version.lock"

    # Installer mode needs the binary now: fetch it in the foreground.
    if ($Mode) {
        Install-Binary $url $bin $wantSha
        if (-not (Test-Path -PathType Leaf $bin)) { Exit-FailOpen "could not download and verify $url" }
        Invoke-Installer $bin
    }

    if ($InstallOnly) {
        Install-Binary $url $bin $wantSha
        Remove-Item -Force -Recurse -ErrorAction SilentlyContinue $lock
        exit 0
    }

    if ((Test-Path $lock) -and ((Get-Item $lock).CreationTime -lt (Get-Date).AddMinutes(-10))) {
        Remove-Item -Force -Recurse -ErrorAction SilentlyContinue $lock
    }
    if (-not (Test-Path $lock)) {
        New-Item -ItemType Directory -Path $lock -ErrorAction SilentlyContinue | Out-Null
        Start-Process -FilePath 'powershell' -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-InstallOnly'
        )
    }
    Exit-FailOpen "trustguard-windsurf $Version not installed yet; fetching it in the background"
} catch {
    Exit-FailOpen "unexpected error: $($_.Exception.Message)"
}
