# End-to-end test of the hook installer as a Windows endpoint runs it:
# trustguard-hook.ps1 -Install / -Uninstall handing over to
# trustguard-windsurf.exe. Nothing but PowerShell: it runs on Windows
# PowerShell 5.1, which ships with Windows, and on pwsh.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\installer.ps1 -Binary bin\trustguard-windsurf.exe

param([Parameter(Mandatory = $true)][string]$Binary)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("FAIL: $Message")
    exit 1
}

$Root = Split-Path -Parent $PSScriptRoot
$Hook = Join-Path (Join-Path $Root 'hooks') 'trustguard-hook.ps1'
$Shell = (Get-Process -Id $PID).Path
$OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows

$TestRoot = Join-Path ([IO.Path]::GetTempPath()) ('trustguard-installer-' + [guid]::NewGuid().ToString('N'))
$HomeDir = Join-Path $TestRoot 'home'
$BinDir = Join-Path (Join-Path $HomeDir '.trustguard') 'bin'
$HooksDir = Join-Path (Join-Path $HomeDir '.trustguard') 'windsurf-hooks'
$Devin = Join-Path (Join-Path (Join-Path $HomeDir '.config') 'devin') 'config.json'
$Cascade = Join-Path (Join-Path (Join-Path $HomeDir '.codeium') 'windsurf') 'hooks.json'
$Project = Join-Path $TestRoot 'project'
$ProjectHooks = Join-Path (Join-Path $Project '.devin') 'hooks.v1.json'

foreach ($dir in @($BinDir, (Split-Path $Devin), (Split-Path $Cascade), $Project)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
$Exe = Join-Path $BinDir 'trustguard-windsurf.exe'
Copy-Item -Path $Binary -Destination $Exe
if (-not $OnWindows) { & chmod 0755 $Exe }

$env:USERPROFILE = $HomeDir
$env:HOME = $HomeDir
$env:TRUSTGUARD_WINDSURF_BIN_DIR = $BinDir

function Invoke-Bootstrap([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $out = & $Shell -NoProfile -ExecutionPolicy Bypass -File $Hook @Arguments 2>&1 | ForEach-Object { "$_" }
    $script:Output = $out -join "`n"
    return $LASTEXITCODE
}

function Read-Json([string]$Path) { Get-Content -Raw -Path $Path | ConvertFrom-Json }
function Names($Object) { @($Object.PSObject.Properties | ForEach-Object { $_.Name }) }
function Snapshot { (@($Devin, $Cascade, $ProjectHooks) | ForEach-Object { (Get-FileHash -Algorithm SHA256 $_).Hash }) -join ',' }

try {
    # Someone else's hooks and settings, which must survive every step.
    [IO.File]::WriteAllText($Devin, '{"model": "swe-1", "hooks": {' +
        '"SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "echo start"}]}],' +
        '"PreToolUse": [{"matcher": "exec", "hooks": [{"type": "command", "command": "audit && log"}]}]}}')
    # Windows PowerShell 5.1 writes UTF-8 with a BOM: the installer must cope.
    Set-Content -Encoding UTF8 -Path $Cascade -Value '{"hooks": {"pre_run_command": [{"command": "my-linter"}]}, "other": 1}'

    # --- install ----------------------------------------------------------
    $code = Invoke-Bootstrap @('-Install', '-AgentHost', 'both', '-Project', $Project)
    if ($code -ne 0) { Fail "install exited $code`n$Output" }
    if ($Output -notmatch 'evaluates every event twice') { Fail "-AgentHost both must warn`n$Output" }
    foreach ($name in @('trustguard-hook.ps1', 'trustguard-hook.sh')) {
        if (-not (Test-Path -PathType Leaf (Join-Path $HooksDir $name))) { Fail "$name not installed" }
    }

    $want = if ($OnWindows) {
        'powershell -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $HooksDir 'trustguard-hook.ps1') + '"'
    } else {
        'bash "' + (Join-Path $HooksDir 'trustguard-hook.sh') + '"'
    }
    $d = Read-Json $Devin
    if ((Names $d.hooks).Count -ne 5) { Fail "Devin: four events plus SessionStart, got $(Names $d.hooks)" }
    if ($d.model -ne 'swe-1') { Fail 'Devin: unrelated key lost' }
    if (@($d.hooks.SessionStart)[0].hooks[0].command -ne 'echo start') { Fail 'Devin: foreign event lost' }
    if (@($d.hooks.PreToolUse).Count -ne 2 -or @($d.hooks.PreToolUse)[0].hooks[0].command -ne 'audit && log') { Fail 'Devin: foreign PreToolUse hook lost' }
    foreach ($ev in @('UserPromptSubmit', 'PreToolUse', 'PostToolUse', 'Stop')) {
        $entry = @($d.hooks.$ev)[-1]
        # Not $hook: PowerShell names are case-insensitive and $Hook is the bootstrap.
        $first = @($entry.hooks)[0]
        if ($entry.matcher -ne '' -or $first.type -ne 'command' -or $first.command -ne $want -or $first.timeout -ne 30) {
            Fail "Devin: $ev entry is $($entry | ConvertTo-Json -Depth 5 -Compress), want command $want"
        }
    }

    $c = Read-Json $Cascade
    if ((Names $c.hooks).Count -ne 7) { Fail "Cascade: seven events, got $(Names $c.hooks)" }
    if ($c.other -ne 1 -or @($c.hooks.pre_run_command)[0].command -ne 'my-linter') { Fail 'Cascade: foreign entry lost' }
    if (@($c.hooks.pre_run_command)[1].show_output -ne $true) { Fail 'Cascade: show_output' }
    if ((Names @($c.hooks.post_cascade_response)[0]) -contains 'show_output') { Fail 'Cascade: post_cascade_response must not carry show_output' }
    if (-not @($c.hooks.pre_user_prompt)[0].powershell.EndsWith('trustguard-hook.ps1"')) { Fail 'Cascade: powershell command' }

    $p = Read-Json $ProjectHooks
    if ((Names $p).Count -ne 4 -or (Names $p) -contains 'hooks') { Fail "project hooks.v1.json: $(Names $p)" }

    # --- idempotent re-apply ----------------------------------------------
    $before = Snapshot
    $code = Invoke-Bootstrap @('-Install', '-AgentHost', 'both', '-Project', $Project, '-Quiet')
    if ($code -ne 0) { Fail "re-install exited $code`n$Output" }
    if ((Snapshot) -ne $before) { Fail 're-running install changed the configs' }

    # --- malformed config: exit 3, file untouched --------------------------
    $broken = Join-Path $TestRoot 'broken.json'
    [IO.File]::WriteAllText($broken, '{"hooks": {')
    $code = Invoke-Bootstrap @('-Install', '-DevinConfig', $broken, '-Quiet')
    if ($code -ne 3) { Fail "malformed config must exit 3, got $code`n$Output" }
    if ([IO.File]::ReadAllText($broken) -ne '{"hooks": {') { Fail 'malformed config was rewritten' }
    if (-not $Output.Contains($broken)) { Fail "the error must name the file`n$Output" }

    $code = Invoke-Bootstrap @('-Install', '-AgentHost', 'nope')
    if ($code -ne 2) { Fail "a bad -AgentHost must exit 2, got $code" }

    # --- uninstall --------------------------------------------------------
    $code = Invoke-Bootstrap @('-Uninstall', '-AgentHost', 'both', '-Project', $Project)
    if ($code -ne 0) { Fail "uninstall exited $code`n$Output" }
    foreach ($f in @($Devin, $Cascade, $ProjectHooks)) {
        if ((Get-Content -Raw $f).Contains('trustguard-hook')) { Fail "TrustGuard entries left in $f" }
    }
    $d = Read-Json $Devin
    if ((((Names $d.hooks) | Sort-Object) -join ',') -ne 'PreToolUse,SessionStart') { Fail "Devin: emptied events must be dropped, got $(Names $d.hooks)" }
    if ($d.model -ne 'swe-1' -or @($d.hooks.PreToolUse)[0].hooks[0].command -ne 'audit && log') { Fail 'Devin: foreign data after uninstall' }
    $c = Read-Json $Cascade
    if (((Names $c.hooks) -join ',') -ne 'pre_run_command' -or @($c.hooks.pre_run_command).Count -ne 1 -or $c.other -ne 1) { Fail 'Cascade after uninstall' }
    if ((Get-Content -Raw $ProjectHooks).Trim() -ne '{}') { Fail 'project file after uninstall' }

    $before = Snapshot
    $code = Invoke-Bootstrap @('-Uninstall', '-AgentHost', 'both', '-Project', $Project, '-Quiet')
    if ($code -ne 0) { Fail "second uninstall exited $code" }
    if ((Snapshot) -ne $before) { Fail 'a second uninstall changed the configs' }

    # --- purge --------------------------------------------------------------
    $code = Invoke-Bootstrap @('-Install', '-Quiet')
    if ($code -ne 0) { Fail "install before purge exited $code`n$Output" }
    $code = Invoke-Bootstrap @('-Uninstall', '-Purge', '-Quiet')
    if ($code -ne 0) { Fail "uninstall -Purge exited $code`n$Output" }
    if (Test-Path $HooksDir) { Fail '-Purge left the hooks dir' }
    if (Test-Path $Exe) { Fail '-Purge left the binary' }

    Write-Output 'installer tests passed'
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TestRoot
}
