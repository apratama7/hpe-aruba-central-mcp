<#
.SYNOPSIS
  hpen-mcp-server-apratama: set up the MCP servers of this repository for Claude Desktop (Windows).

.DESCRIPTION
  Windows counterpart of setup.sh. The first argument picks the server: central (default), apstra or all.

  Aruba Central ("central" may be left out, so the older commands keep working):
    .\setup.ps1                   install + register with Claude Desktop in MOCK mode (dummy data)
    .\setup.ps1 -Live             use real Central credentials (asked interactively)
    .\setup.ps1 -Stream           also run the stream collector in the background (simulator)
    .\setup.ps1 -Live -Stream     stream collector against the real Central (needs Advanced licenses)
    .\setup.ps1 -StopStream       stop and remove the stream collector
    .\setup.ps1 -StreamStatus     collector status + log tail

  Apstra:
    .\setup.ps1 apstra            register the Apstra server in MOCK mode (in-memory blueprint)
    .\setup.ps1 apstra -Live      real Apstra: URL, user, password, TLS check, and the blueprint(s) it may change

    .\setup.ps1 all [-Live]       both, one after the other

  If script execution is blocked by the execution policy, run it as:
    powershell -ExecutionPolicy Bypass -File .\setup.ps1 [-Live] [-Stream]

  Optional: $env:CENTRAL_CA_BUNDLE = "C:\path\root-ca.pem" before running with -Live
  (only when SSL inspection is used and its root CA is not in the Windows certificate store).

  The Claude Desktop config is backed up before it is changed. Other MCP servers, and the
  CENTRAL_HUB_* / CENTRAL_STREAM_* / CENTRAL_APPROVAL_MODE settings of this one, are kept.
  -Live asks whether to allow configuration changes (default: no, read-only) and pins the server
  to the GreenLake workspace of the credentials you enter (CENTRAL_EXPECTED_WORKSPACE).
  Both config locations are handled: the standard installer (%APPDATA%\Claude) and the
  Microsoft Store / WinGet / MSIX install (%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude).

  The stream collector runs as a per-user Task Scheduler task (started at logon, restarted on failure).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("central", "apstra", "all")]
    [string]$Server = "central",
    [switch]$Live,
    [switch]$Stream,
    [switch]$StopStream,
    [switch]$StreamStatus
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0

$Dir       = $PSScriptRoot
$TaskName  = "aruba-central-mcp-collector"
$StateDir  = Join-Path $env:USERPROFILE ".aruba-central-mcp"
$LogDir    = Join-Path $env:LOCALAPPDATA "aruba-central-mcp"
$Log       = Join-Path $LogDir "collector.log"
$Launcher  = Join-Path $StateDir "collector-launch.py"
$EnvFile   = Join-Path $StateDir "collector-env.json"
$VenvPy    = Join-Path $Dir ".venv\Scripts\python.exe"
$VenvPyw   = Join-Path $Dir ".venv\Scripts\pythonw.exe"
$UserId    = "$env:USERDOMAIN\$env:USERNAME"
$Mode      = if ($Live) { "live" } else { "mock" }

function Write-Step([string]$msg) { Write-Host "==> $msg" }

# Config locations: the MSIX install reads a virtualized copy, the standard installer reads %APPDATA%.
function Get-ClaudeConfigs {
    $found = @()
    $msixPkg = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Packages") -Directory -Filter "Claude_*" -ErrorAction SilentlyContinue |
               Select-Object -First 1
    $std = Join-Path $env:APPDATA "Claude\claude_desktop_config.json"
    if ($msixPkg) {
        $found += Join-Path $msixPkg.FullName "LocalCache\Roaming\Claude\claude_desktop_config.json"
    }
    if (-not $msixPkg -or (Test-Path $std)) { $found += $std }
    return ,$found
}

if ($Server -eq "all") {
    & $PSCommandPath central -Live:$Live -Stream:$Stream
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host ""
    & $PSCommandPath apstra -Live:$Live
    exit $LASTEXITCODE
}
if ($Server -eq "apstra" -and ($Stream -or $StopStream -or $StreamStatus)) {
    throw "The stream options are for Aruba Central only."
}

function Invoke-Checked([string]$exe, [string[]]$arguments, [string]$what) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)." }
}

function Stop-Collector {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    # Make sure no collector process is left behind.
    Get-CimInstance Win32_Process -Filter "Name like 'python%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -like "*collector-launch.py*" } |
        ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate | Out-Null }
}

# ---------------------------------------------------------------------------
# -StopStream / -StreamStatus
# ---------------------------------------------------------------------------

if ($StopStream) {
    Stop-Collector
    foreach ($f in @($Launcher, $EnvFile)) { if (Test-Path $f) { Remove-Item $f -Force } }
    Write-Host "Stream collector stopped and removed from Task Scheduler. Existing data stays in $StateDir"
    exit 0
}

if ($StreamStatus) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName
        Write-Host "State: $($task.State)   Last run: $($info.LastRunTime)   Last result: $($info.LastTaskResult)"
    } else {
        Write-Host "The collector is not running."
    }
    Write-Host "--- last log lines ($Log) ---"
    if (Test-Path $Log) { Get-Content $Log -Tail 20 } else { Write-Host "(no log yet)" }
    exit 0
}

# ---------------------------------------------------------------------------
# 1. Python 3.10+
# ---------------------------------------------------------------------------

function Find-Python {
    $candidates = @(
        @{ Exe = "py";      Args = @("-3") },
        @{ Exe = "python";  Args = @() },
        @{ Exe = "python3"; Args = @() }
    )
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $probe = @($c.Args) + @("-c", "import sys; print(1 if sys.version_info >= (3, 10) else 0)")
            $out = & $c.Exe @probe 2>$null
            if ($LASTEXITCODE -eq 0 -and "$out".Trim() -eq "1") { return $c }
        } catch { }
    }
    return $null
}

$py = Find-Python
if (-not $py) {
    throw ("Python 3.10+ not found. Install it from https://www.python.org/downloads/windows/ " +
           "(tick 'Add python.exe to PATH') or run: winget install Python.Python.3.12")
}

# ---------------------------------------------------------------------------
# 2. Virtualenv + dependencies
# ---------------------------------------------------------------------------

Write-Step "Preparing the virtualenv in $Dir\.venv"
if (-not (Test-Path $VenvPy)) {
    Invoke-Checked $py.Exe (@($py.Args) + @("-m", "venv", (Join-Path $Dir ".venv"))) "Creating the virtualenv"
}
Invoke-Checked $VenvPy @("-m", "pip", "install", "-q", "--upgrade", "pip") "Upgrading pip"
Invoke-Checked $VenvPy @("-m", "pip", "install", "-q", "-r", (Join-Path $Dir "requirements.txt")) "Installing dependencies"

# ---------------------------------------------------------------------------
# Apstra: self-test, credentials, blueprint pinning and registration, then stop
# ---------------------------------------------------------------------------

if ($Server -eq "apstra") {
    Write-Step "Self-test (Apstra, mock)"
    Invoke-Checked $VenvPy @((Join-Path $Dir "selftest_apstra.py")) "Self-test"

    $AUrl = ""; $AUser = ""; $APass = ""; $AVerify = "1"; $AWrite = "0"; $APins = ""
    if ($Live) {
        $AUrl = (Read-Host "APSTRA_URL (e.g. https://apstra.example.local)").Trim().TrimEnd("/")
        if ($AUrl -notmatch '^https?://[^/\s]+$') { throw "APSTRA_URL must look like https://host or https://host:port" }
        $AUser = (Read-Host "APSTRA_USERNAME").Trim()
        $secure = Read-Host "APSTRA_PASSWORD (hidden)" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $APass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        $ans = Read-Host "Verify the Apstra TLS certificate? Answer n only for a lab with a self-signed certificate [Y/n]"
        if ($ans -match '^[Nn]') { $AVerify = "0" }

        Write-Step "Testing the connection to Apstra"
        $env:APSTRA_URL = $AUrl; $env:APSTRA_USERNAME = $AUser; $env:APSTRA_PASSWORD = $APass
        $env:APSTRA_VERIFY_SSL = $AVerify
        try {
            $check = (& $VenvPy (Join-Path $Dir "apstra_server.py") --check 2>$null | Select-Object -Last 1)
            $checkExit = $LASTEXITCODE
        } finally {
            Remove-Item Env:APSTRA_URL, Env:APSTRA_USERNAME, Env:APSTRA_PASSWORD, Env:APSTRA_VERIFY_SSL -ErrorAction SilentlyContinue
        }
        if ($checkExit -ne 0 -or -not $check) { throw "Connection to Apstra failed: $check" }
        $info = $check | ConvertFrom-Json
        $verProp = $info.PSObject.Properties['version']
        $verText = if ($verProp -and $verProp.Value.PSObject.Properties['version']) { $verProp.Value.version } else { "unknown" }
        Write-Host "    Apstra version: $verText"
        $bps = @($info.blueprints)
        for ($i = 0; $i -lt $bps.Count; $i++) { Write-Host ("    [{0}] {1}  ({2})" -f ($i + 1), $bps[$i].label, $bps[$i].id) }
        Write-Host "    Write mode lets Claude stage, deploy, revert and roll back, after you approve each plan."
        $ans = Read-Host "Allow changes in Apstra? [y/N]"
        if ($ans -match '^[Yy]') {
            $picks = Read-Host "Blueprint number(s) this server may change, comma-separated (e.g. 1 or 1,3)"
            $ids = @()
            foreach ($p in ($picks -replace '\s', '').Split(',')) {
                $n = 0
                if ([int]::TryParse($p, [ref]$n) -and $n -ge 1 -and $n -le $bps.Count) {
                    $id = $bps[$n - 1].id
                    if ($ids -notcontains $id) { $ids += $id }
                }
            }
            $APins = $ids -join ","
            if ($APins) { $AWrite = "1"; Write-Host "    Write mode: ON, pinned to $APins" }
            else { Write-Host "    No valid blueprint selected: write mode stays OFF" }
        } else {
            Write-Host "    Write mode: OFF (read-only)"
        }
    }

    $configs = Get-ClaudeConfigs
    $key = "apstra"
    foreach ($c in $configs) {
        if (-not (Test-Path $c)) { continue }
        $raw = (Get-Content $c -Raw -Encoding UTF8)
        if (-not $raw -or -not $raw.Trim()) { continue }
        $cfgObj = $raw.TrimStart([char]0xFEFF) | ConvertFrom-Json
        $servers = $cfgObj.PSObject.Properties['mcpServers']
        if (-not $servers) { continue }
        $existing = $servers.Value.PSObject.Properties['apstra']
        if ($existing) {
            $argsProp = $existing.Value.PSObject.Properties['args']
            $argText = if ($argsProp) { ($argsProp.Value -join " ") } else { "" }
            $cmdProp = $existing.Value.PSObject.Properties['command']
            $cmdText = if ($cmdProp) { $cmdProp.Value } else { "" }
            if ($argText -notlike "*apstra_server.py*") {
                Write-Host "Claude Desktop already has another MCP server called 'apstra': $cmdText $argText"
                $ans = Read-Host "Replace it with this one? (n = register this one as 'apstra-guarded') [y/N]"
                if ($ans -notmatch '^[Yy]') { $key = "apstra-guarded" }
            }
        }
        break
    }

    $apstraScript = @'
import json, os, shutil, time

d, key = os.environ["DIR"], os.environ["KEY"]
stamp = time.strftime("%Y%m%d-%H%M%S")
for cfg_path in [p for p in os.environ["CONFIGS"].split("|") if p]:
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    cfg = {}
    if os.path.exists(cfg_path):
        shutil.copy2(cfg_path, f"{cfg_path}.bak.{stamp}")
        with open(cfg_path, encoding="utf-8-sig") as f:
            raw = f.read().strip()
        cfg = json.loads(raw) if raw else {}
    old_env = ((cfg.get("mcpServers") or {}).get(key) or {}).get("env") or {}
    # keep settings this script does not manage
    env = {k: v for k, v in old_env.items() if k in ("APSTRA_APPROVAL_MODE", "APSTRA_CA_BUNDLE", "APSTRA_STATE_DIR",
                                                     "APSTRA_DEPLOY_TIMEOUT", "APSTRA_POSTCHECK_SECONDS")}
    if os.environ["MODE"] == "live":
        env.update({"APSTRA_URL": os.environ["A_URL"], "APSTRA_USERNAME": os.environ["A_USER"],
                    "APSTRA_PASSWORD": os.environ["A_PASS"], "APSTRA_VERIFY_SSL": os.environ["A_VERIFY"]})
        if os.environ.get("A_CA"):
            env["APSTRA_CA_BUNDLE"] = os.environ["A_CA"]
        if os.environ.get("A_WRITE") == "1" and os.environ.get("A_PINS"):
            env["APSTRA_WRITE_ENABLED"] = "1"
            env["APSTRA_ALLOWED_BLUEPRINTS"] = os.environ["A_PINS"]
    else:
        env["APSTRA_MOCK"] = "1"
    cfg.setdefault("mcpServers", {})[key] = {
        "command": os.path.join(d, ".venv", "Scripts", "python.exe"),
        "args": [os.path.join(d, "apstra_server.py")],
        "env": env,
    }
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    print("Updated", cfg_path)
'@
    $tmpA = Join-Path $env:TEMP ("apstra-mcp-setup-" + [guid]::NewGuid().ToString("N") + ".py")
    Set-Content -Path $tmpA -Value $apstraScript -Encoding UTF8
    $names = @("DIR", "KEY", "MODE", "CONFIGS", "A_URL", "A_USER", "A_PASS", "A_VERIFY", "A_WRITE", "A_PINS", "A_CA")
    $env:DIR = $Dir; $env:KEY = $key; $env:MODE = $Mode; $env:CONFIGS = ($configs -join "|")
    $env:A_URL = $AUrl; $env:A_USER = $AUser; $env:A_PASS = $APass; $env:A_VERIFY = $AVerify
    $env:A_WRITE = $AWrite; $env:A_PINS = $APins
    $env:A_CA = if ($env:APSTRA_CA_BUNDLE) { $env:APSTRA_CA_BUNDLE } else { "" }
    try {
        Invoke-Checked $VenvPy @($tmpA) "Updating the Claude Desktop config"
    } finally {
        foreach ($n in $names) { Remove-Item "Env:$n" -ErrorAction SilentlyContinue }
        Remove-Item $tmpA -Force -ErrorAction SilentlyContinue
    }
    Write-Host ""
    Write-Host "Done. '$key' is registered in Claude Desktop ($Mode mode)."
    Write-Host "Quit Claude Desktop completely (tray icon > Quit) and open it again to load the server."
    if (-not $Live) { Write-Host "Once you have Apstra credentials, run: .\setup.ps1 apstra -Live" }
    exit 0
}

# ---------------------------------------------------------------------------
# 3. Self-test (mock mode)
# ---------------------------------------------------------------------------

Write-Step "Self-test"
$env:CENTRAL_MOCK = "1"
try {
    Invoke-Checked $VenvPy @((Join-Path $Dir "selftest.py")) "Self-test"
} finally {
    Remove-Item Env:CENTRAL_MOCK -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 4. Credentials (live mode)
# ---------------------------------------------------------------------------

$BaseUrl = ""; $ClientId = ""; $ClientSecret = ""; $Write = "0"; $WsId = ""
$CaBundle = if ($env:CENTRAL_CA_BUNDLE) { $env:CENTRAL_CA_BUNDLE } else { "" }

if ($Live) {
    $BaseUrl = Read-Host "CENTRAL_BASE_URL [https://in1.api.central.arubanetworks.com]"
    if (-not $BaseUrl) { $BaseUrl = "https://in1.api.central.arubanetworks.com" }
    $BaseUrl = $BaseUrl.Trim().TrimEnd("/")
    if ($BaseUrl -cnotmatch '^https://[a-z0-9-]+\.api\.central\.arubanetworks\.com(\.cn)?$') {
        Write-Host "Base URL '$BaseUrl' is not a New Central API gateway." -ForegroundColor Red
        Write-Host "Format: https://<cluster>.api.central.arubanetworks.com, e.g. https://in1.api.central.arubanetworks.com."
        Write-Host "UI URLs (app*.central...) and Classic Central URLs do not work."
        exit 1
    }
    $ClientId = (Read-Host "CENTRAL_CLIENT_ID").Trim()
    $secure = Read-Host "CENTRAL_CLIENT_SECRET (hidden)" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $ClientSecret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

    Write-Step "Testing the connection to Central"
    $env:CENTRAL_BASE_URL = $BaseUrl
    $env:CENTRAL_CLIENT_ID = $ClientId
    $env:CENTRAL_CLIENT_SECRET = $ClientSecret
    if ($CaBundle) { $env:CENTRAL_CA_BUNDLE = $CaBundle }
    try {
        Invoke-Checked $VenvPy @((Join-Path $Dir "selftest.py"), "--live") "Connection test"
        $WsId = (& $VenvPy (Join-Path $Dir "server.py") --workspace-id 2>$null | Select-Object -Last 1)
        if ($WsId) { $WsId = $WsId.Trim() }
        if ($WsId) {
            Write-Host "    These credentials belong to GreenLake workspace: $WsId"
        } else {
            Write-Host "    WARNING: could not read the workspace id from the access token. Writes stay refused until" -ForegroundColor Yellow
            Write-Host "    CENTRAL_EXPECTED_WORKSPACE (and if needed CENTRAL_WORKSPACE_CLAIM) is set by hand." -ForegroundColor Yellow
        }
        Write-Host "    Write mode lets Claude change configuration in this workspace, after you approve each plan."
        $ans = Read-Host "Allow configuration changes in this workspace? [y/N]"
        if ($ans -match '^[Yy]') { $Write = "1"; Write-Host "    Write mode: ON, pinned to workspace $WsId" }
        else { Write-Host "    Write mode: OFF (read-only)" }
    } finally {
        Remove-Item Env:CENTRAL_BASE_URL, Env:CENTRAL_CLIENT_ID, Env:CENTRAL_CLIENT_SECRET -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# 5. Register with Claude Desktop (+ collector settings)
# ---------------------------------------------------------------------------

$configs = Get-ClaudeConfigs

if ($Stream) { Stop-Collector }

$pyScript = @'
import json, os, shutil, time

d = os.environ["DIR"]
live = os.environ["MODE"] == "live"
stamp = time.strftime("%Y%m%d-%H%M%S")
first_env = None

for cfg_path in [p for p in os.environ["CONFIGS"].split("|") if p]:
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    cfg = {}
    if os.path.exists(cfg_path):
        shutil.copy2(cfg_path, f"{cfg_path}.bak.{stamp}")
        with open(cfg_path, encoding="utf-8-sig") as f:
            raw = f.read().strip()
        cfg = json.loads(raw) if raw else {}
    old_env = ((cfg.get("mcpServers") or {}).get("aruba-central") or {}).get("env") or {}
    # keep settings this script does not manage (Central Hub tools, stream options, approval mode)
    env = {k: v for k, v in old_env.items()
           if k.startswith(("CENTRAL_HUB_", "CENTRAL_STREAM_"))
           or k in ("CENTRAL_APPROVAL_MODE", "CENTRAL_WORKSPACE_CLAIM")}
    if live:
        env.update({
            "CENTRAL_BASE_URL": os.environ["BASE_URL"],
            "CENTRAL_CLIENT_ID": os.environ["CID"],
            "CENTRAL_CLIENT_SECRET": os.environ["CSECRET"],
        })
        # new credentials: write mode as answered now, pinned to their workspace
        if os.environ.get("WRITE") == "1":
            env["CENTRAL_WRITE_ENABLED"] = "1"
        if os.environ.get("WS_ID"):
            env["CENTRAL_EXPECTED_WORKSPACE"] = os.environ["WS_ID"]
    else:
        for k in ("CENTRAL_WRITE_ENABLED", "CENTRAL_EXPECTED_WORKSPACE"):
            if k in old_env and old_env.get("CENTRAL_MOCK") == "1":
                env[k] = old_env[k]
        env["CENTRAL_MOCK"] = "1"
    if os.environ.get("CA_BUNDLE"):
        env["CENTRAL_CA_BUNDLE"] = os.environ["CA_BUNDLE"]
    cfg.setdefault("mcpServers", {})["aruba-central"] = {
        "command": os.path.join(d, ".venv", "Scripts", "python.exe"),
        "args": [os.path.join(d, "server.py")],
        "env": env,
    }
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    others = ", ".join(k for k in cfg["mcpServers"] if k != "aruba-central") or "-"
    print(f"Updated {cfg_path}")
    print(f"  other registered MCP servers were kept: {others}")
    if first_env is None:
        first_env = env

if os.environ["STREAM"] == "1":
    state = os.environ["STATE_DIR"]
    log = os.environ["LOG"]
    collector = os.path.join(d, "collector.py")
    os.makedirs(state, exist_ok=True)
    os.makedirs(os.path.dirname(log), exist_ok=True)
    stream_env = {k: v for k, v in first_env.items() if not k.startswith("CENTRAL_HUB_")}
    with open(os.environ["ENV_FILE"], "w", encoding="utf-8") as f:
        json.dump(stream_env, f, indent=2)
    launcher = (
        "# Generated by setup.ps1: starts collector.py with its settings (run by Task Scheduler).\n"
        "import json, os, runpy, sys\n"
        f"ENV_FILE = {os.environ['ENV_FILE']!r}\n"
        f"COLLECTOR = {collector!r}\n"
        f"LOG = {log!r}\n"
        "with open(ENV_FILE, encoding='utf-8') as f:\n"
        "    os.environ.update(json.load(f))\n"
        "sys.stdout = sys.stderr = open(LOG, 'a', encoding='utf-8', buffering=1)\n"
        "sys.argv = [COLLECTOR]\n"
        "sys.path.insert(0, os.path.dirname(COLLECTOR))\n"
        "os.chdir(os.path.dirname(COLLECTOR))\n"
        "runpy.run_path(COLLECTOR, run_name='__main__')\n"
    )
    with open(os.environ["LAUNCHER"], "w", encoding="utf-8") as f:
        f.write(launcher)
'@

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("aruba-central-mcp-setup-" + [guid]::NewGuid().ToString("N") + ".py")
[IO.File]::WriteAllText($tmp, $pyScript, (New-Object Text.UTF8Encoding($false)))

$envNames = @("DIR", "MODE", "CONFIGS", "BASE_URL", "CID", "CSECRET", "CA_BUNDLE",
              "STREAM", "STATE_DIR", "LOG", "ENV_FILE", "LAUNCHER", "WRITE", "WS_ID")
$env:DIR = $Dir; $env:MODE = $Mode; $env:CONFIGS = ($configs -join "|")
$env:BASE_URL = $BaseUrl; $env:CID = $ClientId; $env:CSECRET = $ClientSecret; $env:CA_BUNDLE = $CaBundle
$env:STREAM = if ($Stream) { "1" } else { "0" }
$env:WRITE = $Write; $env:WS_ID = $WsId
$env:STATE_DIR = $StateDir; $env:LOG = $Log; $env:ENV_FILE = $EnvFile; $env:LAUNCHER = $Launcher
try {
    Invoke-Checked $VenvPy @($tmp) "Updating the Claude Desktop config"
} finally {
    foreach ($n in $envNames) { Remove-Item "Env:$n" -ErrorAction SilentlyContinue }
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    $ClientSecret = $null
}

# The collector settings file holds the client secret: restrict it to the current user.
if ($Stream -and (Test-Path $EnvFile)) {
    & icacls $EnvFile /inheritance:r /grant:r "${UserId}:(F)" | Out-Null
}

# ---------------------------------------------------------------------------
# 6. Stream collector (Task Scheduler)
# ---------------------------------------------------------------------------

if ($Stream) {
    Write-Step "Starting the stream collector in the background"
    if (-not $Live) {
        $env:CENTRAL_MOCK = "1"
        try {
            Invoke-Checked $VenvPy @((Join-Path $Dir "collector.py"), "--seed-minutes", "60", "--once") "Seeding the simulator"
        } finally {
            Remove-Item Env:CENTRAL_MOCK -ErrorAction SilentlyContinue
        }
    }
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    Set-Content -Path $Log -Value "" -Encoding ASCII

    $action    = New-ScheduledTaskAction -Execute $VenvPyw -Argument "`"$Launcher`"" -WorkingDirectory $Dir
    $trigger   = New-ScheduledTaskTrigger -AtLogOn -User $UserId
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
                     -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
                     -MultipleInstances IgnoreNew
    $principal = New-ScheduledTaskPrincipal -UserId $UserId -LogonType Interactive -RunLevel Limited
    try {
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
            -Principal $principal -Description "Aruba Central MCP stream collector" -Force | Out-Null
    } catch {
        throw ("Could not register the Task Scheduler task: $($_.Exception.Message) " +
               "If access is denied, run this script once from an elevated PowerShell.")
    }
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 8
    $state = (Get-ScheduledTask -TaskName $TaskName).State
    if ("$state" -eq "Running") {
        Write-Host "Collector running. Log: $Log"
    } else {
        Write-Warning "The collector is not running yet (state: $state). Check: .\setup.ps1 -StreamStatus"
    }
    if (Test-Path $Log) { Get-Content $Log -Tail 8 }
} elseif (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Write-Host "Note: an older stream collector is still registered with its previous settings."
    Write-Host "Run again with -Stream to update it, or with -StopStream to stop it."
}

Write-Host ""
Write-Host "Done. 'aruba-central' is registered in Claude Desktop ($Mode mode)."
Write-Host "Quit Claude Desktop completely (right-click the tray icon > Quit) and open it again to load the server."
if (-not $Live) {
    Write-Host "Once you have Central credentials, run: .\setup.ps1 -Live [-Stream]"
}
