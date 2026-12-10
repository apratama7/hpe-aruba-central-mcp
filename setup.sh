#!/usr/bin/env bash
# hpen-mcp-server-apratama: set up the MCP servers of this repository for Claude Desktop (macOS).
#
# Usage (Aruba Central; "central" may be left out, so the older commands keep working):
#   bash setup.sh [central]          -> install + register with Claude Desktop in MOCK mode (dummy data)
#   bash setup.sh [central] --live   -> use real Central credentials (asked interactively)
#   bash setup.sh --stream           -> also run the stream collector in the background (simulator)
#   bash setup.sh --live --stream    -> stream collector against the real Central (needs Advanced licenses)
#   bash setup.sh --stop-stream      -> stop and remove the stream collector
#   bash setup.sh --stream-status    -> collector status + log tail
#
# Usage (Apstra):
#   bash setup.sh apstra             -> register the Apstra server in MOCK mode (in-memory blueprint)
#   bash setup.sh apstra --live      -> real Apstra: URL, user, password, TLS check, and the blueprint(s) it may change
#
#   bash setup.sh all [--live]       -> both, one after the other
#
# Optional: CENTRAL_CA_BUNDLE=/path/root-ca.pem bash setup.sh --live
#           (when SSL inspection is used and its root CA is not in the Keychain)
#
# The Claude Desktop config is backed up before it is changed. Other MCP servers, and the
# CENTRAL_HUB_* / CENTRAL_STREAM_* / CENTRAL_APPROVAL_MODE settings of this one, are kept.
# --live asks whether to allow configuration changes (default: no, read-only) and pins the server
# to the GreenLake workspace of the credentials you enter (CENTRAL_EXPECTED_WORKSPACE).

set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
CONFIG="$HOME/Library/Application Support/Claude/claude_desktop_config.json"
LABEL="com.aruba-central-mcp.collector"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG="$HOME/Library/Logs/aruba-central-mcp-collector.log"
MODE="mock"
STREAM=0
SERVER="central"
case "${1:-}" in
  central|apstra|all) SERVER="$1"; shift ;;
esac
if [[ "$SERVER" == "all" ]]; then
  bash "$0" central "$@"
  echo
  bash "$0" apstra "$@"
  exit 0
fi
if [[ "$SERVER" == "apstra" ]]; then
  for arg in "$@"; do
    [[ "$arg" == "--live" ]] || { echo "Only --live is supported for apstra (got: $arg)" >&2; exit 1; }
  done
fi

stop_stream() {
  launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
}

for arg in "$@"; do
  case "$arg" in
    --live) MODE="live" ;;
    --stream) STREAM=1 ;;
    --stop-stream)
      stop_stream
      echo "Stream collector stopped and removed from launchd. Existing data stays in ~/.aruba-central-mcp/"
      exit 0 ;;
    --stream-status)
      if launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
        launchctl print "gui/$(id -u)/$LABEL" | grep -E '^\s*(state|pid|last exit code)' || true
      else
        echo "The collector is not running."
      fi
      echo "--- last log lines ($LOG) ---"
      tail -n 20 "$LOG" 2>/dev/null || echo "(no log yet)"
      exit 0 ;;
    *) echo "Unknown argument: $arg" >&2; exit 1 ;;
  esac
done

# 1. Python
PY="$(command -v python3 || true)"
if [[ -z "$PY" ]]; then
  echo "python3 not found. Install it first: brew install python" >&2
  exit 1
fi
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || {
  echo "Python 3.10+ is required, found: $("$PY" --version). Install: brew install python" >&2
  exit 1
}

# 2. Virtualenv + dependencies
echo "==> Preparing the virtualenv in $DIR/.venv"
# A virtualenv stores absolute paths: after the folder is moved or renamed it breaks. Recreate it then.
if [[ -f "$DIR/.venv/bin/pip" ]] && ! head -n 1 "$DIR/.venv/bin/pip" | grep -qF "$DIR/.venv/"; then
  echo "    the virtualenv was created in another folder, recreating it"
  rm -rf "$DIR/.venv"
fi
[[ -x "$DIR/.venv/bin/python" ]] || "$PY" -m venv "$DIR/.venv"
"$DIR/.venv/bin/python" -m pip install -q --upgrade pip
"$DIR/.venv/bin/python" -m pip install -q -r "$DIR/requirements.txt"

# Apstra: self-test, credentials, blueprint pinning and registration, then stop.
if [[ "$SERVER" == "apstra" ]]; then
  echo "==> Self-test (Apstra, mock)"
  "$DIR/.venv/bin/python" "$DIR/selftest_apstra.py"
  A_URL="" ; A_USER="" ; A_PASS="" ; A_VERIFY="1" ; A_WRITE=0 ; A_PINS=""
  if [[ "$MODE" == "live" ]]; then
    read -r -p "APSTRA_URL (e.g. https://apstra.example.local): " A_URL
    A_URL="${A_URL%/}"
    if [[ ! "$A_URL" =~ ^https?://[^/[:space:]]+$ ]]; then
      echo "APSTRA_URL must look like https://host or https://host:port" >&2
      exit 1
    fi
    read -r -p "APSTRA_USERNAME: " A_USER
    read -r -s -p "APSTRA_PASSWORD (hidden): " A_PASS; echo
    read -r -p "Verify the Apstra TLS certificate? Answer n only for a lab with a self-signed certificate [Y/n]: " ANS
    [[ "$ANS" =~ ^[Nn] ]] && A_VERIFY="0"
    echo "==> Testing the connection to Apstra"
    if ! CHECK="$(APSTRA_URL="$A_URL" APSTRA_USERNAME="$A_USER" APSTRA_PASSWORD="$A_PASS" APSTRA_VERIFY_SSL="$A_VERIFY" \
        APSTRA_CA_BUNDLE="${APSTRA_CA_BUNDLE:-}" "$DIR/.venv/bin/python" "$DIR/apstra_server.py" --check 2>/dev/null)"; then
      echo "Connection to Apstra failed: $CHECK" >&2
      exit 1
    fi
    "$DIR/.venv/bin/python" -c 'import json, sys
d = json.loads(sys.argv[1])
print("    Apstra version:", (d.get("version") or {}).get("version"))
for i, b in enumerate(d["blueprints"], 1):
    print("    [%d] %s  (%s)" % (i, b["label"], b["id"]))' "$CHECK"
    echo "    Write mode lets Claude stage, deploy, revert and roll back, after you approve each plan."
    read -r -p "Allow changes in Apstra? [y/N]: " ANS
    if [[ "$ANS" =~ ^[Yy] ]]; then
      read -r -p "Blueprint number(s) this server may change, comma-separated (e.g. 1 or 1,3): " PICKS
      A_PINS="$("$DIR/.venv/bin/python" -c 'import json, sys
d = json.loads(sys.argv[1])["blueprints"]
ids = []
for p in sys.argv[2].replace(" ", "").split(","):
    if p.isdigit() and 1 <= int(p) <= len(d):
        ids.append(d[int(p) - 1]["id"])
print(",".join(dict.fromkeys(ids)))' "$CHECK" "$PICKS")"
      if [[ -n "$A_PINS" ]]; then A_WRITE=1; echo "    Write mode: ON, pinned to $A_PINS"
      else echo "    No valid blueprint selected: write mode stays OFF"; fi
    else
      echo "    Write mode: OFF (read-only)"
    fi
  fi

  mkdir -p "$(dirname "$CONFIG")"
  [[ -f "$CONFIG" ]] || echo '{}' > "$CONFIG"
  KEY="apstra"
  EXISTING="$(CONFIG="$CONFIG" "$DIR/.venv/bin/python" -c 'import json, os
raw = open(os.environ["CONFIG"]).read().strip()
e = (json.loads(raw) if raw else {}).get("mcpServers", {}).get("apstra") or {}
print(" ".join([e.get("command", "")] + list(e.get("args", []))).strip())')"
  if [[ -n "$EXISTING" && "$EXISTING" != *"$DIR/apstra_server.py"* ]]; then
    echo "Claude Desktop already has another MCP server called 'apstra': $EXISTING"
    read -r -p "Replace it with this one? (n = register this one as 'apstra-guarded') [y/N]: " ANS
    [[ "$ANS" =~ ^[Yy] ]] || KEY="apstra-guarded"
  fi
  cp "$CONFIG" "$CONFIG.bak.$(date +%Y%m%d-%H%M%S)"
  MODE="$MODE" DIR="$DIR" CONFIG="$CONFIG" KEY="$KEY" A_URL="$A_URL" A_USER="$A_USER" A_PASS="$A_PASS" \
  A_VERIFY="$A_VERIFY" A_WRITE="$A_WRITE" A_PINS="$A_PINS" A_CA="${APSTRA_CA_BUNDLE:-}" \
  "$DIR/.venv/bin/python" - <<'APSTRAEOF'
import json, os
cfg_path = os.environ["CONFIG"]
with open(cfg_path) as f:
    raw = f.read().strip()
cfg = json.loads(raw) if raw else {}
d, key = os.environ["DIR"], os.environ["KEY"]
old_env = (cfg.get("mcpServers", {}).get(key) or {}).get("env") or {}
# keep settings this script does not manage
env = {k: v for k, v in old_env.items() if k in ("APSTRA_APPROVAL_MODE", "APSTRA_CA_BUNDLE", "APSTRA_STATE_DIR",
                                                 "APSTRA_DEPLOY_TIMEOUT", "APSTRA_POSTCHECK_SECONDS")}
if os.environ["MODE"] == "live":
    env.update({"APSTRA_URL": os.environ["A_URL"], "APSTRA_USERNAME": os.environ["A_USER"],
                "APSTRA_PASSWORD": os.environ["A_PASS"], "APSTRA_VERIFY_SSL": os.environ["A_VERIFY"]})
    if os.environ.get("A_CA"):
        env["APSTRA_CA_BUNDLE"] = os.environ["A_CA"]
    if os.environ["A_WRITE"] == "1" and os.environ.get("A_PINS"):
        env["APSTRA_WRITE_ENABLED"] = "1"
        env["APSTRA_ALLOWED_BLUEPRINTS"] = os.environ["A_PINS"]
else:
    env["APSTRA_MOCK"] = "1"
cfg.setdefault("mcpServers", {})[key] = {
    "command": f"{d}/.venv/bin/python",
    "args": [f"{d}/apstra_server.py"],
    "env": env,
}
with open(cfg_path, "w") as f:
    json.dump(cfg, f, indent=2)
print("Other registered MCP servers were kept:", ", ".join(k for k in cfg["mcpServers"] if k != key) or "-")
APSTRAEOF
  chmod 600 "$CONFIG"
  echo
  echo "Done. '$KEY' is registered in Claude Desktop ($MODE mode)."
  echo "Quit Claude Desktop completely (Cmd+Q) and open it again to load the server."
  [[ "$MODE" == "mock" ]] && echo "Once you have Apstra credentials, run: bash setup.sh apstra --live"
  exit 0
fi

# 3. Self-test (mock mode)
echo "==> Self-test"
CENTRAL_MOCK=1 "$DIR/.venv/bin/python" "$DIR/selftest.py"

# 4. Credentials (live mode)
BASE_URL="" ; CID="" ; CSECRET="" ; WRITE=0 ; WS_ID=""
CA_BUNDLE="${CENTRAL_CA_BUNDLE:-}"
if [[ "$MODE" == "live" ]]; then
  read -r -p "CENTRAL_BASE_URL [https://in1.api.central.arubanetworks.com]: " BASE_URL
  BASE_URL="${BASE_URL:-https://in1.api.central.arubanetworks.com}"
  BASE_URL="${BASE_URL%/}"
  if [[ ! "$BASE_URL" =~ ^https://[a-z0-9-]+\.api\.central\.arubanetworks\.com(\.cn)?$ ]]; then
    echo "Base URL '$BASE_URL' is not a New Central API gateway." >&2
    echo "Format: https://<cluster>.api.central.arubanetworks.com, e.g. https://in1.api.central.arubanetworks.com." >&2
    echo "UI URLs (app*.central...) and Classic Central URLs do not work." >&2
    exit 1
  fi
  read -r -p "CENTRAL_CLIENT_ID: " CID
  read -r -s -p "CENTRAL_CLIENT_SECRET (hidden): " CSECRET; echo
  echo "==> Testing the connection to Central"
  CENTRAL_BASE_URL="$BASE_URL" CENTRAL_CLIENT_ID="$CID" CENTRAL_CLIENT_SECRET="$CSECRET" \
  CENTRAL_CA_BUNDLE="$CA_BUNDLE" \
    "$DIR/.venv/bin/python" "$DIR/selftest.py" --live
  WS_ID="$(CENTRAL_BASE_URL="$BASE_URL" CENTRAL_CLIENT_ID="$CID" CENTRAL_CLIENT_SECRET="$CSECRET" \
    CENTRAL_CA_BUNDLE="$CA_BUNDLE" "$DIR/.venv/bin/python" "$DIR/server.py" --workspace-id 2>/dev/null || true)"
  if [[ -n "$WS_ID" ]]; then
    echo "    These credentials belong to GreenLake workspace: $WS_ID"
  else
    echo "    WARNING: could not read the workspace id from the access token. Writes stay refused until"
    echo "    CENTRAL_EXPECTED_WORKSPACE (and if needed CENTRAL_WORKSPACE_CLAIM) is set by hand."
  fi
  echo "    Write mode lets Claude change configuration in this workspace, after you approve each plan."
  read -r -p "Allow configuration changes in this workspace? [y/N]: " WRITE_ANS
  [[ "$WRITE_ANS" =~ ^[Yy] ]] && WRITE=1
  if [[ "$WRITE" == "1" ]]; then echo "    Write mode: ON, pinned to workspace ${WS_ID:-<not set>}"; else echo "    Write mode: OFF (read-only)"; fi
fi

# 5. Register with Claude Desktop + (optional) write the collector plist
mkdir -p "$(dirname "$CONFIG")"
[[ -f "$CONFIG" ]] || echo '{}' > "$CONFIG"
cp "$CONFIG" "$CONFIG.bak.$(date +%Y%m%d-%H%M%S)"

MODE="$MODE" DIR="$DIR" BASE_URL="$BASE_URL" CID="$CID" CSECRET="$CSECRET" CA_BUNDLE="$CA_BUNDLE" \
WRITE="$WRITE" WS_ID="$WS_ID" \
CONFIG="$CONFIG" STREAM="$STREAM" PLIST="$PLIST" LABEL="$LABEL" LOG="$LOG" \
"$DIR/.venv/bin/python" - <<'PYEOF'
import json, os, plistlib
cfg_path = os.environ["CONFIG"]
with open(cfg_path) as f:
    raw = f.read().strip()
cfg = json.loads(raw) if raw else {}
d = os.environ["DIR"]
old_env = (cfg.get("mcpServers", {}).get("aruba-central") or {}).get("env") or {}
# keep settings this script does not manage (Central Hub tools, stream options, approval mode)
env = {k: v for k, v in old_env.items()
       if k.startswith(("CENTRAL_HUB_", "CENTRAL_STREAM_"))
       or k in ("CENTRAL_APPROVAL_MODE", "CENTRAL_WORKSPACE_CLAIM")}
if os.environ["MODE"] == "live":
    env.update({
        "CENTRAL_BASE_URL": os.environ["BASE_URL"],
        "CENTRAL_CLIENT_ID": os.environ["CID"],
        "CENTRAL_CLIENT_SECRET": os.environ["CSECRET"],
    })
    # new credentials: write mode as answered now, pinned to their workspace
    if os.environ["WRITE"] == "1":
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
    "command": f"{d}/.venv/bin/python",
    "args": [f"{d}/server.py"],
    "env": env,
}
with open(cfg_path, "w") as f:
    json.dump(cfg, f, indent=2)
print("Other registered MCP servers were kept:",
      ", ".join(k for k in cfg["mcpServers"] if k != "aruba-central") or "-")

if os.environ["STREAM"] == "1":
    stream_env = {k: v for k, v in env.items() if not k.startswith("CENTRAL_HUB_")}
    plist = {
        "Label": os.environ["LABEL"],
        "ProgramArguments": [f"{d}/.venv/bin/python", f"{d}/collector.py"],
        "EnvironmentVariables": stream_env,
        "WorkingDirectory": d,
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 30,
        "StandardOutPath": os.environ["LOG"],
        "StandardErrorPath": os.environ["LOG"],
        "ProcessType": "Background",
    }
    os.makedirs(os.path.dirname(os.environ["PLIST"]), exist_ok=True)
    with open(os.environ["PLIST"], "wb") as f:
        plistlib.dump(plist, f)
    os.chmod(os.environ["PLIST"], 0o600)
PYEOF
chmod 600 "$CONFIG"

# 6. Stream collector (launchd)
if [[ "$STREAM" == "1" ]]; then
  echo "==> Starting the stream collector in the background"
  launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  if [[ "$MODE" == "mock" ]]; then
    CENTRAL_MOCK=1 "$DIR/.venv/bin/python" "$DIR/collector.py" --seed-minutes 60 --once
  fi
  mkdir -p "$(dirname "$LOG")"; : > "$LOG"
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  sleep 8
  if launchctl print "gui/$(id -u)/$LABEL" 2>/dev/null | grep -q 'state = running'; then
    echo "Collector running. Log: $LOG"
  else
    echo "WARNING: the collector is not running yet. Check: bash setup.sh --stream-status" >&2
  fi
  tail -n 8 "$LOG" 2>/dev/null || true
elif launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
  echo "Note: an older stream collector is still running with its previous settings."
  echo "Run again with --stream to update it, or with --stop-stream to stop it."
fi

echo
echo "Done. 'aruba-central' is registered in Claude Desktop ($MODE mode)."
echo "Quit Claude Desktop completely (Cmd+Q) and open it again to load the server."
if [[ "$MODE" == "mock" ]]; then
  echo "Once you have Central credentials, run: bash setup.sh --live [--stream]"
fi
