#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/sentinelcm-agent"
CONFIG_DIR="/etc/sentinelcm-agent"
STATE_DIR="/var/lib/sentinelcm-agent"
SERVICE_FILE="/etc/systemd/system/sentinel-agent.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SERVER_URL=""
API_KEY="${AGENT_API_KEY:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server|-s)
      [[ $# -lt 2 ]] && { echo "[ERROR] Missing value for $1"; exit 1; }
      SERVER_URL="$2"
      shift 2
      ;;
    --api-key|-k)
      [[ $# -lt 2 ]] && { echo "[ERROR] Missing value for $1"; exit 1; }
      API_KEY="$2"
      shift 2
      ;;
    --uninstall)
      systemctl stop sentinel-agent 2>/dev/null || true
      systemctl disable sentinel-agent 2>/dev/null || true
      rm -f "$SERVICE_FILE"
      systemctl daemon-reload 2>/dev/null || true
      rm -rf "$INSTALL_DIR"
      echo "[OK] SentinelCM Linux Agent uninstalled (config/state preserved in $CONFIG_DIR and $STATE_DIR)."
      exit 0
      ;;
    *)
      echo "Usage: sudo bash install.sh --server http://<SERVER_LAN_IP>:8000 [--api-key <KEY>] | --uninstall"
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Please run as root (sudo bash install.sh --server http://<SERVER_LAN_IP>:8000)."
  exit 1
fi

if [[ -z "$SERVER_URL" && ! -f "$CONFIG_DIR/config.json" ]]; then
  read -r -p "Enter SentinelCM Server URL (e.g. http://192.168.1.10:8000): " SERVER_URL
fi

if [[ -n "$SERVER_URL" ]]; then
  if [[ ! "$SERVER_URL" =~ ^https?:// ]]; then
    echo "[ERROR] server_url must start with http:// or https://"
    exit 1
  fi
fi

EXISTING_KEY=""
if [[ -f "$CONFIG_DIR/config.json" ]]; then
  EXISTING_KEY="$(python3 - "$CONFIG_DIR/config.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        val = str(json.load(f).get("api_key", "")).strip()
    print("" if val in ("", "<AGENT_API_KEY>") else val)
except Exception:
    print("")
PY
)"
fi

if [[ -z "$API_KEY" && -z "$EXISTING_KEY" ]]; then
  read -r -s -p "Enter SentinelCM AGENT_API_KEY: " API_KEY
  echo ""
fi

echo "[1/5] Checking Python 3 & venv..."
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import venv" >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq python3 python3-venv python3-pip
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 python3-pip
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 python3-pip
  else
    echo "[ERROR] Install python3 and python3-venv manually, then re-run."
    exit 1
  fi
fi

echo "[2/5] Copying agent files to $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$STATE_DIR"
chmod 700 "$STATE_DIR"
cp "$SCRIPT_DIR/sentinel_agent.py" "$INSTALL_DIR/sentinel_agent.py"
cp "$SCRIPT_DIR/requirements.txt" "$INSTALL_DIR/requirements.txt"
chmod 750 "$INSTALL_DIR/sentinel_agent.py"

echo "[3/5] Setting up virtual environment & dependencies (PEP 668 safe)..."
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"

echo "[4/5] Configuring $CONFIG_DIR/config.json..."
if [[ ! -f "$CONFIG_DIR/config.json" ]]; then
  cp "$SCRIPT_DIR/config.example.json" "$CONFIG_DIR/config.json"
  chmod 600 "$CONFIG_DIR/config.json"
fi
NEW_SERVER_URL="$SERVER_URL" NEW_API_KEY="$API_KEY" python3 - "$CONFIG_DIR/config.json" <<'PY'
import json, os, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
url = os.environ.get("NEW_SERVER_URL", "").strip()
key = os.environ.get("NEW_API_KEY", "").strip()
if url:
    cfg["server_url"] = url.rstrip("/")
if key:
    cfg["api_key"] = key
with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
PY
chmod 600 "$CONFIG_DIR/config.json"

echo "[5/5] Installing & starting systemd service..."
cp "$SCRIPT_DIR/sentinel-agent.service" "$SERVICE_FILE"
chmod 644 "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable --now sentinel-agent

echo ""
echo "[OK] SentinelCM Linux Agent installed and started!"
echo "     Status : systemctl status sentinel-agent --no-pager"
echo "     Logs   : journalctl -u sentinel-agent -f"
echo "     Config : $CONFIG_DIR/config.json"
systemctl status sentinel-agent --no-pager -l || true