import argparse
import json
import os

from utils.paths import get_app_dir

AGENT_DIR = get_app_dir()
CONFIG_FILE = os.path.join(AGENT_DIR, "config.json")
ENV_FILE = os.path.join(AGENT_DIR, ".env")
DEFAULT_SERVER_URL = "http://127.0.0.1:8000"


def _read_cli_args():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--server-url", dest="server_url", default=None)
    parser.add_argument("--api-key", dest="api_key", default=None)
    args, _ = parser.parse_known_args()
    return args


def _read_dotenv_value(target_key):
    if not os.path.exists(ENV_FILE):
        return None
    try:
        with open(ENV_FILE, "r", encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key.strip() == target_key:
                    return value.strip().strip('"').strip("'")
    except Exception:
        pass
    return None


def _read_json_config():
    if not os.path.exists(CONFIG_FILE):
        return {}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _load_server_url():
    cli_url = _read_cli_args().server_url
    if cli_url:
        return cli_url.rstrip("/")

    env_url = os.getenv("SENTINEL_SERVER_URL") or _read_dotenv_value("SENTINEL_SERVER_URL")
    if env_url:
        return env_url.rstrip("/")

    data = _read_json_config()
    if data.get("server_url"):
        return data["server_url"].rstrip("/")

    return DEFAULT_SERVER_URL


def _load_api_key():
    cli_key = _read_cli_args().api_key
    if cli_key:
        return cli_key.strip()

    env_key = os.getenv("AGENT_API_KEY") or _read_dotenv_value("AGENT_API_KEY")
    if env_key:
        return env_key.strip()

    data = _read_json_config()
    if data.get("api_key"):
        return str(data["api_key"]).strip()

    return ""


SERVER_URL = _load_server_url()
AGENT_API_KEY = _load_api_key()
AGENT_VERSION = "2.0.0"
HEARTBEAT_INTERVAL = 30