import argparse
import json
import os

AGENT_DIR = os.path.dirname(os.path.dirname(__file__))
CONFIG_FILE = os.path.join(AGENT_DIR, "config.json")
ENV_FILE = os.path.join(AGENT_DIR, ".env")
DEFAULT_SERVER_URL = "http://192.168.0.101:8000"  # ipconfig se confirm kar lein


def _read_cli_server_url():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--server-url", dest="server_url", default=None)
    args, _ = parser.parse_known_args()
    return args.server_url


def _read_dotenv_url():
    if not os.path.exists(ENV_FILE):
        return None
    try:
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key.strip() == "SENTINEL_SERVER_URL":
                    return value.strip().strip('"').strip("'")
    except Exception:
        pass
    return None


def _load_server_url():
    cli_url = _read_cli_server_url()
    if cli_url:
        return cli_url.rstrip("/")

    env_url = os.getenv("SENTINEL_SERVER_URL") or _read_dotenv_url()
    if env_url:
        return env_url.rstrip("/")

    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if data.get("server_url"):
                    return data["server_url"].rstrip("/")
        except Exception:
            pass

    return DEFAULT_SERVER_URL


SERVER_URL = _load_server_url()
AGENT_VERSION = "2.0.0"
HEARTBEAT_INTERVAL = 30