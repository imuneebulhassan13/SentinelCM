import os
import json

CONFIG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "config.json"
)


def _load_server_url():
  env_url = os.getenv("SENTINEL_SERVER_URL")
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

  return "http://192.168.0.106:8000"


SERVER_URL = _load_server_url()
AGENT_VERSION = "2.0.0"
HEARTBEAT_INTERVAL = 30