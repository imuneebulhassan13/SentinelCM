import json
import os
import socket

# Always resolve to agent/config.json regardless of working directory
CONFIG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json"
)


def _read_raw_config():
    if not os.path.exists(CONFIG_FILE):
        return {}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_hostname():
    return socket.gethostname()


def config_exists():
    """Returns True only if config.json has a valid agent_id for THIS machine."""
    data = _read_raw_config()
    if not data.get("agent_id"):
        return False

    saved_host = data.get("hostname")
    if saved_host and saved_host != get_hostname():
        return False

    return True


def load_config():
    data = _read_raw_config()
    saved_host = data.get("hostname")

    # If folder/config.json was copied from another machine, drop cloned agent_id
    # while keeping server_url so it auto-registers as a separate agent.
    if saved_host and saved_host != get_hostname():
        print(
            f"[Config] Detected cloned config from '{saved_host}' on '{get_hostname()}'. "
            f"Resetting agent_id for unique registration."
        )
        data.pop("agent_id", None)
        data["hostname"] = get_hostname()
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

    return data


def save_config(data):
    """Merge new values into config.json so server_url is never overwritten."""
    existing = _read_raw_config()
    merged = {**existing, **data}
    merged["hostname"] = get_hostname()

    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=4)