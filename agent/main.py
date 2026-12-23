import time

from collectors.channels import WINDOWS_CHANNELS
from collectors.event_parser import parse_event
from collectors.fim import scan_and_send_fim
from collectors.queue_manager import flush_queue
from collectors.windows_events import read_events
from config.config import AGENT_VERSION, SERVER_URL
from config.config_manager import config_exists, load_config, save_config
from core.api import post
from core.heartbeat import send_heartbeat
from core.register import register_agent
from system_info import get_system_information
from utils.profiler import measure_agent_footprint

MONITORED_DIRS = [r"C:\Windows\System32\drivers\etc"]
POLL_INTERVAL = 10
RETRY_INTERVAL = 5


def is_valid_agent_id(value):
    if not value:
        return False
    cleaned = str(value).strip()
    return bool(cleaned) and cleaned.upper() not in {"UNREGISTERED", "UNKNOWN"}


def safe_load_config():
    if not config_exists():
        return {}
    try:
        cfg = load_config()
        return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def persist_agent_id(new_id):
    cfg = safe_load_config()
    cfg["agent_id"] = new_id
    save_config(cfg)


def build_register_payload(existing_id=None):
    system = get_system_information()
    payload = {
        "hostname": system["hostname"],
        "ip_address": system["ip_address"],
        "operating_system": system["operating_system"],
        "agent_version": AGENT_VERSION,
    }
    if is_valid_agent_id(existing_id):
        payload["agent_id"] = str(existing_id).strip()
    return payload


def try_register(existing_id=None):
    payload = build_register_payload(existing_id)
    response = register_agent(payload)
    if response and is_valid_agent_id(response.get("agent_id")):
        new_id = str(response["agent_id"]).strip()
        persist_agent_id(new_id)
        print(
            f"[Agent] Synced: {new_id} "
            f"({payload['hostname']} | {payload['ip_address']} | {payload['operating_system']})"
        )
        return new_id
    return None


print(f"[Agent] Starting SentinelCM Agent v{AGENT_VERSION} -> {SERVER_URL}")

agent_id = None
saved_id = safe_load_config().get("agent_id")
if is_valid_agent_id(saved_id):
    agent_id = str(saved_id).strip()
    print(f"Existing Agent: {agent_id}")

needs_reregister = False
synced_id = try_register(agent_id)
if synced_id:
    agent_id = synced_id
elif is_valid_agent_id(agent_id):
    needs_reregister = True
    print("[Agent] Backend unreachable during startup sync. Using saved ID and will re-sync.")
else:
    print("[Agent] Registration failed at startup. Retrying until backend responds...")

while True:
    # 0. Block all heartbeats/logs until a valid UUID is registered
    if not is_valid_agent_id(agent_id):
        synced_id = try_register(None)
        if synced_id:
            agent_id = synced_id
            needs_reregister = False
        else:
            print(f"[Agent] Still unregistered. Retrying in {RETRY_INTERVAL}s...")
            time.sleep(RETRY_INTERVAL)
            continue

    # 1. Agent Resource Profiling Check (RAM & CPU Footprint)
    try:
        measure_agent_footprint()
    except Exception as prof_err:
        print(f"[Profiler Error]: {prof_err}")

    # 2. Re-sync with backend if previous heartbeat failed or DB record was removed
    just_synced = False
    if needs_reregister:
        synced_id = try_register(agent_id)
        if synced_id:
            agent_id = synced_id
            needs_reregister = False
            just_synced = True

    # 3. Heartbeat Ping (skip if we just registered/synced this cycle)
    heartbeat_ok = just_synced
    if not just_synced:
        result = send_heartbeat(agent_id)
        if result:
            print(result)
            heartbeat_ok = True
        else:
            needs_reregister = True
            print("[Agent] Heartbeat failed (backend unreachable or agent removed). Will re-sync next cycle.")

    # 4. Flush offline buffered logs only when connectivity is confirmed
    if heartbeat_ok:
        flush_queue(post)

    # 5. Run File Integrity Monitoring (FIM)
    try:
        print("\n[FIM] Running file integrity check...")
        scan_and_send_fim(agent_id, MONITORED_DIRS)
    except Exception as e:
        print(f"[FIM Engine] FIM execution cycle issue: {e}")

    # 6. Read & Stream Windows Event Logs
    for channel in WINDOWS_CHANNELS:
        try:
            events = read_events(channel)
            if len(events) > 0:
                print(f"{channel}: {len(events)} new event(s)")

            for event in events:
                parsed_log = parse_event(event, agent_id, channel)
                res = post("/logs/", parsed_log)
                if res:
                    print(f"{channel} Event {event.RecordNumber} sent successfully")

        except Exception as e:
            print(f"{channel} Error: {e}")

    time.sleep(POLL_INTERVAL)