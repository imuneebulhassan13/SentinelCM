import time
from config.config import AGENT_VERSION, HEARTBEAT_INTERVAL
from system_info import get_system_information
from core.register import register_agent
from core.heartbeat import send_heartbeat
from core.api import post
from collectors.channels import WINDOWS_CHANNELS
from collectors.event_parser import parse_event
from collectors.fim import scan_and_send_fim
from collectors.queue_manager import flush_queue
from config.config_manager import config_exists, load_config, save_config
from utils.profiler import measure_agent_footprint

if config_exists():
    config = load_config()
    agent_id = config["agent_id"]
    print(f"Existing Agent: {agent_id}")
else:
    system = get_system_information()
    payload = {
        "hostname": system["hostname"],
        "ip_address": system["ip_address"],
        "operating_system": system["operating_system"],
        "agent_version": AGENT_VERSION,
    }
    response = register_agent(payload)
    agent_id = response["agent_id"] if response else "UNREGISTERED"
    if response:
        save_config({"agent_id": agent_id})
        print("New Agent Registered")

MONITORED_DIRS = [r"C:\Windows\System32\drivers\etc"]

while True:
    # 0. Agent Resource Profiling Check (RAM & CPU Footprint)
    try:
        measure_agent_footprint()
    except Exception as prof_err:
        print(f"[Profiler Error]: {prof_err}")

    # 1. Flush offline buffered logs when backend restores connection
    flush_queue(post)

    # 2. Agent Heartbeat Ping
    result = send_heartbeat(agent_id)
    if result:
        print(result)
    else:
        print("[Agent] Backend unreachable. Logs will be queued locally...")

    # 3. Run File Integrity Monitoring (FIM)
    try:
        print("\n[FIM] Running file integrity check...")
        scan_and_send_fim(agent_id, MONITORED_DIRS)
    except Exception as e:
        print(f"[FIM Engine] FIM execution cycle issue: {e}")

    # 4. Read & Stream Windows Event Logs
    from collectors.windows_events import read_events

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

    time.sleep(10)