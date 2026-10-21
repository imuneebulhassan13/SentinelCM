import hashlib
import os
from datetime import datetime, timezone
from core.api import post
from collectors.queue_manager import add_to_queue

BASELINE_CACHE = {}
ALERTED_DRIFTS = set()


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        print(f"[FIM Read Error] {file_path}: {e}")
        return None


def read_file_content(file_path):
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception as e:
        return None


def write_file_content(file_path, content):
    try:
        os.system(f'attrib -r "{file_path}"')
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"\n[FIM AUTO-HEAL] Reverted unauthorized changes in: {file_path}")
        return True
    except Exception as e:
        print(f"[FIM Restore Error] {e}")
        return False


def scan_and_send_fim(agent_id, monitored_directories):
    for directory in monitored_directories:
        if not os.path.exists(directory):
            continue

        for root, _, files in os.walk(directory):
            for file_name in files:
                file_path = os.path.join(root, file_name)
                file_hash = calculate_sha256(file_path)

                if file_hash:
                    if file_path not in BASELINE_CACHE:
                        BASELINE_CACHE[file_path] = read_file_content(file_path)

                    payload = {
                        "agent_id": agent_id,
                        "file_path": file_path,
                        "hash": file_hash,
                    }
                    response = post("/fim/check", payload)

                    # 1. Drift Check Logic
                    is_drifted = False
                    if response:
                        if response.get("drift") is True or response.get("status") in ["Drift Detected", "drift"]:
                            is_drifted = True

                    if is_drifted:
                        if file_path not in ALERTED_DRIFTS:
                            print(f"⚠️ [FIM DRIFT DETECTED] {file_path}")
                            log_data = {
                                "agent_id": agent_id,
                                "event_id": 9001,
                                "source": "FIM_INTEGRITY",
                                "level": "Error",
                                "log_name": "FIM File Drift Detected",
                                "message": f"Unauthorized modification detected in monitored file: {file_path}",
                                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                            }
                            res = post("/logs/", log_data)
                            if not res:
                                add_to_queue({"endpoint": "/logs/", "payload": log_data})
                            ALERTED_DRIFTS.add(file_path)

                    # 2. Restore Action Check
                    if response and (response.get("action") == "restore_required" or response.get("status") == "restore_required"):
                        clean_content = BASELINE_CACHE.get(file_path)
                        if clean_content is not None and write_file_content(file_path, clean_content):
                            restored_hash = calculate_sha256(file_path)
                            
                            post("/fim/check", {
                                "agent_id": agent_id,
                                "file_path": file_path,
                                "hash": restored_hash
                            })

                            restore_data = {
                                "agent_id": agent_id,
                                "event_id": 9002,
                                "source": "FIM Engine",
                                "level": "Information",
                                "log_name": "Configuration Restore Initiated",
                                "message": f"System auto-healed baseline file: {file_path}",
                                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                            }
                            res = post("/logs/", restore_data)
                            if not res:
                                add_to_queue({"endpoint": "/logs/", "payload": restore_data})

                            if file_path in ALERTED_DRIFTS:
                                ALERTED_DRIFTS.remove(file_path)