import base64
import hashlib
import os
import stat
from datetime import datetime, timezone
from core.api import post

BASELINE_CACHE = {}
ALERTED_DRIFTS = {}
MAX_CONTENT_BACKUP_BYTES = 256 * 1024  # 256 KB max
IGNORED_DIRS = {"__pycache__", ".git", ".venv", "venv", "node_modules"}
IGNORED_EXTS = {".pyc", ".pyo", ".tmp"}
IGNORED_FILES = {"hosts.ics"}  # Windows auto-modifies hosts.ics dynamically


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


def read_file_b64(file_path):
    try:
        if os.path.getsize(file_path) > MAX_CONTENT_BACKUP_BYTES:
            return None
        with open(file_path, "rb") as f:
            return base64.b64encode(f.read()).decode("ascii")
    except Exception:
        return None


def write_file_bytes(file_path, raw_bytes):
    try:
        if os.path.exists(file_path):
            current_mode = os.stat(file_path).st_mode
            os.chmod(file_path, current_mode | stat.S_IWUSR | stat.S_IRUSR)
        with open(file_path, "wb") as f:
            f.write(raw_bytes)
        return True
    except Exception as e:
        print(f"[FIM Restore Error] {file_path}: {e}")
        return False


def scan_and_send_fim(agent_id, monitored_directories):
    for directory in monitored_directories:
        if not os.path.exists(directory):
            continue

        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]

            for file_name in files:
                if file_name.lower() in IGNORED_FILES:
                    continue
                if os.path.splitext(file_name)[1].lower() in IGNORED_EXTS:
                    continue

                file_path = os.path.join(root, file_name)
                file_hash = calculate_sha256(file_path)
                if not file_hash:
                    continue

                send_backup = False
                if file_path not in BASELINE_CACHE:
                    cached_b64 = read_file_b64(file_path)
                    if cached_b64 is not None:
                        BASELINE_CACHE[file_path] = cached_b64
                        send_backup = True

                payload = {
                    "agent_id": agent_id,
                    "file_path": file_path,
                    "hash": file_hash,
                }
                if send_backup:
                    payload["content_b64"] = BASELINE_CACHE[file_path]

                response = post("/fim/check", payload)
                if not response:
                    continue

                status = response.get("status", "")
                is_drifted = (
                    response.get("drift") is True
                    or status in ["Drift Detected", "drift", "drift_detected"]
                )

                # 1. Admin-triggered Restore Action
                if (
                    response.get("action") in ["restore", "restore_required"]
                    or status == "restore_required"
                ):
                    raw_bytes = None
                    b64_data = response.get("content_b64")
                    text_data = response.get("content")
                    expected_hash = response.get("baseline_hash")

                    if b64_data:
                        raw_bytes = base64.b64decode(b64_data)
                    elif text_data is not None:
                        raw_bytes = text_data.encode("utf-8")

                    if raw_bytes is None:
                        print(f"[FIM Restore Error] No backup content available for: {file_path}")
                        continue

                    if write_file_bytes(file_path, raw_bytes):
                        restored_hash = calculate_sha256(file_path)
                        if expected_hash and restored_hash != expected_hash:
                            print(
                                f"[FIM Restore Warning] Hash mismatch after restore on {file_path} "
                                f"(expected {expected_hash[:12]}, got {str(restored_hash)[:12]})"
                            )

                        confirm = post(
                            "/fim/check",
                            {
                                "agent_id": agent_id,
                                "file_path": file_path,
                                "hash": restored_hash,
                            },
                        )

                        if confirm and confirm.get("status") == "restored":
                            BASELINE_CACHE[file_path] = base64.b64encode(raw_bytes).decode("ascii")
                            ALERTED_DRIFTS.pop(file_path, None)
                            print(f"[FIM AUTO-HEAL] Restored and synced: {file_path}")

                            post(
                                "/logs/",
                                {
                                    "agent_id": agent_id,
                                    "event_id": 9002,
                                    "source": "FIM Engine",
                                    "level": "Information",
                                    "log_name": "Configuration Auto-Heal Completed",
                                    "message": f"System auto-healed baseline file: {file_path}",
                                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                                },
                            )
                    continue

                # 2. Failed restore safeguard notification
                if status == "restore_failed":
                    print(f"[FIM Restore Failed] {file_path}: {response.get('message')}")
                    continue

                # 3. Drift Detection (Backend already writes Alert + Log)
                if is_drifted:
                    if ALERTED_DRIFTS.get(file_path) != file_hash:
                        print(
                            f"\n[FIM DRIFT DETECTED] {file_path} (sha256: {file_hash[:12]}...)",
                            flush=True,
                        )
                        ALERTED_DRIFTS[file_path] = file_hash
                else:
                    ALERTED_DRIFTS.pop(file_path, None)