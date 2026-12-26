#!/usr/bin/env python3
"""SentinelCM Cross-Platform Linux Agent (Logs, FIM + chattr/chmod Auto-Heal, psutil Telemetry)."""

import argparse
import base64
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import psutil
import requests

DEFAULT_CONFIG: Dict[str, Any] = {
    "server_url": "http://127.0.0.1:8000",
    "agent_version": "2.0.0-linux",
    "state_file": "/var/lib/sentinelcm-agent/state.json",
    "queue_file": "/var/lib/sentinelcm-agent/queue.json",
    "heartbeat_interval_seconds": 10,
    "fim_interval_seconds": 10,
    "telemetry_interval_seconds": 60,
    "log_poll_seconds": 2,
    "request_timeout_seconds": 5,
    "max_queue_size": 2000,
    "log_mode": "auto",  # auto | files | journalctl
    "log_files": [
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/syslog",
        "/var/log/messages",
    ],
    "log_sudo_commands": False,
    "fim_paths": [
        "/etc/hosts",
        "/etc/ssh/sshd_config",
        "/etc/passwd",
        "/etc/shadow",
    ],
    "backup_sensitive_files": False,
    "no_backup_paths": ["/etc/shadow", "/etc/gshadow"],
    "max_backup_bytes": 262144,
}

IGNORED_DIRS = {"__pycache__", ".git", ".venv", "venv", "node_modules"}
IGNORED_EXTS = {".pyc", ".pyo", ".tmp", ".swp"}

# Compiled security log matchers (aligned with backend correlation rules)
SSH_FAIL_RE = re.compile(
    r"(failed password|invalid user|sshd\[\d+\]:.*authentication failure|"
    r"pam_unix\(sshd:auth\): authentication failure|"
    r"maximum authentication attempts)",
    re.IGNORECASE,
)
SSH_OK_RE = re.compile(
    r"sshd\[\d+\]:.*accepted (password|publickey|keyboard-interactive)",
    re.IGNORECASE,
)
PRIV_FAIL_RE = re.compile(
    r"(not in sudoers|incorrect password attempts|"
    r"pam_unix\(sudo:auth\): authentication failure|"
    r"pam_unix\(su:auth\): authentication failure|"
    r"sudo:.*authentication failure|failed su\b)",
    re.IGNORECASE,
)
SUDO_CMD_RE = re.compile(r"\bsudo:.*\bcommand=", re.IGNORECASE)
SYS_ERROR_RE = re.compile(
    r"\b(crit|critical|alert|emerg|segfault|oom-killer|out of memory|kernel panic)\b",
    re.IGNORECASE,
)
SELF_NOISE_RE = re.compile(
    r"(sentinel-agent|sentinel_agent|sentinelcm-agent)",
    re.IGNORECASE,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def atomic_write_bytes(file_path: Path, data: bytes, mode: Optional[int] = None) -> None:
    file_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".scm_", dir=str(file_path.parent))
    try:
        with os.fdopen(fd, "wb") as tmp_f:
            tmp_f.write(data)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, str(file_path))
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, payload: Any, mode: int = 0o600) -> None:
    raw = json.dumps(payload, indent=2).encode("utf-8")
    atomic_write_bytes(path, raw, mode=mode)


def load_json_file(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        print(f"[Config/State Warning] Could not read {path}: {exc}", flush=True)
        return default


def load_config(config_path: Optional[str], server_override: Optional[str]) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if config_path:
        p = Path(config_path)
        if not p.is_file():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        loaded = load_json_file(p, {})
        if isinstance(loaded, dict):
            cfg.update(loaded)

    env_url = os.getenv("SENTINEL_SERVER_URL", "").strip()
    if env_url:
        cfg["server_url"] = env_url
    if server_override:
        cfg["server_url"] = server_override.strip()

    env_key = os.getenv("AGENT_API_KEY", "").strip()
    if env_key:
        cfg["api_key"] = env_key
    raw_key = str(cfg.get("api_key", "") or "").strip()
    cfg["api_key"] = "" if raw_key == "<AGENT_API_KEY>" else raw_key
    
    cfg["server_url"] = str(cfg["server_url"]).rstrip("/")
    parsed = urlparse(cfg["server_url"])
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid server_url: {cfg['server_url']}")
    return cfg


def resolve_local_ip(server_url: str) -> str:
    """Determine the real LAN IP used to reach the SentinelCM server."""
    parsed = urlparse(server_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, port))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
            if host in ("127.0.0.1", "localhost"):
                return ip
    except OSError:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


def get_os_pretty_name() -> str:
    os_release = Path("/etc/os-release")
    pretty = None
    if os_release.is_file():
        try:
            for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("PRETTY_NAME="):
                    pretty = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
        except OSError:
            pass
    kernel = platform.release()
    if pretty:
        return f"{pretty} (kernel {kernel})"
    return f"{platform.system()} {kernel}"


class SentinelClient:
    def __init__(
        self,
        server_url: str,
        queue_file: Path,
        timeout: int,
        max_queue_size: int,
        api_key: str = "",
    ):
        self.base_url = server_url.rstrip("/")
        self.queue_file = queue_file
        self.timeout = max(1, int(timeout))
        self.max_queue_size = max(50, int(max_queue_size))
        self.session = requests.Session()
        clean_key = (api_key or "").strip()
        if clean_key:
            self.session.headers.update({"X-API-Key": clean_key})
        else:
            print(
                "[API Auth Warning] No api_key configured (requests will fail with 401).",
                flush=True,
            )
        self._queue_lock = threading.Lock()
        self._queue: List[Dict[str, Any]] = self._load_queue()

    def _load_queue(self) -> List[Dict[str, Any]]:
        data = load_json_file(self.queue_file, [])
        return data if isinstance(data, list) else []

    def _save_queue(self) -> None:
        try:
            atomic_write_json(self.queue_file, self._queue[-self.max_queue_size :], mode=0o600)
        except Exception as exc:
            print(f"[Queue Error] Failed to persist queue: {exc}", flush=True)

    def _enqueue(self, endpoint: str, payload: Dict[str, Any]) -> None:
        with self._queue_lock:
            self._queue.append({"endpoint": endpoint, "payload": payload})
            if len(self._queue) > self.max_queue_size:
                self._queue = self._queue[-self.max_queue_size :]
            self._save_queue()

    def post(self, endpoint: str, payload: Dict[str, Any], queue_on_fail: bool = False) -> Optional[Dict[str, Any]]:
        url = f"{self.base_url}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
        try:
            resp = self.session.post(url, json=payload, timeout=self.timeout)
            resp.raise_for_status()
            return resp.json() if resp.content else {}
        except requests.HTTPError as exc:
            code = exc.response.status_code if exc.response is not None else None
            if code in (401, 403):
                print(f"[API Auth Error] {code} from {url} — verify api_key / AGENT_API_KEY", flush=True)
                return None
            if code in (400, 422):
                print(f"[API Error] Rejected payload ({code}) at {url}: {exc}", flush=True)
                return None
            print(f"[API Warning] {url}: {exc}", flush=True)
            if queue_on_fail:
                self._enqueue(endpoint, payload)
            return None
        except Exception as exc:
            print(f"[API Warning] {url}: {exc}", flush=True)
            if queue_on_fail:
                self._enqueue(endpoint, payload)
            return None

    def flush_queue(self, max_items: int = 50) -> int:
        sent = 0
        with self._queue_lock:
            if not self._queue:
                return 0
            pending = list(self._queue[:max_items])

        failed: List[Dict[str, Any]] = []
        for idx, item in enumerate(pending):
            ep = item.get("endpoint", "/logs/")
            payload = item.get("payload", {})
            url = f"{self.base_url}{ep if ep.startswith('/') else '/' + ep}"
            try:
                resp = self.session.post(url, json=payload, timeout=self.timeout)
                resp.raise_for_status()
                sent += 1
            except requests.HTTPError as exc:
                code = exc.response.status_code if exc.response is not None else None
                if code in (401, 403):
                    print("[API Auth Error] Auth failed while flushing queue — pausing flush", flush=True)
                    failed = pending[idx:]
                    break
                if code in (400, 422):
                    print(f"[Queue Drop] Rejected payload ({code}) at {url}", flush=True)
                    continue
                failed = pending[idx:]
                break
            except Exception:
                failed = pending[idx:]
                break

        with self._queue_lock:
            remaining = self._queue[len(pending) :]
            self._queue = failed + remaining
            self._save_queue()
        return sent


def calculate_sha256(file_path: Path) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with file_path.open("rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception as exc:
        print(f"[FIM Read Error] {file_path}: {exc}", flush=True)
        return None


def is_file_immutable(file_path: Path) -> bool:
    lsattr = shutil.which("lsattr")
    if not lsattr:
        return False
    try:
        res = subprocess.run(
            [lsattr, "-d", str(file_path)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode != 0:
            return False
        parts = res.stdout.strip().split(None, 1)
        if not parts:
            return False
        flags = parts[0]
        return bool(re.fullmatch(r"[a-zA-Z\-]+", flags)) and "i" in flags
    except Exception:
        return False


def set_file_immutable(file_path: Path, enable: bool) -> bool:
    chattr = shutil.which("chattr")
    if not chattr:
        return False
    flag = "+i" if enable else "-i"
    try:
        res = subprocess.run(
            [chattr, flag, str(file_path)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


class LinuxFIMScanner:
    def __init__(self, client: SentinelClient, cfg: Dict[str, Any]):
        self.client = client
        self.monitored_paths = [str(p).strip() for p in cfg.get("fim_paths", []) if str(p).strip()]
        self.backup_sensitive = bool(cfg.get("backup_sensitive_files", False))
        self.no_backup_paths = {str(p).strip() for p in cfg.get("no_backup_paths", [])}
        self.max_backup_bytes = int(cfg.get("max_backup_bytes", 262144))

        self.backup_cache: Dict[str, str] = {}
        self.meta_cache: Dict[str, Dict[str, Any]] = {}
        self.alerted_drifts: set = set()
        self.missing_alerted: set = set()

    def _expand_targets(self) -> List[Path]:
        targets: List[Path] = []
        seen = set()
        for raw in self.monitored_paths:
            p = Path(raw)
            if p.is_file():
                s = str(p)
                if s not in seen:
                    targets.append(p)
                    seen.add(s)
            elif p.is_dir():
                for root, dirs, files in os.walk(p):
                    dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
                    for fname in files:
                        if Path(fname).suffix.lower() in IGNORED_EXTS:
                            continue
                        fp = Path(root) / fname
                        s = str(fp)
                        if s not in seen:
                            targets.append(fp)
                            seen.add(s)
            elif raw in self.meta_cache:
                # Previously existed file that was removed/deleted
                targets.append(p)
        return targets

    def _capture_metadata(self, file_path: Path) -> Optional[Dict[str, Any]]:
        try:
            st = file_path.stat()
            return {
                "mode": stat.S_IMODE(st.st_mode),
                "uid": st.st_uid,
                "gid": st.st_gid,
                "immutable": is_file_immutable(file_path),
            }
        except OSError:
            return None

    def _can_backup(self, file_path: Path) -> bool:
        if not self.backup_sensitive and str(file_path) in self.no_backup_paths:
            return False
        try:
            return file_path.stat().st_size <= self.max_backup_bytes
        except OSError:
            return False

    def _restore_file_atomically(self, file_path: Path, raw_bytes: bytes) -> bool:
        key = str(file_path)
        orig_meta = self.meta_cache.get(key)
        was_immutable = is_file_immutable(file_path) or bool(orig_meta and orig_meta.get("immutable"))

        try:
            if file_path.exists() and was_immutable:
                if not set_file_immutable(file_path, False):
                    print(f"[FIM Restore Error] Failed to clear +i flag on {file_path}", flush=True)
                    return False

            if file_path.exists():
                cur_mode = stat.S_IMODE(file_path.stat().st_mode)
                os.chmod(file_path, cur_mode | stat.S_IWUSR | stat.S_IRUSR)

            target_mode = orig_meta["mode"] if orig_meta else (0o640 if key in self.no_backup_paths else 0o644)
            atomic_write_bytes(file_path, raw_bytes, mode=target_mode)

            if orig_meta:
                try:
                    os.chown(file_path, orig_meta["uid"], orig_meta["gid"])
                except PermissionError:
                    pass
                except OSError as exc:
                    print(f"[FIM Restore Warning] chown failed on {file_path}: {exc}", flush=True)

            if was_immutable:
                set_file_immutable(file_path, True)

            return True
        except Exception as exc:
            print(f"[FIM Restore Error] {file_path}: {exc}", flush=True)
            return False

    def scan(self, agent_id: str) -> None:
        for file_path in self._expand_targets():
            key = str(file_path)

            if not file_path.exists():
                if key not in self.missing_alerted:
                    print(f"[FIM MISSING] {key}", flush=True)
                    self.client.post(
                        "/logs/",
                        {
                            "agent_id": agent_id,
                            "event_id": 9003,
                            "source": "FIM Engine",
                            "level": "Error",
                            "log_name": "Monitored File Missing",
                            "message": f"Critical monitored file missing or deleted: {key}",
                            "timestamp": utc_now_iso(),
                        },
                        queue_on_fail=True,
                    )
                    self.missing_alerted.add(key)
                continue

            self.missing_alerted.discard(key)
            file_hash = calculate_sha256(file_path)
            if not file_hash:
                continue

            if key not in self.meta_cache:
                meta = self._capture_metadata(file_path)
                if meta:
                    self.meta_cache[key] = meta

            send_backup = False
            if key not in self.backup_cache and self._can_backup(file_path):
                try:
                    self.backup_cache[key] = base64.b64encode(file_path.read_bytes()).decode("ascii")
                    send_backup = True
                except OSError:
                    pass

            payload: Dict[str, Any] = {
                "agent_id": agent_id,
                "file_path": key,
                "hash": file_hash,
            }
            if send_backup:
                payload["content_b64"] = self.backup_cache[key]

            response = self.client.post("/fim/check", payload)
            if not response:
                continue

            status = response.get("status", "")
            is_drifted = response.get("drift") is True or status in (
                "Drift Detected",
                "drift",
                "drift_detected",
            )

            # 1. Admin-triggered Auto-Heal Restore
            if response.get("action") in ("restore", "restore_required") or status == "restore_required":
                b64_data = response.get("content_b64")
                text_data = response.get("content")
                expected_hash = response.get("baseline_hash")

                raw_bytes: Optional[bytes] = None
                if b64_data:
                    raw_bytes = base64.b64decode(b64_data)
                elif text_data is not None:
                    raw_bytes = text_data.encode("utf-8")

                if raw_bytes is None:
                    print(
                        f"[FIM Restore Warning] No backup stored for {key} "
                        f"(hash-only sensitive file or backup disabled).",
                        flush=True,
                    )
                    continue

                if self._restore_file_atomically(file_path, raw_bytes):
                    restored_hash = calculate_sha256(file_path)
                    if expected_hash and restored_hash != expected_hash:
                        print(
                            f"[FIM Restore Warning] Hash mismatch on {key} "
                            f"(expected {expected_hash[:12]}, got {str(restored_hash)[:12]})",
                            flush=True,
                        )
                    confirm = self.client.post(
                        "/fim/check",
                        {"agent_id": agent_id, "file_path": key, "hash": restored_hash},
                    )
                    if confirm and confirm.get("status") == "restored":
                        self.backup_cache[key] = base64.b64encode(raw_bytes).decode("ascii")
                        self.alerted_drifts.discard(key)
                        print(f"[FIM AUTO-HEAL] Restored & verified: {key}", flush=True)
                        self.client.post(
                            "/logs/",
                            {
                                "agent_id": agent_id,
                                "event_id": 9002,
                                "source": "FIM Engine",
                                "level": "Information",
                                "log_name": "Configuration Auto-Heal Completed",
                                "message": f"Linux agent auto-healed baseline file: {key}",
                                "timestamp": utc_now_iso(),
                            },
                            queue_on_fail=True,
                        )
                continue

            if status == "restore_failed":
                print(f"[FIM Restore Failed] {key}: {response.get('message')}", flush=True)
                continue

            if is_drifted:
                if key not in self.alerted_drifts:
                    print(f"[FIM DRIFT DETECTED] {key}", flush=True)
                    self.alerted_drifts.add(key)
            else:
                self.alerted_drifts.discard(key)


class LinuxLogCollector:
    """Collects security events from auth.log/syslog with automatic journalctl fallback."""

    def __init__(self, cfg: Dict[str, Any], stop_event: threading.Event):
        self.mode = str(cfg.get("log_mode", "auto")).lower()
        self.candidate_files = [str(p).strip() for p in cfg.get("log_files", []) if str(p).strip()]
        self.log_sudo_commands = bool(cfg.get("log_sudo_commands", False))
        self.stop_event = stop_event

        self.active_files: List[str] = []
        self.file_offsets: Dict[str, Tuple[int, int]] = {}  # path -> (inode, offset)
        self.journal_queue: "queue.Queue[str]" = queue.Queue(maxsize=1000)
        self.journal_proc: Optional[subprocess.Popen] = None
        self.journal_thread: Optional[threading.Thread] = None

        self._init_sources()

    def _init_sources(self) -> None:
        readable = []
        if self.mode in ("auto", "files"):
            for path_str in self.candidate_files:
                if os.path.isfile(path_str) and os.access(path_str, os.R_OK):
                    try:
                        st = os.stat(path_str)
                        self.file_offsets[path_str] = (st.st_ino, st.st_size)  # start at EOF
                        readable.append(path_str)
                    except OSError:
                        pass
            self.active_files = readable

        use_journal = False
        if self.mode == "journalctl":
            use_journal = True
        elif self.mode == "auto":
            has_auth_file = any(p.endswith(("auth.log", "secure")) for p in self.active_files)
            if not has_auth_file:
                use_journal = True

        if self.active_files:
            print(f"[Logs] Tailing files: {', '.join(self.active_files)}", flush=True)

        if use_journal:
            if shutil.which("journalctl"):
                print("[Logs] Starting journalctl live stream fallback...", flush=True)
                self.journal_thread = threading.Thread(target=self._journal_reader_loop, daemon=True)
                self.journal_thread.start()
            elif not self.active_files:
                print("[Logs Warning] No readable log files or journalctl found.", flush=True)

    def _journal_reader_loop(self) -> None:
        cmd = ["journalctl", "-f", "-n", "0", "-o", "short-iso", "--no-pager"]
        while not self.stop_event.is_set():
            try:
                self.journal_proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    errors="replace",
                    bufsize=1,
                )
                assert self.journal_proc.stdout is not None
                for line in self.journal_proc.stdout:
                    if self.stop_event.is_set():
                        break
                    clean = line.strip()
                    if not clean:
                        continue
                    try:
                        self.journal_queue.put_nowait(clean)
                    except queue.Full:
                        try:
                            self.journal_queue.get_nowait()
                            self.journal_queue.put_nowait(clean)
                        except queue.Empty:
                            pass
            except Exception as exc:
                if not self.stop_event.is_set():
                    print(f"[Journalctl Warning] {exc}; retrying in 5s", flush=True)
            finally:
                self.stop_journal()
            if not self.stop_event.is_set():
                self.stop_event.wait(5)

    def stop_journal(self) -> None:
        proc = self.journal_proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self.journal_proc = None

    def _read_new_file_lines(self, max_lines: int = 200) -> List[str]:
        lines: List[str] = []
        for path_str in self.active_files:
            try:
                st = os.stat(path_str)
            except OSError:
                continue

            old_ino, old_off = self.file_offsets.get(path_str, (st.st_ino, st.st_size))
            if st.st_ino != old_ino or st.st_size < old_off:
                # Log rotated or truncated
                old_off = 0

            if st.st_size == old_off:
                continue

            try:
                with open(path_str, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(old_off)
                    while len(lines) < max_lines:
                        pos = f.tell()
                        raw_line = f.readline()
                        if not raw_line:
                            break
                        if not raw_line.endswith("\n"):
                            # Incomplete line still being written
                            f.seek(pos)
                            break
                        clean = raw_line.strip()
                        if clean:
                            lines.append(clean)
                    self.file_offsets[path_str] = (st.st_ino, f.tell())
            except OSError as exc:
                print(f"[Logs Warning] Error reading {path_str}: {exc}", flush=True)
        return lines

    def _classify(self, agent_id: str, line: str) -> Optional[Dict[str, Any]]:
        if not line or SELF_NOISE_RE.search(line):
            return None

        ts = utc_now_iso()
        msg = line[:1000]

        # 1. SSH Failed Logins (event_id=1001 avoids colliding with Windows 4625 rule)
        if SSH_FAIL_RE.search(line):
            return {
                "agent_id": agent_id,
                "event_id": 1001,
                "source": "Linux",
                "level": "Warning",
                "log_name": "SSH Authentication Failure",
                "message": msg,
                "timestamp": ts,
            }

        # 2. Privilege Escalation / sudo / su Failures (matches T1548)
        if PRIV_FAIL_RE.search(line):
            return {
                "agent_id": agent_id,
                "event_id": 1003,
                "source": "Linux",
                "level": "Error",
                "log_name": "Privilege Escalation Failure",
                "message": msg,
                "timestamp": ts,
            }

        # 3. SSH Accepted Logins
        if SSH_OK_RE.search(line):
            return {
                "agent_id": agent_id,
                "event_id": 1002,
                "source": "Linux",
                "level": "Information",
                "log_name": "SSH Login Accepted",
                "message": msg,
                "timestamp": ts,
            }

        # 4. Optional sudo command audit (off by default to avoid triggering T1548 keyword 'sudo')
        if self.log_sudo_commands and SUDO_CMD_RE.search(line):
            return {
                "agent_id": agent_id,
                "event_id": 1004,
                "source": "Linux",
                "level": "Information",
                "log_name": "Sudo Command Executed",
                "message": msg,
                "timestamp": ts,
            }

        # 5. Critical kernel / system errors
        if SYS_ERROR_RE.search(line):
            return {
                "agent_id": agent_id,
                "event_id": 1005,
                "source": "Linux",
                "level": "Error",
                "log_name": "Linux System Error",
                "message": msg,
                "timestamp": ts,
            }

        return None

    def collect_events(self, agent_id: str, max_events: int = 200) -> List[Dict[str, Any]]:
        raw_lines = self._read_new_file_lines(max_lines=max_events)
        while len(raw_lines) < max_events:
            try:
                raw_lines.append(self.journal_queue.get_nowait())
            except queue.Empty:
                break

        events: List[Dict[str, Any]] = []
        for line in raw_lines:
            ev = self._classify(agent_id, line)
            if ev:
                events.append(ev)
        return events


def build_telemetry_event(agent_id: str) -> Dict[str, Any]:
    cpu = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory().percent
    disk = psutil.disk_usage("/").percent
    uptime_hrs = round((time.time() - psutil.boot_time()) / 3600.0, 2)
    try:
        l1, l5, l15 = os.getloadavg()
        load_str = f"{l1:.2f}, {l5:.2f}, {l15:.2f}"
    except OSError:
        load_str = "n/a"

    level = "Warning" if (cpu >= 90 or mem >= 90 or disk >= 95) else "Information"
    return {
        "agent_id": agent_id,
        "event_id": 9100,
        "source": "Linux",
        "level": level,
        "log_name": "System Telemetry",
        "message": (
            f"CPU: {cpu:.1f}% | RAM: {mem:.1f}% | Disk(/): {disk:.1f}% | "
            f"LoadAvg: [{load_str}] | Uptime: {uptime_hrs}h"
        ),
        "timestamp": utc_now_iso(),
    }


def register_or_load_agent(
    client: SentinelClient,
    state_file: Path,
    cfg: Dict[str, Any],
) -> Optional[str]:
    server_url = cfg["server_url"]
    state = load_json_file(state_file, {})
    if isinstance(state, dict) and state.get("agent_id") and state.get("server_url") == server_url:
        print(f"[Agent] Loaded existing ID: {state['agent_id']}", flush=True)
        return str(state["agent_id"])

    reg_payload = {
        "hostname": socket.gethostname(),
        "ip_address": resolve_local_ip(server_url),
        "operating_system": get_os_pretty_name(),
        "agent_version": cfg.get("agent_version", "2.0.0-linux"),
    }
    print(f"[Agent] Registering with {server_url}: {reg_payload}", flush=True)
    resp = client.post("/agents/register", reg_payload)
    if not resp:
        return None

    agent_id = resp.get("agent_id") or (resp.get("data") or {}).get("agent_id")
    if not agent_id:
        print(f"[Agent Error] Register response missing agent_id: {resp}", flush=True)
        return None

    state_payload = {
        "agent_id": str(agent_id),
        "server_url": server_url,
        "hostname": reg_payload["hostname"],
        "registered_at": utc_now_iso(),
    }
    atomic_write_json(state_file, state_payload, mode=0o600)
    print(f"[Agent] Registered successfully! agent_id={agent_id}", flush=True)
    return str(agent_id)


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelCM Linux Monitoring Agent")
    parser.add_argument("--config", "-c", help="Path to JSON config file", default=None)
    parser.add_argument("--server", "-s", help="Override SentinelCM server URL", default=None)
    parser.add_argument("--once", action="store_true", help="Run one cycle (register, heartbeat, FIM, telemetry) and exit")
    args = parser.parse_args()

    cfg = load_config(args.config, args.server)
    stop_event = threading.Event()

    def _handle_signal(signum, _frame):
        print(f"[Agent] Signal {signum} received; shutting down gracefully...", flush=True)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    state_file = Path(cfg["state_file"])
    queue_file = Path(cfg["queue_file"])
    state_file.parent.mkdir(parents=True, exist_ok=True)
    queue_file.parent.mkdir(parents=True, exist_ok=True)

    client = SentinelClient(
        server_url=cfg["server_url"],
        queue_file=queue_file,
        api_key=cfg.get("api_key", ""),
        timeout=int(cfg.get("request_timeout_seconds", 5)),
        max_queue_size=int(cfg.get("max_queue_size", 2000)),
    )

    # Prime psutil CPU percent baseline
    psutil.cpu_percent(interval=None)

    agent_id: Optional[str] = None
    while not agent_id and not stop_event.is_set():
        agent_id = register_or_load_agent(client, state_file, cfg)
        if not agent_id:
            if args.once:
                return 1
            print("[Agent] Retrying registration in 5s...", flush=True)
            stop_event.wait(5)

    if not agent_id:
        return 0

    fim = LinuxFIMScanner(client, cfg)
    logs = LinuxLogCollector(cfg, stop_event)

    hb_interval = max(2, int(cfg.get("heartbeat_interval_seconds", 10)))
    fim_interval = max(3, int(cfg.get("fim_interval_seconds", 10)))
    tel_interval = max(15, int(cfg.get("telemetry_interval_seconds", 60)))
    poll_interval = max(1, int(cfg.get("log_poll_seconds", 2)))

    if args.once:
        client.post("/agents/heartbeat", {"agent_id": agent_id})
        client.post("/logs/", build_telemetry_event(agent_id), queue_on_fail=True)
        fim.scan(agent_id)
        client.flush_queue()
        logs.stop_journal()
        print("[Agent] Single check completed cleanly.", flush=True)
        return 0

    last_hb = 0.0
    last_fim = 0.0
    last_tel = 0.0

    print(f"[Agent] Running SentinelCM Linux Agent for agent_id={agent_id}", flush=True)
    try:
        while not stop_event.is_set():
            now = time.monotonic()

            if (now - last_hb) >= hb_interval:
                client.post("/agents/heartbeat", {"agent_id": agent_id})
                last_hb = now

            if (now - last_fim) >= fim_interval:
                fim.scan(agent_id)
                last_fim = now

            if (now - last_tel) >= tel_interval:
                client.post("/logs/", build_telemetry_event(agent_id), queue_on_fail=True)
                last_tel = now

            events = logs.collect_events(agent_id)
            for ev in events:
                client.post("/logs/", ev, queue_on_fail=True)

            client.flush_queue()
            stop_event.wait(poll_interval)
    finally:
        logs.stop_journal()
        print("[Agent] Stopped cleanly.", flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())