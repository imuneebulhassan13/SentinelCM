import ipaddress
import platform
import socket
from typing import Optional
from urllib.parse import urlparse


def _probe_outbound_ip(target_host: str, target_port: int) -> Optional[str]:
    """Query the OS routing table for the local IPv4 used to reach target_host (sends no packets)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target_host, target_port))
        ip = sock.getsockname()[0]
        return ip or None
    except OSError:
        return None
    finally:
        sock.close()


def _is_loopback_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return value.lower() == "localhost"


def resolve_local_ip(server_url: Optional[str] = None) -> str:
    """Resolve the active interface IP toward SentinelCM server (handles LAN, Tailscale, VPNs)."""
    if server_url:
        parsed = urlparse(server_url)
        host = parsed.hostname
        if host and not _is_loopback_ip(host):
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            routed_ip = _probe_outbound_ip(host, port)
            if routed_ip and not _is_loopback_ip(routed_ip):
                return routed_ip

    # When server is loopback (e.g. Server Laptop -> 127.0.0.1), pick the primary routed IPv4
    default_ip = _probe_outbound_ip("8.8.8.8", 80)
    if default_ip and not _is_loopback_ip(default_ip):
        return default_ip

    # Offline fallback
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


def get_system_information():
    hostname = socket.gethostname()

    server_url = None
    try:
        from config.config import SERVER_URL
        server_url = SERVER_URL
    except Exception:
        pass

    ip_address = resolve_local_ip(server_url)
    operating_system = f"{platform.system()} {platform.release()}"

    return {
        "hostname": hostname,
        "ip_address": ip_address,
        "operating_system": operating_system,
    }