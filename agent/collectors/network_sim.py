import socket
import time
import random

SYSLOG_HOST = "127.0.0.1"
SYSLOG_PORT = 5140

MOCK_NETWORK_EVENTS = [
    "<13>Oct 21 18:40:00 Firewall-Core01 DENIED: Unauthorized IP spoofing attempt from 192.168.1.105 on port 443",
    "<11>Oct 21 18:41:15 Router-Gateway %SEC-3-SOCKET_FAIL: High traffic SYN Flood detected from 10.0.0.45",
    "<14>Oct 21 18:42:30 Network-IDS WARNING: Suspicious port scan detected on subnet 172.16.0.0/24",
]

def start_network_simulator():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print("🚀 Auto Network Syslog Traffic Simulator Started...")
    while True:
        try:
            event = random.choice(MOCK_NETWORK_EVENTS)
            sock.sendto(event.encode("utf-8"), (SYSLOG_HOST, SYSLOG_PORT))
            print(f"📡 [Auto Network Syslog Sent] {event[:65]}...")
        except Exception as e:
            print(f"[Network Sim Error] {e}")
        time.sleep(15)  # Auto sends network log every 15 seconds