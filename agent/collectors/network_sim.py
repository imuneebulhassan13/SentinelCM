import socket
import time
import random
from datetime import datetime, timezone

UDP_IP = "127.0.0.1"
UDP_PORT = 5140

MOCK_MESSAGES = [
    "<13>Oct 21 18:30:00 Network-Switch-01 Router interface eth0 changed state to UP",
    "<11>Oct 21 18:32:15 Firewall-Core Unauthorized connection attempt blocked from IP 192.168.1.105",
    "<14>Oct 21 18:35:40 Core-Gateway DNS query timed out for external gateway 8.8.8.8",
    "<12>Oct 21 18:40:12 Edge-Router High bandwidth utilization threshold exceeded on port 4"
]

def send_syslog_event():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    msg = random.choice(MOCK_MESSAGES)
    
    # Send raw byte string over UDP
    sock.sendto(msg.encode('utf-8'), (UDP_IP, UDP_PORT))
    print(f"📡 [Syslog Simulator] Sent network event to {UDP_IP}:{UDP_PORT} -> {msg[:50]}...")

if __name__ == "__main__":
    print("🚀 Network Syslog Simulator Started (Press Ctrl+C to stop)...")
    while True:
        send_syslog_event()
        time.sleep(8)  # Sends a syslog packet every 8 seconds