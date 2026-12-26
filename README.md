# SentinelCM — Lightweight SIEM & Configuration Management Platform

SentinelCM is a self-hosted, multi-agent **Security Information and Event Management (SIEM)** and **File Integrity Monitoring (FIM)** platform built with **FastAPI**, **MongoDB**, **React (Vite)**, **WebSockets**, and **Docker Compose**.

It collects real-time logs and configuration state from **Windows** and **Linux** endpoints, runs sliding-window **correlation rules** with MITRE ATT&CK mapping, calculates dynamic **agent threat scores**, dispatches **SMTP/Webhook alerts**, and provides a role-based SOC dashboard with **live user presence** and **immutable audit logs**.

---

## Requirements & Required Apps

### Server Machine (Where Docker Stack Runs)
- **Operating System:** Windows 10/11 (with WSL2), Linux, or macOS
- **Required Software:**
  - **Git** — to clone and update the repository
  - **Docker & Docker Compose** (Docker Desktop on Windows/macOS, or Docker Engine + Compose plugin on Linux)
  - **Modern Web Browser** — Chrome, Edge, or Firefox (to access the Dashboard & Mailpit UI)
- **Optional (Recommended):**
  - **Tailscale** — if connecting agents across different networks/locations securely
  - **VS Code** — for editing `.env` and inspecting code
- **Minimum Hardware:**
  - CPU: 2+ cores
  - RAM: 4 GB minimum (8 GB recommended)
  - Disk: 5 GB+ free space

### Endpoint Agents (Linux — e.g., Kali / Ubuntu / Debian)
- **Python 3** with `venv` support (`python3`, `python3-venv`, `python3-pip`)
- **systemd** (for running `sentinel-agent.service` in the background)
- **Git** (to clone/pull the agent)
- **sudo / root access** (for installing to `/opt/sentinelcm-agent` and reading `/etc/ssh/sshd_config`, `/etc/shadow`, and `journalctl`)

### Endpoint Agents (Windows — Desktop / Laptop)
- **Python 3.10+** (with `pip`)
- **Git for Windows**
- **PowerShell** (Administrator access recommended for Windows Event Log & firewall rules)

### Docker Services Included Automatically (No Separate Install Needed)
When you run `docker compose up -d --build`, these run automatically inside containers:
- **FastAPI Backend** (`python`, `uvicorn`, WebSocket engine, syslog collector)
- **MongoDB** (database for logs, alerts, FIM baselines, users, and audit trail)
- **React Frontend** (Vite dashboard)
- **Mailpit** (local SMTP test server & web inbox UI)

---

## Features (0 to Advanced)

### Core Monitoring & Ingestion
- **Multi-Agent Architecture:** Lightweight Python agents for Windows and Linux with automatic heartbeat, offline detection, and persistent local state/queue fallback.
- **Real-Time Log Streaming:** Authenticated WebSocket (`/ws/events`) broadcasts new logs, security alerts, and active user presence directly to the React dashboard without page refreshes.
- **Syslog Collector:** Integrated UDP syslog ingestion (`5140/UDP`) for network devices and Linux log forwarding.
- **Structured Query Search:** Filter live logs using plain text or structured syntax such as `level:error`, `source:"FIM Engine"`, `agent:kali`, and `event_id:9001`, plus time presets (`15m`–`30d` and custom range) and Pause/Resume Live.

### File Integrity Monitoring (FIM) & Auto-Heal
- **SHA-256 Baseline Tracking:** Monitors critical files (e.g., `/etc/hosts`, `/etc/ssh/sshd_config`, `/etc/passwd`, `/etc/shadow` on Linux) and tracks baseline versions and hashes.
- **Drift Detection & One-Click Restore:** Automatically flags modified files as `Drift Detected` and lets admins queue a remote baseline restore (`restore_required`).

### Detection, Threat Scoring & Incident Response
- **Sliding-Window Correlation Rule Engine:** Built-in and custom rules evaluated in real time with configurable `threshold`, `window_seconds`, `cooldown_seconds`, per-agent or global grouping, and MITRE ATT&CK technique/tactic tags.
- **Dynamic Agent Threat Scoring:** Calculates endpoint risk scores and levels from open alerts, active FIM drifts, multi-stage bonuses, and MITRE techniques.
- **Incident Summary Playbooks:** Generate and view incident summaries directly from any security alert, with alert acknowledgment (`Acknowledge` / `Acknowledge All`).

### Security, RBAC & Multi-User Operations
- **JWT Authentication & RBAC:** Separate **Admin** and **Analyst** roles. Admins manage users, rules, alerts, FIM restores, archives, and notifications; Analysts have read-only monitoring access.
- **Users & Live Sessions:** Admin panel to create, enable/disable, promote/demote, and delete users while tracking currently active frontend users (username, role, IP address, open browser tabs, and connection time) in real time via WebSocket.
- **Immutable Security Audit Trail:** Admin-only logging of user creation/updates/deletions, test notifications, archive runs, and other security-sensitive actions.
- **API Key Protection & Security Headers:** Agent endpoints require `X-API-Key`; responses include standard security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).

### Dashboards, Alerting & Cold Storage
- **Custom Dashboards:** Save any Live Logs query, filter set, and time range as a reusable dashboard and reopen it anytime.
- **Alerting (SMTP & Webhook):** Provider-agnostic SMTP (TLS/STARTTLS or local relay) and Webhook notifications with severity thresholds, cooldowns, and **Mailpit** integration for local email testing.
- **Automated Log Archiving (`.json.gz`):** Scheduled and on-demand log compression with SHA-256 checksums, retention controls, optional DB cleanup, and direct admin download.
- **CSV Export:** One-click CSV export for logs, alerts, agents, FIM baselines, and audit logs.

---

## Default Ports

| Service | Port | Protocol | Purpose |
|---|---|---|---|
| FastAPI Backend & WebSocket | `8000` | TCP | REST API, `/docs`, `/ws/events` |
| React Frontend | `3000` | TCP | SOC Web Dashboard |
| Mailpit Web UI | `8025` | TCP | Inspect test SMTP HTML emails |
| Syslog Collector | `5140` | UDP | Remote syslog ingestion |

---

## Server Setup (Fresh Clone & Run)

## Downlod Windows Agent.exe v1.0.0 Stable From Releases

### 1. Clone the Repository
```bash
git clone [https://github.com/imuneebulhassan13/SentinelCM.git](https://github.com/imuneebulhassan13/SentinelCM.git)
cd SentinelCM
