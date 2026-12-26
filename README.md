# SentinelCM — Lightweight SIEM & Configuration Management Platform

SentinelCM is a self-hosted, multi-agent **Security Information and Event Management (SIEM)** and **File Integrity Monitoring (FIM)** platform built with **FastAPI**, **MongoDB**, **React (Vite)**, **WebSockets**, and **Docker Compose**.

It collects real-time logs and configuration state from **Windows** and **Linux** endpoints, runs sliding-window **correlation rules** with MITRE ATT&CK mapping, calculates dynamic **agent threat scores**, dispatches **SMTP/Webhook alerts**, and provides a role-based SOC dashboard with **live user presence** and **immutable audit logs**.

> **Quick Download (Windows):** Download **Windows Agent EXE (`v1.0.0 Stable`)** from [GitHub Releases](https://github.com/imuneebulhassan13/SentinelCM/releases).




| Name | Role / Contribution | GitHub |
|---|---|---|
| **Muneeb ul Hassan** | Project Lead, Backend/SIEM, Docker & Agents | [@imuneebulhassan13](https://github.com/imuneebulhassan13) |
| **Muheeba Naveed** | Frontend / Dashboard / Testing | [@muheebanaveed-creator](https://github.com/muheebanaveed-creator) |
| **Yamen Basharat** | Agent / Rules / Documentation | [@yamenbasharat](https://github.com/yamenbasharat) |

---

## Requirements & Required Apps

### Server Machine (Where Docker Stack Runs)
- **Operating System:** Windows 10/11 (with WSL2), Linux, or macOS
- **Required Software:**
  - **Git** — to clone and update the repository
  - **Docker & Docker Compose** (Docker Desktop on Windows/macOS, or Docker Engine + Compose plugin on Linux)
  - **Modern Web Browser** — Chrome, Edge, or Firefox (to access the Dashboard & Mailpit UI)
- **Optional (Recommended):**
  - **Tailscale** — to securely connect agents across different networks/locations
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
- **Option A (Recommended — No Python Needed):** Pre-built `SentinelCMAgent.exe` (`v1.0.0 Stable`) from [GitHub Releases](https://github.com/imuneebulhassan13/SentinelCM/releases)
- **Option B (From Source / Build):** **Python 3.10+** (with `pip`), **Git for Windows**, and **PowerShell** (Administrator access recommended for Windows Event Log & firewall rules)

### Docker Services Included Automatically (No Separate Install Needed)
When you run `docker compose up -d --build`, these run automatically inside containers:
- **FastAPI Backend (`sentinelcm-backend`)** — Python/Uvicorn REST API, WebSocket engine (`/ws/events`), correlation engine, archive scheduler, and UDP syslog collector
- **MongoDB (`sentinelcm-mongodb`)** — Database for logs, alerts, FIM baselines, rules, users, custom dashboards, and audit trail (`127.0.0.1` only)
- **React Frontend (`sentinelcm-frontend`)** — Vite SOC web dashboard
- **Mailpit (`sentinelcm-mailpit`)** — Local SMTP test server & web inbox UI

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend API & WebSocket | Python, FastAPI, Uvicorn |
| Database | MongoDB |
| Frontend Dashboard | React (Vite) |
| Linux Agent | Python 3, `systemd`, `journalctl` |
| Windows Agent | `SentinelCMAgent.exe` (v1.0.0 Stable) / Python 3 |
| Alert Testing | SMTP, Webhooks, Mailpit |
| Deployment | Docker, Docker Compose, Caddy (`Caddyfile`) |

---

## Features (0 to Advanced)

### Core Monitoring & Ingestion
- **Multi-Agent Architecture:** Lightweight agents for Windows and Linux with automatic heartbeat, offline detection, and persistent local state/queue fallback.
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
| React Frontend (`sentinelcm-frontend`) | `3000` | TCP | SOC Web Dashboard |
| FastAPI Backend & WebSocket (`sentinelcm-backend`) | `8000` | TCP | REST API, `/docs`, `/ws/events` |
| Mailpit Web UI (`sentinelcm-mailpit`) | `8025` | TCP | Inspect test SMTP HTML emails |
| Mailpit SMTP (`sentinelcm-mailpit`) | `1025` | TCP | Local SMTP relay |
| Syslog Collector (`sentinelcm-backend`) | `5140` | UDP | Remote syslog ingestion |
| MongoDB (`sentinelcm-mongodb`) | `27017` | TCP | Database (`127.0.0.1` only) |

---

## Repository Structure

```text
SentinelCM/
├── backend/                  # FastAPI app, API routes, services, schemas, .env.example
├── frontend/                 # React (Vite) dashboard (App.jsx, App.css, components/UsersView.jsx)
├── agent/
│   └── linux/                # install.sh, sentinel_agent.py, sentinel-agent.service, config.example.json, requirements.txt
├── docker-compose.yml        # Orchestrates backend, frontend, mongodb, mailpit
├── Caddyfile                 # Reverse proxy / HTTPS config
├── .env.example              # Environment template (copy to .env)
└── README.md
```

---

## 1. Server Setup (Fresh Clone & Run)

### Step 1: Clone the Repository
```bash
git clone [https://github.com/imuneebulhassan13/SentinelCM.git](https://github.com/imuneebulhassan13/SentinelCM.git)
cd SentinelCM
```

### Step 2: Create the `.env` File
- **Linux / macOS:**
  ```bash
  cp .env.example .env
  ```
- **Windows PowerShell:**
  ```powershell
  Copy-Item .env.example .env
  ```

### Step 3: Generate & Configure `AGENT_API_KEY` and Secrets
Open `.env` and set strong values (especially `AGENT_API_KEY`, JWT secret, database, and SMTP settings).

Generate a secure random `AGENT_API_KEY`:
- **Python (Windows / Linux):**
  ```bash
  python -c "import secrets; print(secrets.token_urlsafe(32))"
  ```
- **OpenSSL (Linux):**
  ```bash
  openssl rand -base64 32
  ```

### Step 4: Build & Start All Services
```bash
docker compose up -d --build
docker compose ps
```
Confirm all 4 containers (`sentinelcm-backend`, `sentinelcm-frontend`, `sentinelcm-mongodb`, `sentinelcm-mailpit`) show **`Up`**.

### Step 5: Find Your Server IP (For Agents)
- **Windows LAN IP:** `ipconfig` (copy the IPv4 Address, e.g., `192.168.1.50`)
- **Tailscale IP (if using Tailscale):** `tailscale ip -4`

### Step 6: Allow Firewall Ports (Windows Server Host)
Run **PowerShell as Administrator** so LAN/Tailscale agents can connect:
```powershell
New-NetFirewallRule -DisplayName "SentinelCM Backend 8000" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
New-NetFirewallRule -DisplayName "SentinelCM Frontend 3000" -Direction Inbound -Protocol TCP -LocalPort 3000 -Action Allow
New-NetFirewallRule -DisplayName "SentinelCM Syslog 5140" -Direction Inbound -Protocol UDP -LocalPort 5140 -Action Allow
```

### Step 7: Open Web Interfaces
- **Dashboard:** `http://<SERVER_IP>:3000` (or `http://localhost:3000`)
- **Backend Swagger API Docs:** `http://<SERVER_IP>:8000/docs`
- **Mailpit UI (Test Emails):** `http://<SERVER_IP>:8025`

---

## 2. How to Check or Rotate `AGENT_API_KEY` Anytime

Check the exact `AGENT_API_KEY` currently loaded inside the running backend container:
- **Windows PowerShell:**
  ```powershell
  docker compose exec backend env | findstr -i "AGENT_API_KEY"
  ```
- **Linux / macOS:**
  ```bash
  docker compose exec backend env | grep -i AGENT_API_KEY
  ```

> **Important:** Whenever you change `.env`, recreate the backend container so it loads the new key:
> ```bash
> docker compose up -d --force-recreate backend
> ```
> Then update the exact same key on **every** Windows and Linux agent and restart them.

---

## 3. Windows Agent Setup (`SentinelCMAgent.exe` v1.0.0 Stable)

### Option A: Download Pre-Built EXE (Recommended)
`.exe` binaries are kept out of Git history to keep the repository lightweight.

1. Download **Windows Agent EXE (`v1.0.0 Stable`)** (`SentinelCMAgent-win64`) from [GitHub Releases](https://github.com/imuneebulhassan13/SentinelCM/releases).
2. Extract the folder (e.g., `SentinelCMAgent-win64\SentinelCMAgent.exe`).
3. Configure its config / `.env` file with your server details:
   - Server URL: `http://<SERVER_IP>:8000`
   - `AGENT_API_KEY`: `<EXACT_AGENT_API_KEY_FROM_SERVER>`
4. Run `SentinelCMAgent.exe` (**Run as Administrator** is recommended for full Windows Event Log and FIM access).
5. Confirm the console shows normal heartbeats and **no** `[API Auth Error] 401` messages.

### Option B: Run from Source / Build Your Own EXE
```powershell
git clone [https://github.com/imuneebulhassan13/SentinelCM.git](https://github.com/imuneebulhassan13/SentinelCM.git)
cd SentinelCM\agent
dir
```
Install the agent's Python dependencies, run it directly with `python`, or package it using PyInstaller:
```powershell
pip install pyinstaller
pyinstaller --onefile <windows_agent_script>.py
```

---

## 4. Linux Agent Setup (`agent/linux/` + `systemd`)

`install.sh` copies the agent into `/opt/sentinelcm-agent`, sets up a PEP 668–safe virtual environment (`/opt/sentinelcm-agent/venv`), prepares `/etc/sentinelcm-agent/config.json`, and installs/enables `sentinel-agent.service`.

### Step 1: Clone & Run `install.sh`
```bash
git clone [https://github.com/imuneebulhassan13/SentinelCM.git](https://github.com/imuneebulhassan13/SentinelCM.git)
cd SentinelCM/agent/linux
chmod +x install.sh
sudo ./install.sh
```

### Step 2: Configure `/etc/sentinelcm-agent/config.json`
```bash
sudo nano /etc/sentinelcm-agent/config.json
```
Verify `server_url` and `api_key` match your server. Example structure:
```json
{
  "server_url": "http://<SERVER_IP>:8000",
  "agent_version": "2.0.0-linux",
  "state_file": "/var/lib/sentinelcm-agent/state.json",
  "queue_file": "/var/lib/sentinelcm-agent/queue.json",
  "heartbeat_interval_seconds": 10,
  "fim_interval_seconds": 10,
  "telemetry_interval_seconds": 60,
  "log_poll_seconds": 2,
  "request_timeout_seconds": 5,
  "max_queue_size": 2000,
  "log_mode": "auto",
  "log_files": [
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages"
  ],
  "log_sudo_commands": false,
  "fim_paths": [
    "/etc/hosts",
    "/etc/ssh/sshd_config",
    "/etc/passwd",
    "/etc/shadow"
  ],
  "backup_sensitive_files": false,
  "no_backup_paths": [
    "/etc/shadow",
    "/etc/gshadow"
  ],
  "max_backup_bytes": 262144,
  "api_key": "<EXACT_AGENT_API_KEY_FROM_SERVER>"
}
```
Save (`Ctrl + O`, `Enter`, `Ctrl + X`).

### Step 3: Restart Service & Verify Logs
```bash
sudo systemctl restart sentinel-agent
systemctl status sentinel-agent --no-pager
journalctl -u sentinel-agent -f
```
Confirm there are no `401 Unauthorized` or `404 Not Found` errors.

### Step 4: Quick API Key Test from Linux (`curl`)
```bash
curl -i -X POST http://<SERVER_IP>:8000/agents/heartbeat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <EXACT_AGENT_API_KEY_FROM_SERVER>" \
  -d '{"agent_id":"test","hostname":"kali","ip_address":"127.0.0.1","os":"Linux"}'
```
- `404 Agent not found` confirms your **API key is valid** (the dummy `test` agent is just not registered).
- `401 Unauthorized` means your `api_key` does not match the running backend container.

---

## 5. End-to-End Verification Checklist

Open `http://<SERVER_IP>:3000`, log in as **Admin**, and confirm:

| # | Area | Expected Result |
|---|---|---|
| 1 | **Agents** | Windows Desktop, Laptop, and Linux hosts all appear **`online`** with fresh `Last Heartbeat`, OS, IP, and Threat Score. |
| 2 | **Live Logs** | Incoming events stream live via WebSocket (`Live Stream Online`). Queries (`level:`, `source:`, `agent:`, `event_id:`) and **Pause/Resume Live** work. |
| 3 | **Configuration (FIM)** | Edit a monitored file on an agent → **`Drift Detected`** appears → click **Restore** (Admin) → file queues restore and returns to **`In Sync`**. |
| 4 | **Rules & Alerts** | Trigger a correlation rule → alert appears with MITRE tag → **Generate Summary** opens incident playbook → **Acknowledge** marks resolved. |
| 5 | **Operations** | Click **Send Test Email** → HTML email arrives in Mailpit (`:8025`). Run **Run Archive Now** with Retention = `0` → download `.json.gz` archive. |
| 6 | **Custom Dashboards** | Apply filters in Live Logs → **+ Save as Dashboard** → reopen from **Custom Dashboards**. |
| 7 | **Users & Live** | Create an Analyst user → sign in via Incognito/another browser → Admin sees green badge **`2`**, IP, and `Tabs` count update live; test multi-tab, disable/enable, and delete. |
| 8 | **Audit Logs** | Verify `USER_CREATE`, `USER_UPDATE`, `USER_DELETE`, test notifications, archive runs, and FIM restores are recorded. |

---

## 6. Updating an Existing Clone (Git Re-Pull)

### Normal Safe Update
```bash
cd SentinelCM
git pull origin main
```

### Force Fresh Sync (If Local Conflicts Occur)
> Preserves `.gitignore` files such as `.env` and `/etc/sentinelcm-agent/config.json`.
```bash
cd SentinelCM
git fetch origin
git reset --hard origin/main
```

### Apply Updates After Pulling
- **Server:**
  ```bash
  docker compose up -d --build
  ```
- **Linux Agent:**
  ```bash
  cd ~/SentinelCM/agent/linux
  chmod +x install.sh
  sudo ./install.sh
  sudo systemctl restart sentinel-agent
  ```

---

## 7. Daily Operations Quick Commands

### Server (Docker Compose)
```bash
docker compose ps                              # Check container status
docker compose logs -f backend                 # Follow backend logs
docker compose restart backend                 # Restart backend only
docker compose up -d --build                   # Rebuild & start after code changes
docker compose up -d --force-recreate backend  # Reload .env changes
docker compose down                            # Stop all containers
```

### Linux Agent (`systemd`)
```bash
systemctl status sentinel-agent --no-pager     # Check agent status
sudo systemctl restart sentinel-agent          # Restart & reload config.json
sudo systemctl stop sentinel-agent             # Stop agent
journalctl -u sentinel-agent -n 30 --no-pager  # Last 30 log lines
journalctl -u sentinel-agent -f                # Follow live agent logs
```

---

## 8. Troubleshooting Quick Reference

| Issue | Fix |
|---|---|
| `401 Unauthorized: Invalid or missing X-API-Key` | Check the backend key with `docker compose exec backend env` (PowerShell: `\| findstr -i AGENT_API_KEY`). Update the same key in `/etc/sentinelcm-agent/config.json` (Linux) and Windows agent config/`.env`, then restart them. Recreate backend if `.env` changed (`docker compose up -d --force-recreate backend`). |
| `404 Agent not found` (Linux) | Stale ID in state file. Reset and re-register: `sudo rm -f /var/lib/sentinelcm-agent/state.json && sudo systemctl restart sentinel-agent`. |
| Agents show `offline` on dashboard | Check agent logs for `401`, verify `<SERVER_IP>`, confirm LAN/Tailscale reachability, and ensure TCP `8000` is allowed through the server firewall. |
| UI doesn't reflect latest changes | Hard refresh browser (`Ctrl + Shift + R`) after `docker compose up -d --build`. |
| `git push` says `Everything up-to-date` | Check `git status` — staged files need `git commit -m "..."` before pushing. Confirm you're on `main`. |

---

## Security & Git Hygiene
- Keep `.env`, agent `config.json`, `state.json`, `queue.json`, and `archives/` in `.gitignore` — only `.env.example` and `config.example.json` belong in Git.
- Rotate `AGENT_API_KEY` and secrets if ever exposed in logs, screenshots, or chat.
- Distribute `SentinelCMAgent.exe` through [GitHub Releases](https://github.com/imuneebulhassan13/SentinelCM/releases) rather than committing binaries to Git.

## Team & Contributors

| Name | Role / Contribution | GitHub |
|---|---|---|
| **Muneeb ul Hassan** | Project Lead, Backend/SIEM, Docker & Agents | [@imuneebulhassan13](https://github.com/imuneebulhassan13) |
| **Muheeba Naveed** | Frontend / Dashboard / Testing | [@muheebanaveed-creator](https://github.com/muheebanaveed-creator) |
| **Yamen Basharat** | Agent / Rules / Documentation | [@yamenbasharat](https://github.com/yamenbasharat) |

## License
This project is licensed under the **PolyForm Strict License 1.0.0** (see `LICENSE.md`).
- **Allowed:** Free personal, educational, research, and other noncommercial use.
- **Not Allowed:** Redistribution, modification/derivative works, or commercial use without explicit written permission from the copyright holders.
