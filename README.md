# SentinelCM — SIEM & File Integrity Monitoring Platform

Full-stack **Security Information and Event Management (SIEM)** and **File Integrity Monitoring (FIM)** platform built with **FastAPI**, **MongoDB**, **React**, **Docker Compose**, **Mailpit**, and **APScheduler**.

## Key Features

- **Centralized Ingestion:** HTTP REST ingestion plus a non-blocking **UDP Syslog Server (`5140/udp`)** for network/firewall events.
- **File Integrity Monitoring (FIM):** SHA-256 baseline tracking, drift detection, and Admin-triggered restore commands.
- **Sliding-Window Correlation Rule Engine:** Real-time detection rules mapped to **MITRE ATT&CK** (`T1110`, `T1498`, `T1548`, `T1565`) with per-agent grouping, cooldown suppression, and 5 built-in starter rules.
- **Role-Based Access Control (RBAC):** JWT authentication separating **Admin** (full CRUD, rules, restore, SMTP test, archiving) and **Analyst** (read-only SOC monitoring).
- **Provider-Agnostic Alerting:** Async HTML + plain-text emails via `aiosmtplib` (defaulting to local **Mailpit** for offline demos, swappable to Brevo/Mailtrap/Resend via `.env`) plus optional **Discord / Slack / generic JSON Webhook** notifications.
- **Automated Log Archiving:** Daily **`APScheduler`** job compressing aged logs into **`.json.gz`** cold archives with **SHA-256 checksums** (~93% space savings observed on 5,000 log records).
- **Real-Time Web UI:** Live WebSocket streaming, severity & source analytics charts, clickable detail modals, CSV export, Correlation Rules tab, and System Operations tab.

## Architecture

```text
Endpoints / Firewalls / Agents
        │  HTTP + UDP Syslog (5140)
        ▼
FastAPI Backend (8000) ──► MongoDB (27017)
   ├── Correlation Engine (in-memory sliding window)
   ├── WebSocket Broadcast (/ws/events) ──► React Frontend (3000)
   ├── Notification Service (aiosmtplib / Webhook) ──► Mailpit (1025 / UI 8025)
   └── Archive Scheduler (APScheduler) ──► ./archives/*.json.gz (SHA-256)