import asyncio
import html
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple

import aiosmtplib
from loguru import logger

from app.core.config import settings

SEVERITY_RANK = {
    "info": 1,
    "information": 1,
    "low": 1,
    "medium": 2,
    "warning": 2,
    "high": 3,
    "error": 3,
    "critical": 4,
}

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ef4444",
    "error": "#ef4444",
    "medium": "#f59e0b",
    "warning": "#f59e0b",
    "low": "#3b82f6",
    "info": "#3b82f6",
    "information": "#3b82f6",
}

# In-memory cooldown tracker: {(key): last_sent_monotonic_ts}
_cooldown_cache: Dict[Tuple[str, str, str], float] = {}


def _severity_value(alert: Dict[str, Any]) -> Tuple[str, int]:
    raw = str(alert.get("severity") or alert.get("level") or "Medium").strip()
    rank = SEVERITY_RANK.get(raw.lower(), 2)
    return raw, rank


def _sanitize_header(value: str) -> str:
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())


def _should_send(alert: Dict[str, Any], bypass_cooldown: bool = False) -> Tuple[bool, str]:
    min_raw = (settings.ALERT_EMAIL_MIN_SEVERITY or "High").strip().lower()
    min_rank = SEVERITY_RANK.get(min_raw, 3)
    sev_label, sev_rank = _severity_value(alert)

    is_correlation = alert.get("alert_type") == "Correlation Alert"
    if not bypass_cooldown and not is_correlation and sev_rank < min_rank:
        return False, f"skipped: severity '{sev_label}' below threshold '{settings.ALERT_EMAIL_MIN_SEVERITY}'"

    if bypass_cooldown:
        return True, "ok"

    cooldown = max(0, int(settings.ALERT_NOTIFY_COOLDOWN_SECONDS))
    if cooldown > 0:
        key = (
            str(alert.get("rule_id") or alert.get("title") or alert.get("log_name") or "alert"),
            str(alert.get("agent_id") or "global"),
            str(alert.get("source") or "unknown"),
        )
        now = time.monotonic()
        last_sent = _cooldown_cache.get(key)
        if last_sent is not None and (now - last_sent) < cooldown:
            remaining = int(cooldown - (now - last_sent))
            return False, f"suppressed: cooldown active ({remaining}s remaining)"
        _cooldown_cache[key] = now
        # Prevent unbounded memory growth
        if len(_cooldown_cache) > 2000:
            cutoff = now - max(cooldown, 300)
            stale = [k for k, v in _cooldown_cache.items() if v < cutoff]
            for k in stale:
                _cooldown_cache.pop(k, None)

    return True, "ok"


def _build_email_message(alert: Dict[str, Any]) -> EmailMessage:
    sev_label, _ = _severity_value(alert)
    color = SEVERITY_COLORS.get(sev_label.lower(), "#3b82f6")

    title = _sanitize_header(alert.get("title") or alert.get("log_name") or "Security Alert")
    source = str(alert.get("source") or "SentinelCM")
    agent_id = str(alert.get("agent_id") or "N/A")
    alert_type = str(alert.get("alert_type") or "Security Alert")
    timestamp = str(alert.get("timestamp") or datetime.now(timezone.utc).isoformat())
    message_text = str(alert.get("message") or "")
    mitre_id = alert.get("mitre_id") or ""
    mitre_tactic = alert.get("mitre_tactic") or ""
    matched_count = alert.get("matched_count")
    window_seconds = alert.get("window_seconds")
    rule_name = alert.get("rule_name") or ""

    subject = _sanitize_header(f"[SentinelCM][{sev_label.upper()}] {title}")

    lines: List[str] = [
        f"SentinelCM Security Alert",
        f"=" * 40,
        f"Severity   : {sev_label}",
        f"Type       : {alert_type}",
        f"Title      : {title}",
        f"Source     : {source}",
        f"Agent ID   : {agent_id}",
        f"Timestamp  : {timestamp}",
    ]
    if rule_name:
        lines.append(f"Rule       : {rule_name}")
    if mitre_id:
        lines.append(f"MITRE      : {mitre_id}" + (f" ({mitre_tactic})" if mitre_tactic else ""))
    if matched_count:
        lines.append(f"Window     : {matched_count} event(s) / {window_seconds or 60}s")
    lines.extend(["", "Message:", message_text])
    plain_body = "\n".join(lines)

    # Escape every untrusted field to prevent HTML/phishing injection in SOC emails
    esc_title = html.escape(title)
    esc_sev = html.escape(sev_label.upper())
    esc_type = html.escape(alert_type)
    esc_source = html.escape(source)
    esc_agent = html.escape(agent_id)
    esc_ts = html.escape(timestamp)
    esc_msg = html.escape(message_text).replace("\n", "<br>")

    extra_rows = ""
    if rule_name:
        extra_rows += (
            f"<tr><td style='color:#94a3b8;padding:6px 10px;'>Rule</td>"
            f"<td style='color:#f1f5f9;padding:6px 10px;'>{html.escape(str(rule_name))}</td></tr>"
        )
    if mitre_id:
        mitre_text = html.escape(str(mitre_id) + (f" · {mitre_tactic}" if mitre_tactic else ""))
        extra_rows += (
            f"<tr><td style='color:#94a3b8;padding:6px 10px;'>MITRE ATT&amp;CK</td>"
            f"<td style='color:#c4b5fd;padding:6px 10px;font-weight:600;'>{mitre_text}</td></tr>"
        )
    if matched_count:
        extra_rows += (
            f"<tr><td style='color:#94a3b8;padding:6px 10px;'>Matched Window</td>"
            f"<td style='color:#f1f5f9;padding:6px 10px;'>{html.escape(str(matched_count))}x / {html.escape(str(window_seconds or 60))}s</td></tr>"
        )

    html_body = f"""<!DOCTYPE html>
<html>
  <body style="margin:0;padding:20px;background:#0b1120;font-family:Segoe UI,Arial,sans-serif;color:#e2e8f0;">
    <div style="max-width:640px;margin:0 auto;background:#0f172a;border:1px solid #1e293b;border-top:4px solid {color};border-radius:10px;overflow:hidden;">
      <div style="padding:18px 22px;border-bottom:1px solid #1e293b;">
        <span style="display:inline-block;padding:3px 10px;border-radius:4px;background:{color};color:#ffffff;font-size:11px;font-weight:700;letter-spacing:0.5px;">{esc_sev}</span>
        <span style="display:inline-block;margin-left:8px;padding:3px 8px;border-radius:4px;background:#1e293b;color:#cbd5e1;font-size:11px;font-weight:600;">{esc_type}</span>
        <h2 style="margin:12px 0 4px;font-size:18px;color:#f8fafc;">{esc_title}</h2>
        <div style="font-size:12px;color:#64748b;">SentinelCM Automated Alerting</div>
      </div>
      <div style="padding:16px 22px;">
        <table style="width:100%;border-collapse:collapse;font-size:13px;">
          <tr><td style="color:#94a3b8;padding:6px 10px;width:150px;">Source</td><td style="color:#60a5fa;padding:6px 10px;font-weight:600;">{esc_source}</td></tr>
          <tr><td style="color:#94a3b8;padding:6px 10px;">Agent ID</td><td style="color:#f1f5f9;padding:6px 10px;font-family:monospace;">{esc_agent}</td></tr>
          <tr><td style="color:#94a3b8;padding:6px 10px;">Timestamp (UTC)</td><td style="color:#f1f5f9;padding:6px 10px;">{esc_ts}</td></tr>
          {extra_rows}
        </table>
        <div style="margin-top:16px;padding:12px 14px;background:#020617;border:1px solid #1e293b;border-radius:6px;font-size:13px;line-height:1.5;color:#cbd5e1;">
          {esc_msg}
        </div>
      </div>
    </div>
  </body>
</html>"""

    msg = EmailMessage()
    msg["From"] = _sanitize_header(settings.SMTP_FROM)
    msg["To"] = ", ".join(_sanitize_header(r) for r in settings.SMTP_TO)
    msg["Subject"] = subject
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")
    return msg


async def _send_smtp(alert: Dict[str, Any]) -> Dict[str, Any]:
    if not settings.SMTP_ENABLED:
        return {"status": "disabled"}
    if not settings.SMTP_HOST:
        return {"status": "skipped", "reason": "SMTP_HOST not configured"}
    if not settings.SMTP_TO:
        return {"status": "skipped", "reason": "SMTP_TO empty"}

    message = _build_email_message(alert)

    send_kwargs: Dict[str, Any] = {
        "hostname": settings.SMTP_HOST,
        "port": settings.SMTP_PORT,
        "timeout": settings.SMTP_TIMEOUT_SECONDS,
    }
    # Never enable both implicit TLS (465) and STARTTLS (587) together
    if settings.SMTP_USE_TLS:
        send_kwargs["use_tls"] = True
        send_kwargs["start_tls"] = False
    else:
        send_kwargs["use_tls"] = False
        send_kwargs["start_tls"] = settings.SMTP_STARTTLS

    if settings.SMTP_USER:
        send_kwargs["username"] = settings.SMTP_USER
        send_kwargs["password"] = settings.SMTP_PASSWORD

    await aiosmtplib.send(message, **send_kwargs)
    return {
        "status": "sent",
        "host": settings.SMTP_HOST,
        "port": settings.SMTP_PORT,
        "recipients": settings.SMTP_TO,
    }


def _post_webhook_sync(url: str, payload: Dict[str, Any], timeout: int) -> int:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "SentinelCM/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.getcode() or 200)


async def _send_webhook(alert: Dict[str, Any]) -> Dict[str, Any]:
    url = settings.WEBHOOK_URL
    if not url:
        return {"status": "disabled"}

    sev_label, _ = _severity_value(alert)
    title = str(alert.get("title") or alert.get("log_name") or "Security Alert")
    source = str(alert.get("source") or "SentinelCM")
    agent_id = str(alert.get("agent_id") or "N/A")
    msg = str(alert.get("message") or "")
    mitre = f" | MITRE: {alert['mitre_id']}" if alert.get("mitre_id") else ""
    summary = f"**[SentinelCM][{sev_label.upper()}] {title}**\nSource: `{source}` | Agent: `{agent_id}`{mitre}\n{msg[:1000]}"

    lower_url = url.lower()
    if "discord.com/api/webhooks" in lower_url or "discordapp.com/api/webhooks" in lower_url:
        payload: Dict[str, Any] = {"content": summary[:1950]}
    elif "hooks.slack.com" in lower_url:
        payload = {"text": summary.replace("**", "*")}
    else:
        payload = {
            "platform": "SentinelCM",
            "severity": sev_label,
            "title": title,
            "source": source,
            "agent_id": agent_id,
            "message": msg,
            "mitre_id": alert.get("mitre_id"),
            "mitre_tactic": alert.get("mitre_tactic"),
            "timestamp": alert.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        }

    status_code = await asyncio.to_thread(
        _post_webhook_sync, url, payload, settings.WEBHOOK_TIMEOUT_SECONDS
    )
    return {"status": "sent", "http_status": status_code}


async def notify_alert(
    alert: Dict[str, Any],
    bypass_cooldown: bool = False,
) -> Dict[str, Any]:
    allowed, reason = _should_send(alert, bypass_cooldown=bypass_cooldown)
    if not allowed:
        return {"delivered": False, "reason": reason}

    results: Dict[str, Any] = {"delivered": False, "smtp": None, "webhook": None}

    try:
        smtp_res = await _send_smtp(alert)
        results["smtp"] = smtp_res
        if smtp_res.get("status") == "sent":
            results["delivered"] = True
            logger.info(
                f"[Notify] SMTP alert sent to {settings.SMTP_TO} "
                f"via {settings.SMTP_HOST}:{settings.SMTP_PORT}"
            )
    except Exception as exc:
        results["smtp"] = {"status": "error", "error": str(exc)}
        logger.warning(f"[Notify] SMTP send failed: {exc}")

    try:
        wh_res = await _send_webhook(alert)
        results["webhook"] = wh_res
        if wh_res.get("status") == "sent":
            results["delivered"] = True
            logger.info(f"[Notify] Webhook alert delivered (HTTP {wh_res.get('http_status')})")
    except urllib.error.HTTPError as exc:
        results["webhook"] = {"status": "error", "error": f"HTTP {exc.code}"}
        logger.warning(f"[Notify] Webhook failed with HTTP {exc.code}")
    except Exception as exc:
        results["webhook"] = {"status": "error", "error": str(exc)}
        logger.warning(f"[Notify] Webhook send failed: {exc}")

    return results


def schedule_alert_notification(alert: Dict[str, Any]) -> None:
    """Fire-and-forget helper so log ingestion and UDP syslog never block on SMTP."""
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(notify_alert(dict(alert)))
    except RuntimeError:
        logger.debug("[Notify] No running event loop; skipping async notification")


def get_notification_status() -> Dict[str, Any]:
    return {
        "smtp_enabled": settings.SMTP_ENABLED,
        "smtp_host": settings.SMTP_HOST or None,
        "smtp_port": settings.SMTP_PORT,
        "smtp_auth_configured": bool(settings.SMTP_USER),
        "smtp_from": settings.SMTP_FROM,
        "smtp_to": settings.SMTP_TO,
        "smtp_starttls": settings.SMTP_STARTTLS,
        "smtp_use_tls": settings.SMTP_USE_TLS,
        "min_severity": settings.ALERT_EMAIL_MIN_SEVERITY,
        "cooldown_seconds": settings.ALERT_NOTIFY_COOLDOWN_SECONDS,
        "webhook_configured": bool(settings.WEBHOOK_URL),
    }