import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from bson import ObjectId

from app.api.routes.websocket import manager
from app.core.logger import logger
from app.models.agent import get_agent_collection
from app.services.notification_service import schedule_alert_notification

CACHE_TTL_SECONDS = 30.0

DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "name": "Windows Brute Force (Event 4625)",
        "description": "Triggers when 5+ failed Windows logon events (Event ID 4625) arrive within 60 seconds.",
        "enabled": True,
        "severity": "Critical",
        "match_source": None,
        "match_level": None,
        "match_event_id": 4625,
        "keyword": None,
        "threshold": 5,
        "window_seconds": 60,
        "cooldown_seconds": 60,
        "group_by_agent": True,
        "mitre_id": "T1110",
        "mitre_tactic": "Credential Access",
        "is_builtin": True,
    },
    {
        "name": "SSH Brute Force (Linux / Network)",
        "description": "Triggers on 5+ failed SSH/password login attempts within 60 seconds.",
        "enabled": True,
        "severity": "Critical",
        "match_source": None,
        "match_level": None,
        "match_event_id": None,
        "keyword": "Failed password, Invalid user",
        "threshold": 5,
        "window_seconds": 60,
        "cooldown_seconds": 60,
        "group_by_agent": True,
        "mitre_id": "T1110",
        "mitre_tactic": "Credential Access",
        "is_builtin": True,
    },
    {
        "name": "Critical System File Tampering (FIM)",
        "description": (
            "Triggers immediately on Error-level FIM drift or deletion events (9001/9003) "
            "for critical OS/auth files (hosts, passwd, shadow, sshd_config). Excludes restore/auto-heal logs (9002)."
        ),
        "enabled": True,
        "severity": "Critical",
        "match_source": "FIM",
        "match_level": "Error",
        "match_event_id": None,
        "keyword": "hosts, passwd, shadow, sshd_config",
        "threshold": 1,
        "window_seconds": 60,
        "cooldown_seconds": 30,
        "group_by_agent": True,
        "mitre_id": "T1565",
        "mitre_tactic": "Impact",
        "is_builtin": True,
    },
    {
        "name": "Privilege Escalation / Sudo Failures",
        "description": "Triggers on 3+ sudo or privilege authentication failures within 2 minutes.",
        "enabled": True,
        "severity": "High",
        "match_source": None,
        "match_level": None,
        "match_event_id": None,
        "keyword": "sudo, authentication failure, NOT in sudoers",
        "threshold": 3,
        "window_seconds": 120,
        "cooldown_seconds": 60,
        "group_by_agent": True,
        "mitre_id": "T1548",
        "mitre_tactic": "Privilege Escalation",
        "is_builtin": True,
    },
    {
        "name": "Network Syslog Error Burst",
        "description": "Triggers when 3+ Error-level Network syslog events arrive within 60 seconds.",
        "enabled": True,
        "severity": "High",
        "match_source": "Network",
        "match_level": "Error",
        "match_event_id": None,
        "keyword": None,
        "threshold": 3,
        "window_seconds": 60,
        "cooldown_seconds": 60,
        "group_by_agent": False,
        "mitre_id": "T1498",
        "mitre_tactic": "Impact",
        "is_builtin": True,
    },
]

# In-memory engine state
_cached_rules: List[Dict[str, Any]] = []
_cache_loaded_at: float = 0.0
_event_windows: Dict[tuple, deque] = defaultdict(deque)
_last_triggered: Dict[tuple, float] = {}


def get_rule_collections():
    db = get_agent_collection().database
    return db["correlation_rules"], db["alerts"]


def utc_iso(dt: Optional[datetime] = None) -> str:
    target = dt or datetime.now(timezone.utc)
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    else:
        target = target.astimezone(timezone.utc)
    return target.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def serialize_rule(doc: Dict[str, Any]) -> Dict[str, Any]:
    clean = dict(doc)
    clean["_id"] = str(doc["_id"])
    return clean


async def seed_default_rules() -> int:
    """Seed built-in starter rules on empty DB and harden existing built-in FIM rule."""
    rules_col, _ = get_rule_collections()
    existing_count = await rules_col.count_documents({})
    if existing_count == 0:
        now_iso = utc_iso()
        docs = []
        for base in DEFAULT_RULES:
            doc = dict(base)
            doc.update(
                {
                    "trigger_count": 0,
                    "last_triggered": None,
                    "created_at": now_iso,
                    "updated_at": now_iso,
                }
            )
            docs.append(doc)

        res = await rules_col.insert_many(docs)
        logger.info(f"Seeded {len(res.inserted_ids)} default correlation rules.")
        return len(res.inserted_ids)

    # Idempotent migration: prevent built-in FIM rule from firing on Information-level restore/auto-heal logs (9002)
    mig = await rules_col.update_one(
        {
            "is_builtin": True,
            "name": "Critical System File Tampering (FIM)",
            "$or": [
                {"match_level": None},
                {"match_level": ""},
                {"match_level": {"$exists": False}},
            ],
        },
        {
            "$set": {
                "match_level": "Error",
                "description": (
                    "Triggers immediately on Error-level FIM drift or deletion events (9001/9003) "
                    "for critical OS/auth files (hosts, passwd, shadow, sshd_config). Excludes restore/auto-heal logs (9002)."
                ),
                "updated_at": utc_iso(),
            }
        },
    )
    if mig.modified_count:
        logger.info("Migrated built-in FIM rule to match_level='Error' (excludes restore/auto-heal 9002).")
    return 0


async def reload_rules_cache() -> List[Dict[str, Any]]:
    global _cached_rules, _cache_loaded_at
    rules_col, _ = get_rule_collections()
    raw_rules = await rules_col.find({"enabled": True}).to_list(length=500)
    _cached_rules = [serialize_rule(r) for r in raw_rules]
    _cache_loaded_at = time.time()
    return _cached_rules


def clear_rule_state(rule_id: str) -> None:
    stale_keys = [k for k in _event_windows.keys() if k[0] == rule_id]
    for k in stale_keys:
        _event_windows.pop(k, None)
    stale_cd = [k for k in _last_triggered.keys() if k[0] == rule_id]
    for k in stale_cd:
        _last_triggered.pop(k, None)


def get_engine_stats() -> Dict[str, Any]:
    return {
        "cached_enabled_rules": len(_cached_rules),
        "active_window_buckets": len(_event_windows),
    }


def _matches_source(rule_source: Optional[str], log_source: str) -> bool:
    if not rule_source or rule_source.strip().lower() == "all":
        return True
    return rule_source.strip().lower() in log_source.lower()


def _matches_level(rule_level: Optional[str], log_level: str) -> bool:
    if not rule_level or rule_level.strip().lower() == "all":
        return True
    return rule_level.strip().lower() == log_level.strip().lower()


def _matches_event_id(rule_event_id: Any, log_event_id: Any) -> bool:
    if rule_event_id is None or str(rule_event_id).strip() == "":
        return True
    if log_event_id is None:
        return False
    return str(rule_event_id).strip() == str(log_event_id).strip()


def _matches_keyword(keyword_expr: Optional[str], haystack: str) -> bool:
    if not keyword_expr or not keyword_expr.strip():
        return True
    haystack_l = haystack.lower()
    terms = [t.strip().lower() for t in keyword_expr.split(",") if t.strip()]
    if not terms:
        return True
    return any(term in haystack_l for term in terms)


def _rule_matches_log(rule: Dict[str, Any], source: str, level: str, event_id: Any, haystack: str) -> bool:
    return (
        _matches_source(rule.get("match_source"), source)
        and _matches_level(rule.get("match_level"), level)
        and _matches_event_id(rule.get("match_event_id"), event_id)
        and _matches_keyword(rule.get("keyword"), haystack)
    )


async def evaluate_correlation_rules(log: Any) -> Dict[str, Any]:
    """
    Evaluate an ingested log against enabled correlation rules using
    server-side sliding windows (immune to endpoint clock drift).
    """
    if (time.time() - _cache_loaded_at) > CACHE_TTL_SECONDS:
        await reload_rules_cache()

    if not _cached_rules:
        return {"triggered_rules": [], "suppress_generic_alert": False}

    agent_id = str(getattr(log, "agent_id", None) or "unknown")
    source = str(getattr(log, "source", None) or "")
    level = str(getattr(log, "level", None) or "")
    event_id = getattr(log, "event_id", None)
    message = str(getattr(log, "message", None) or "")
    log_name = str(getattr(log, "log_name", None) or "")
    haystack = f"{log_name} {message}"

    # Server ingestion epoch prevents multi-machine clock-skew misses
    now_epoch = time.time()
    iso_now = utc_iso()

    rules_col, alerts_col = get_rule_collections()
    triggered: List[str] = []
    suppress_generic = False

    for rule in _cached_rules:
        if not _rule_matches_log(rule, source, level, event_id, haystack):
            continue

        rule_id = rule["_id"]
        threshold = max(1, int(rule.get("threshold", 1)))
        window_seconds = max(1, int(rule.get("window_seconds", 60)))
        cooldown_seconds = max(0, int(rule.get("cooldown_seconds", 60)))
        group_key = agent_id if rule.get("group_by_agent", True) else "__global__"
        bucket_key = (rule_id, group_key)

        bucket = _event_windows[bucket_key]
        cutoff = now_epoch - window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        bucket.append(now_epoch)

        if len(bucket) < threshold:
            continue

        last_fired = _last_triggered.get(bucket_key, 0.0)
        if cooldown_seconds > 0 and (now_epoch - last_fired) < cooldown_seconds:
            continue

        matched_count = len(bucket)
        bucket.clear()
        _last_triggered[bucket_key] = now_epoch

        severity = str(rule.get("severity", "High")).capitalize()
        rule_name = rule.get("name", "Correlation Rule")
        mitre_id = rule.get("mitre_id")
        mitre_tactic = rule.get("mitre_tactic")

        alert_doc = {
            "agent_id": agent_id,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "alert_type": "Correlation Alert",
            "severity": severity,
            "title": f"[Rule] {rule_name}",
            "message": (
                f"Matched {matched_count} event(s) in {window_seconds}s "
                f"(agent: {agent_id}). Latest: {message}"
            ),
            "source": source or "Correlation",
            "event_id": event_id,
            "matched_count": matched_count,
            "window_seconds": window_seconds,
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "timestamp": iso_now,
            "last_seen": iso_now,
            "repeat_count": matched_count,
            "acknowledged": False,
            "status": "open",
            "assigned_to": None,
            "resolution_note": None,
            "triage_history": [],
        }

        inserted = await alerts_col.insert_one(alert_doc)
        alert_id = str(inserted.inserted_id)

        try:
            await rules_col.update_one(
                {"_id": ObjectId(rule_id)},
                {"$inc": {"trigger_count": 1}, "$set": {"last_triggered": iso_now}},
            )
        except Exception as err:
            logger.warning(f"Failed to update rule stats for {rule_id}: {err}")

        ws_payload = dict(alert_doc)
        ws_payload.pop("_id", None)
        ws_payload["_id"] = alert_id
        try:
            await manager.broadcast({"event_type": "NEW_ALERT", "data": ws_payload})
        except Exception as ws_err:
            logger.warning(f"[Correlation WS Error] {ws_err}")

        # Non-blocking SMTP / Webhook dispatch with MITRE context
        try:
            schedule_alert_notification(ws_payload)
        except Exception as notify_err:
            logger.warning(f"[Correlation Notify Error] {notify_err}")

        triggered.append(rule_name)
        if threshold == 1 and severity in ("High", "Critical"):
            suppress_generic = True

    return {
        "triggered_rules": triggered,
        "suppress_generic_alert": suppress_generic,
    }