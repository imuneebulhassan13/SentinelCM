from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from app.core.config import settings
from app.models.agent import get_agent_collection

SEVERITY_WEIGHTS = {
    "critical": 30.0,
    "high": 20.0,
    "medium": 8.0,
    "low": 2.0,
}

MAX_ALERT_POINTS = 75.0
FIM_DRIFT_WEIGHT = 20.0
MAX_FIM_DRIFT_POINTS = 40.0
MULTI_STAGE_BONUS = 10.0
MAX_RECENT_FOR_SCORING = 200  # Even at 0.25 decay & Low(2.0), 200 docs exceed MAX_ALERT_POINTS (75)
CLOSED_ALERT_STATUSES = ["resolved", "false_positive"]


def _build_open_alert_match(extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    query: Dict[str, Any] = {
        "acknowledged": {"$ne": True},
        "status": {"$nin": CLOSED_ALERT_STATUSES},
    }
    if extra:
        query.update(extra)
    return query


def _parse_utc_datetime(val: Any) -> Optional[datetime]:
    if not val:
        return None
    if isinstance(val, datetime):
        return val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
    if isinstance(val, str):
        raw = val.strip().replace(" ", "T")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def _normalize_severity(doc: Dict[str, Any]) -> str:
    raw = str(doc.get("severity") or doc.get("level") or "low").strip().lower()
    if raw == "critical":
        return "critical"
    if raw in ("high", "error"):
        return "high"
    if raw in ("medium", "warning"):
        return "medium"
    return "low"


def score_to_risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 20:
        return "Medium"
    return "Low"


def _decay_factor(ts_val: Any, now: datetime, window_hours: int) -> float:
    dt = _parse_utc_datetime(ts_val)
    if dt is None:
        return 1.0
    age_hours = max(0.0, (now - dt).total_seconds() / 3600.0)
    if age_hours <= window_hours:
        return 1.0
    if age_hours <= 168.0:  # 7 days
        return 0.5
    return 0.25


def _empty_profile() -> Dict[str, Any]:
    return {
        "threat_score": 0,
        "risk_level": "Low",
        "score_breakdown": {
            "alert_points": 0,
            "fim_drift_points": 0,
            "multi_stage_bonus": 0,
            "open_alerts": 0,
            "critical_open": 0,
            "high_open": 0,
            "medium_open": 0,
            "low_open": 0,
            "active_fim_drifts": 0,
            "mitre_techniques": [],
            "window_hours": max(1, int(settings.THREAT_SCORE_WINDOW_HOURS)),
        },
    }


async def compute_fleet_threat_scores(agent_ids: Optional[List[str]] = None) -> Dict[str, Any]:
    """Compute exact fleet counts via MongoDB aggregation and newest-first per-agent risk scores."""
    db = get_agent_collection().database
    alerts_col = db["alerts"]
    fim_col = db["fim_baselines"]

    now = datetime.now(timezone.utc)
    window_hours = max(1, int(settings.THREAT_SCORE_WINDOW_HOURS))

    if agent_ids is not None and len(agent_ids) == 0:
        return {
            "profiles": {},
            "fleet": {
                "average_threat_score": 0,
                "max_threat_score": 0,
                "fleet_risk_level": "Low",
                "open_alerts": 0,
                "critical_open_alerts": 0,
                "high_open_alerts": 0,
                "active_fim_drifts": 0,
                "window_hours": window_hours,
            },
        }

    alert_match = _build_open_alert_match(
        {"agent_id": {"$in": agent_ids}} if agent_ids is not None else None
    )
    fim_query: Dict[str, Any] = {
        "$or": [{"drift": True}, {"status": "Drift Detected"}]
    }
    if agent_ids is not None:
        fim_query["agent_id"] = {"$in": agent_ids}

    # Exact counts & MITRE sets with zero truncation cap (safe for mixed timestamp formats)
    pipeline: List[Dict[str, Any]] = [
        {"$match": alert_match},
        {
            "$group": {
                "_id": {
                    "agent_id": {"$ifNull": ["$agent_id", "unknown"]},
                    "severity": "$severity",
                    "level": "$level",
                    "mitre_id": "$mitre_id",
                },
                "count": {"$sum": 1},
            }
        },
    ]
    grouped_rows = await alerts_col.aggregate(pipeline).to_list(length=None)

    stats_by_agent: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "open_alerts": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "mitre_set": set(),
        }
    )
    total_open = 0
    total_critical = 0
    total_high = 0

    for row in grouped_rows:
        key = row.get("_id") or {}
        aid = str(key.get("agent_id") or "unknown")
        cnt = int(row.get("count") or 0)
        sev = _normalize_severity(key)

        st = stats_by_agent[aid]
        st["open_alerts"] += cnt
        st[sev] += cnt

        total_open += cnt
        if sev == "critical":
            total_critical += cnt
        elif sev == "high":
            total_high += cnt

        mitre_id = str(key.get("mitre_id") or "").strip().upper()
        if mitre_id:
            st["mitre_set"].add(mitre_id)

    drifted_files = await fim_col.find(
        fim_query,
        {"agent_id": 1, "file_path": 1, "drift": 1, "status": 1},
    ).to_list(length=5000)

    drifts_by_agent: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for doc in drifted_files:
        aid = str(doc.get("agent_id") or "unknown")
        drifts_by_agent[aid].append(doc)

    target_ids: Set[str] = set(agent_ids or [])
    if agent_ids is None:
        target_ids.update(stats_by_agent.keys())
        target_ids.update(drifts_by_agent.keys())

    profiles: Dict[str, Dict[str, Any]] = {}
    for aid in target_ids:
        st = stats_by_agent.get(aid)
        drift_count = len(drifts_by_agent.get(aid, []))
        open_count = st["open_alerts"] if st else 0

        if open_count == 0 and drift_count == 0:
            profiles[aid] = _empty_profile()
            continue

        raw_alert_pts = 0.0
        if open_count > 0:
            if aid == "unknown":
                recent_filter = _build_open_alert_match(
                    {"$or": [{"agent_id": None}, {"agent_id": ""}, {"agent_id": "unknown"}]}
                )
            else:
                recent_filter = _build_open_alert_match({"agent_id": aid})

            # Sort by monotonic ObjectId so newest alerts always score first regardless of timestamp type
            recent_docs = (
                await alerts_col.find(
                    recent_filter,
                    {"severity": 1, "level": 1, "timestamp": 1},
                )
                .sort("_id", -1)
                .to_list(length=MAX_RECENT_FOR_SCORING)
            )
            for doc in recent_docs:
                sev = _normalize_severity(doc)
                decay = _decay_factor(doc.get("timestamp"), now, window_hours)
                raw_alert_pts += SEVERITY_WEIGHTS[sev] * decay
                if raw_alert_pts >= MAX_ALERT_POINTS:
                    break

        alert_points = min(MAX_ALERT_POINTS, raw_alert_pts)
        fim_drift_points = min(MAX_FIM_DRIFT_POINTS, drift_count * FIM_DRIFT_WEIGHT)
        mitre_set: Set[str] = st["mitre_set"] if st else set()
        multi_stage_bonus = MULTI_STAGE_BONUS if len(mitre_set) >= 2 else 0.0
        total_score = int(min(100, round(alert_points + fim_drift_points + multi_stage_bonus)))

        profiles[aid] = {
            "threat_score": total_score,
            "risk_level": score_to_risk_level(total_score),
            "score_breakdown": {
                "alert_points": int(round(alert_points)),
                "fim_drift_points": int(round(fim_drift_points)),
                "multi_stage_bonus": int(round(multi_stage_bonus)),
                "open_alerts": open_count,
                "critical_open": st["critical"] if st else 0,
                "high_open": st["high"] if st else 0,
                "medium_open": st["medium"] if st else 0,
                "low_open": st["low"] if st else 0,
                "active_fim_drifts": drift_count,
                "mitre_techniques": sorted(mitre_set),
                "window_hours": window_hours,
            },
        }

    scores_list = [p["threat_score"] for p in profiles.values()]
    avg_score = int(round(sum(scores_list) / len(scores_list))) if scores_list else 0
    max_score = max(scores_list) if scores_list else 0

    return {
        "profiles": profiles,
        "fleet": {
            "average_threat_score": avg_score,
            "max_threat_score": max_score,
            "fleet_risk_level": score_to_risk_level(max_score),
            "open_alerts": total_open,
            "critical_open_alerts": total_critical,
            "high_open_alerts": total_high,
            "active_fim_drifts": len(drifted_files),
            "window_hours": window_hours,
        },
    }


async def compute_agent_threat_profile(agent_id: str) -> Dict[str, Any]:
    result = await compute_fleet_threat_scores([agent_id])
    return result["profiles"].get(agent_id, _empty_profile())