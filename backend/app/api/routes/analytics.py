from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_user
from app.models.agent import get_agent_collection

router = APIRouter(prefix="/analytics", tags=["Analytics"])


def get_log_collection():
    agent_col = get_agent_collection()
    return agent_col.database["logs"]


@router.get("/summary")
async def get_analytics_summary(user=Depends(get_current_user)):
    logs_col = get_log_collection()

    # 1. Log Severity Distribution
    severity_pipeline = [
        {"$group": {"_id": "$level", "count": {"$sum": 1}}}
    ]
    severity_res = await logs_col.aggregate(severity_pipeline).to_list(length=20)
    severity_data = [
        {"name": item["_id"] or "Unknown", "value": item["count"]}
        for item in severity_res
    ]

    # 2. Top Threat & Log Sources Breakdown
    source_pipeline = [
        {"$group": {"_id": "$source", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 5},
    ]
    source_res = await logs_col.aggregate(source_pipeline).to_list(length=5)
    source_data = [
        {"source": item["_id"] or "Unspecified", "events": item["count"]}
        for item in source_res
    ]

    # 3. Real Time-Series Event Volume (Last 24 Hours in six 4-hour buckets)
    now_utc = datetime.now(timezone.utc)
    window_end = now_utc.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    window_start = window_end - timedelta(hours=24)

    buckets = []
    for i in range(6):
        slot_start = window_start + timedelta(hours=i * 4)
        buckets.append(
            {
                "time": slot_start.strftime("%H:00"),
                "bucket_utc": slot_start.isoformat(),
                "volume": 0,
                "errors": 0,
                "warnings": 0,
            }
        )

    timeline_pipeline = [
        {
            "$project": {
                "level": 1,
                "parsed_ts": {
                    "$cond": [
                        {"$eq": [{"$type": "$timestamp"}, "date"]},
                        "$timestamp",
                        {
                            "$cond": [
                                {"$eq": [{"$type": "$timestamp"}, "string"]},
                                {
                                    "$convert": {
                                        "input": {
                                            "$replaceOne": {
                                                "input": "$timestamp",
                                                "find": " ",
                                                "replacement": "T",
                                            }
                                        },
                                        "to": "date",
                                        "onError": None,
                                        "onNull": None,
                                    }
                                },
                                None,
                            ]
                        },
                    ]
                },
            }
        },
        {"$match": {"parsed_ts": {"$gte": window_start, "$lt": window_end}}},
        {
            "$project": {
                "level": {"$toLower": {"$ifNull": ["$level", "information"]}},
                "slot": {
                    "$floor": {
                        "$divide": [
                            {"$subtract": ["$parsed_ts", window_start]},
                            4 * 3600 * 1000,
                        ]
                    }
                },
            }
        },
        {
            "$group": {
                "_id": "$slot",
                "volume": {"$sum": 1},
                "errors": {
                    "$sum": {
                        "$cond": [{"$in": ["$level", ["error", "critical", "high"]]}, 1, 0]
                    }
                },
                "warnings": {
                    "$sum": {"$cond": [{"$eq": ["$level", "warning"]}, 1, 0]}
                },
            }
        },
    ]

    timeline_res = await logs_col.aggregate(timeline_pipeline).to_list(length=10)
    for row in timeline_res:
        raw_slot = row.get("_id")
        if raw_slot is None:
            continue
        idx = int(raw_slot)
        if 0 <= idx < 6:
            buckets[idx]["volume"] = row.get("volume", 0)
            buckets[idx]["errors"] = row.get("errors", 0)
            buckets[idx]["warnings"] = row.get("warnings", 0)

    total_logs = await logs_col.count_documents({})

    return {
        "total_logs": total_logs,
        "severity_distribution": severity_data,
        "top_sources": source_data,
        "timeline_volume": buckets,
    }
