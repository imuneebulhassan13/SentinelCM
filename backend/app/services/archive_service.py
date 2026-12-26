import asyncio
import gzip
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from bson import ObjectId
from loguru import logger

from app.core.config import settings
from app.models.agent import get_agent_collection

_scheduler: Optional[AsyncIOScheduler] = None
_ARCHIVE_LOCK = asyncio.Lock()


def _get_archive_dir() -> Path:
    path = Path(settings.ARCHIVE_DIR).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _parse_utc(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    raw = str(value).strip().replace(" ", "T")
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _json_default(obj: Any) -> Any:
    if isinstance(obj, ObjectId):
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, bytes):
        return obj.hex()
    return str(obj)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


async def run_log_archive(
    retention_days: Optional[int] = None,
    delete_from_db: bool = True,
    max_records: int = 5000,
) -> Dict[str, Any]:
    days = settings.ARCHIVE_RETENTION_DAYS if retention_days is None else max(0, int(retention_days))
    if _ARCHIVE_LOCK.locked():
        return {
            "status": "already_running",
            "retention_days": days,
            "archived_count": 0,
            "deleted_count": 0,
            "filename": None,
        }

    async with _ARCHIVE_LOCK:
        now_utc = datetime.now(timezone.utc)
        cutoff_utc = now_utc - timedelta(days=days)

        db = get_agent_collection().database
        logs_col = db["logs"]

        matched_docs: List[Dict[str, Any]] = []
        matched_ids: List[Any] = []

        cursor = logs_col.find({}).sort("timestamp", 1)
        async for doc in cursor:
            ts = _parse_utc(doc.get("timestamp"))
            if ts is None:
                continue
            if days == 0 or ts < cutoff_utc:
                matched_ids.append(doc["_id"])
                matched_docs.append(doc)
                if len(matched_docs) >= max_records:
                    break

        if not matched_docs:
            return {
                "status": "no_logs_to_archive",
                "retention_days": days,
                "cutoff_utc": cutoff_utc.isoformat(),
                "archived_count": 0,
                "deleted_count": 0,
                "filename": None,
            }

        archive_dir = _get_archive_dir()
        stamp = now_utc.strftime("%Y%m%d_%H%M%S")
        filename = f"sentinelcm_logs_{stamp}_{len(matched_docs)}.json.gz"
        file_path = archive_dir / filename

        payload = {
            "metadata": {
                "schema_version": "1.0",
                "archived_at_utc": now_utc.isoformat(),
                "retention_days": days,
                "cutoff_utc": cutoff_utc.isoformat(),
                "record_count": len(matched_docs),
                "deleted_from_db": bool(delete_from_db),
            },
            "logs": matched_docs,
        }

        raw_bytes = json.dumps(payload, default=_json_default, ensure_ascii=False).encode("utf-8")
        with gzip.open(file_path, "wb", compresslevel=6) as gz:
            gz.write(raw_bytes)

        file_size = file_path.stat().st_size
        checksum = _sha256_file(file_path)

        deleted_count = 0
        if delete_from_db and matched_ids:
            del_res = await logs_col.delete_many({"_id": {"$in": matched_ids}})
            deleted_count = int(del_res.deleted_count)

        logger.info(
            f"[Archive] Saved {len(matched_docs)} logs -> {filename} "
            f"({len(raw_bytes)}B -> {file_size}B, deleted={deleted_count})"
        )

        return {
            "status": "archived",
            "filename": filename,
            "retention_days": days,
            "cutoff_utc": cutoff_utc.isoformat(),
            "archived_count": len(matched_docs),
            "deleted_count": deleted_count,
            "raw_bytes": len(raw_bytes),
            "compressed_bytes": file_size,
            "compression_ratio": round(file_size / max(1, len(raw_bytes)), 3),
            "sha256": checksum,
        }


def list_archives() -> List[Dict[str, Any]]:
    archive_dir = _get_archive_dir()
    items: List[Dict[str, Any]] = []
    for path in sorted(archive_dir.glob("*.json.gz"), key=lambda p: p.stat().st_mtime, reverse=True):
        stat = path.stat()
        items.append(
            {
                "filename": path.name,
                "size_bytes": stat.st_size,
                "modified_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                "sha256": _sha256_file(path),
            }
        )
    return items


def resolve_archive_path(filename: str) -> Optional[Path]:
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        return None
    if not filename.endswith(".json.gz"):
        return None
    archive_dir = _get_archive_dir()
    candidate = (archive_dir / filename).resolve()
    if candidate.parent != archive_dir or not candidate.is_file():
        return None
    return candidate


def start_archive_scheduler() -> None:
    global _scheduler
    if not settings.ARCHIVE_ENABLED:
        logger.info("[Archive] Scheduler disabled via ARCHIVE_ENABLED=false")
        return
    if _scheduler is not None and _scheduler.running:
        return

    _get_archive_dir()
    hours = max(1, int(settings.ARCHIVE_INTERVAL_HOURS))
    _scheduler = AsyncIOScheduler(timezone="UTC")
    _scheduler.add_job(
        run_log_archive,
        trigger=IntervalTrigger(hours=hours),
        id="sentinelcm_log_archive_job",
        replace_existing=True,
        coalesce=True,
        max_instances=1,
    )
    _scheduler.start()
    logger.info(
        f"[Archive] Scheduler started (every {hours}h, retention={settings.ARCHIVE_RETENTION_DAYS}d, dir={settings.ARCHIVE_DIR})"
    )


def stop_archive_scheduler() -> None:
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        _scheduler.shutdown(wait=False)
        logger.info("[Archive] Scheduler stopped")
    _scheduler = None


def get_scheduler_status() -> Dict[str, Any]:
    next_run = None
    running = bool(_scheduler and _scheduler.running)
    if running and _scheduler is not None:
        job = _scheduler.get_job("sentinelcm_log_archive_job")
        if job and job.next_run_time:
            next_run = job.next_run_time.isoformat()
    return {
        "enabled": settings.ARCHIVE_ENABLED,
        "running": running,
        "archive_dir": str(_get_archive_dir()),
        "retention_days": settings.ARCHIVE_RETENTION_DAYS,
        "interval_hours": settings.ARCHIVE_INTERVAL_HOURS,
        "next_run_utc": next_run,
    }