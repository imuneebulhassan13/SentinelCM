import asyncio
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.models.agent import get_agent_collection

GENESIS_HASH = "GENESIS"
_CHAIN_LOCK = asyncio.Lock()
_INDEX_ATTEMPTED = False


def get_audit_collection():
    agent_col = get_agent_collection()
    db = agent_col.database
    return db["audit_logs"]


def _as_str(value: Any) -> str:
    return "" if value is None else str(value)


def _compute_entry_hash(doc: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over all security-relevant audit fields."""
    payload = {
        "chain_seq": doc.get("chain_seq"),
        "prev_hash": doc.get("prev_hash"),
        "user": doc.get("user"),
        "action": doc.get("action"),
        "resource": doc.get("resource"),
        "details": doc.get("details"),
        "status": doc.get("status"),
        "ip_address": doc.get("ip_address"),
        "timestamp": doc.get("timestamp"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _ensure_chain_index(audit_col) -> None:
    global _INDEX_ATTEMPTED
    if _INDEX_ATTEMPTED:
        return
    _INDEX_ATTEMPTED = True
    try:
        # Sparse allows legacy unhashed documents without chain_seq to coexist safely
        await audit_col.create_index("chain_seq", unique=True, sparse=True)
    except Exception as exc:
        print(f"[Audit Index Warning] Could not create unique chain_seq index: {exc}")


async def record_audit_log(
    user: str,
    action: str,
    resource: str,
    details: str,
    status: str = "SUCCESS",
    ip_address: str = "127.0.0.1",
):
    """
    Centralized function to log security-sensitive admin/analyst actions
    as a tamper-evident SHA-256 hash chain.
    """
    audit_col = get_audit_collection()
    now_str = datetime.now(timezone.utc).isoformat()

    async with _CHAIN_LOCK:
        await _ensure_chain_index(audit_col)

        last_hashed = await audit_col.find_one(
            {
                "chain_seq": {"$exists": True, "$ne": None},
                "entry_hash": {"$exists": True, "$ne": None},
            },
            sort=[("chain_seq", -1)],
            projection={"chain_seq": 1, "entry_hash": 1},
        )

        if last_hashed:
            chain_seq = int(last_hashed["chain_seq"]) + 1
            prev_hash = _as_str(last_hashed["entry_hash"])
        else:
            chain_seq = 1
            prev_hash = GENESIS_HASH

        doc: Dict[str, Any] = {
            "user": _as_str(user),
            "action": _as_str(action),  # e.g., 'FIM_RESTORE', 'ALERT_TRIAGE', 'USER_LOGIN'
            "resource": _as_str(resource),  # e.g., 'hosts', 'alert_64a...'
            "details": _as_str(details),
            "status": _as_str(status),  # 'SUCCESS' or 'FAILED'
            "ip_address": _as_str(ip_address),
            "timestamp": now_str,
            "chain_seq": chain_seq,
            "prev_hash": prev_hash,
        }
        doc["entry_hash"] = _compute_entry_hash(doc)

        res = await audit_col.insert_one(doc)
        doc["_id"] = str(res.inserted_id)
        return doc


async def get_all_audit_logs(limit: int = 100):
    audit_col = get_audit_collection()
    safe_limit = max(1, min(int(limit), 500))
    cursor = audit_col.find({}).sort([("timestamp", -1), ("_id", -1)]).limit(safe_limit)
    logs = await cursor.to_list(length=safe_limit)

    for log in logs:
        log["_id"] = str(log["_id"])

    return logs


def _tampered_response(
    checked_count: int,
    legacy_unhashed_count: int,
    total_count: int,
    head_seq: Optional[int],
    head_hash: Optional[str],
    broken_at_id: str,
    broken_at_seq: Any,
    reason_code: str,
    reason: str,
) -> Dict[str, Any]:
    return {
        "valid": False,
        "status": "TAMPERED",
        "checked_count": checked_count,
        "legacy_unhashed_count": legacy_unhashed_count,
        "total_count": total_count,
        "head_seq": head_seq,
        "head_hash": head_hash,
        "broken_at_id": broken_at_id,
        "broken_at_seq": broken_at_seq,
        "reason_code": reason_code,
        "reason": reason,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }


async def verify_audit_chain() -> Dict[str, Any]:
    """
    Walk audit_logs in insertion order (_id ascending) and verify sequence
    continuity, prev_hash linkage, and SHA-256 content hashes.
    """
    audit_col = get_audit_collection()
    cursor = audit_col.find({}).sort("_id", 1)

    chain_started = False
    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    checked_count = 0
    legacy_unhashed_count = 0
    total_count = 0
    head_seq: Optional[int] = None
    head_hash: Optional[str] = None

    async for doc in cursor:
        total_count += 1
        doc_id = str(doc.get("_id", ""))

        has_seq = "chain_seq" in doc and doc["chain_seq"] is not None
        has_prev = "prev_hash" in doc and doc["prev_hash"] is not None
        has_hash = "entry_hash" in doc and doc["entry_hash"] is not None

        if not (has_seq or has_prev or has_hash):
            if not chain_started:
                legacy_unhashed_count += 1
                continue
            return _tampered_response(
                checked_count=checked_count,
                legacy_unhashed_count=legacy_unhashed_count,
                total_count=total_count,
                head_seq=head_seq,
                head_hash=head_hash,
                broken_at_id=doc_id,
                broken_at_seq=None,
                reason_code="MISSING_HASH_FIELDS",
                reason="Unhashed entry found after hash chain started (possible injected or stripped record).",
            )

        if not (has_seq and has_prev and has_hash):
            return _tampered_response(
                checked_count=checked_count,
                legacy_unhashed_count=legacy_unhashed_count,
                total_count=total_count,
                head_seq=head_seq,
                head_hash=head_hash,
                broken_at_id=doc_id,
                broken_at_seq=doc.get("chain_seq"),
                reason_code="INCOMPLETE_HASH_FIELDS",
                reason="Audit entry is missing required chain fields (chain_seq, prev_hash, or entry_hash).",
            )

        chain_started = True
        seq_val = doc.get("chain_seq")
        if isinstance(seq_val, bool) or not isinstance(seq_val, int) or seq_val != expected_seq:
            return _tampered_response(
                checked_count=checked_count,
                legacy_unhashed_count=legacy_unhashed_count,
                total_count=total_count,
                head_seq=head_seq,
                head_hash=head_hash,
                broken_at_id=doc_id,
                broken_at_seq=seq_val,
                reason_code="SEQ_GAP_OR_ORDER",
                reason=f"Expected chain_seq {expected_seq}, found {seq_val!r} (possible deleted, inserted, or reordered entry).",
            )

        if doc.get("prev_hash") != expected_prev_hash:
            return _tampered_response(
                checked_count=checked_count,
                legacy_unhashed_count=legacy_unhashed_count,
                total_count=total_count,
                head_seq=head_seq,
                head_hash=head_hash,
                broken_at_id=doc_id,
                broken_at_seq=seq_val,
                reason_code="PREV_HASH_MISMATCH",
                reason=f"Previous hash mismatch at chain_seq {seq_val} (chain link broken).",
            )

        try:
            recomputed = _compute_entry_hash(doc)
        except (TypeError, ValueError):
            return _tampered_response(
                checked_count=checked_count,
                legacy_unhashed_count=legacy_unhashed_count,
                total_count=total_count,
                head_seq=head_seq,
                head_hash=head_hash,
                broken_at_id=doc_id,
                broken_at_seq=seq_val,
                reason_code="MALFORMED_HASHED_FIELD",
                reason=f"Entry at chain_seq {seq_val} contains non-canonical field types.",
            )

        if doc.get("entry_hash") != recomputed:
            return _tampered_response(
                checked_count=checked_count,
                legacy_unhashed_count=legacy_unhashed_count,
                total_count=total_count,
                head_seq=head_seq,
                head_hash=head_hash,
                broken_at_id=doc_id,
                broken_at_seq=seq_val,
                reason_code="HASH_MISMATCH",
                reason=f"SHA-256 content hash mismatch at chain_seq {seq_val} (record fields were modified).",
            )

        checked_count += 1
        head_seq = seq_val
        head_hash = doc["entry_hash"]
        expected_prev_hash = head_hash
        expected_seq += 1

    return {
        "valid": True,
        "status": "VERIFIED" if checked_count > 0 else "NO_CHAINED_LOGS",
        "checked_count": checked_count,
        "legacy_unhashed_count": legacy_unhashed_count,
        "total_count": total_count,
        "head_seq": head_seq,
        "head_hash": head_hash,
        "broken_at_id": None,
        "broken_at_seq": None,
        "reason_code": None,
        "reason": (
            "All hash-chained audit log entries passed SHA-256 integrity verification."
            if checked_count > 0
            else "No hash-chained audit entries recorded yet. Trigger an admin action to initialize the chain."
        ),
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }