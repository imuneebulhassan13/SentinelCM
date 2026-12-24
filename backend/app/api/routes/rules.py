from typing import Literal, Optional

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.dependencies import get_current_user, require_admin
from app.services.audit_service import record_audit_log
from app.services.correlation_service import (
    clear_rule_state,
    get_engine_stats,
    get_rule_collections,
    reload_rules_cache,
    serialize_rule,
    utc_iso,
)

router = APIRouter(prefix="/rules", tags=["Correlation Rules"])

SeverityLevel = Literal["Low", "Medium", "High", "Critical"]


class RuleCreateSchema(BaseModel):
    name: str = Field(..., min_length=3, max_length=120)
    description: Optional[str] = Field(default="", max_length=400)
    enabled: bool = True
    severity: SeverityLevel = "High"
    match_source: Optional[str] = None
    match_level: Optional[str] = None
    match_event_id: Optional[int] = None
    keyword: Optional[str] = None
    threshold: int = Field(default=3, ge=1, le=1000)
    window_seconds: int = Field(default=60, ge=1, le=86400)
    cooldown_seconds: int = Field(default=60, ge=0, le=86400)
    group_by_agent: bool = True
    mitre_id: Optional[str] = Field(default=None, max_length=20)
    mitre_tactic: Optional[str] = Field(default=None, max_length=60)


class RuleUpdateSchema(BaseModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=120)
    description: Optional[str] = Field(default=None, max_length=400)
    enabled: Optional[bool] = None
    severity: Optional[SeverityLevel] = None
    match_source: Optional[str] = None
    match_level: Optional[str] = None
    match_event_id: Optional[int] = None
    keyword: Optional[str] = None
    threshold: Optional[int] = Field(default=None, ge=1, le=1000)
    window_seconds: Optional[int] = Field(default=None, ge=1, le=86400)
    cooldown_seconds: Optional[int] = Field(default=None, ge=0, le=86400)
    group_by_agent: Optional[bool] = None
    mitre_id: Optional[str] = Field(default=None, max_length=20)
    mitre_tactic: Optional[str] = Field(default=None, max_length=60)


def _parse_object_id(rule_id: str) -> ObjectId:
    try:
        return ObjectId(rule_id)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid rule ID format.")


def _normalize_optional_str(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def _has_match_condition(rule_data: dict) -> bool:
    return any(
        [
            _normalize_optional_str(rule_data.get("match_source")),
            _normalize_optional_str(rule_data.get("match_level")),
            rule_data.get("match_event_id") is not None,
            _normalize_optional_str(rule_data.get("keyword")),
        ]
    )


@router.get("/")
@router.get("")
async def list_rules(user=Depends(get_current_user)):
    rules_col, _ = get_rule_collections()
    docs = await rules_col.find({}).sort("created_at", -1).to_list(length=500)
    return {
        "rules": [serialize_rule(d) for d in docs],
        "engine": get_engine_stats(),
    }


@router.get("/{rule_id}")
async def get_rule(rule_id: str, user=Depends(get_current_user)):
    rules_col, _ = get_rule_collections()
    doc = await rules_col.find_one({"_id": _parse_object_id(rule_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Correlation rule not found.")
    return serialize_rule(doc)


@router.post("/", status_code=status.HTTP_201_CREATED)
@router.post("", status_code=status.HTTP_201_CREATED)
async def create_rule(payload: RuleCreateSchema, admin=Depends(require_admin)):
    data = payload.model_dump()
    for field in ("match_source", "match_level", "keyword", "mitre_id", "mitre_tactic"):
        data[field] = _normalize_optional_str(data.get(field))
    data["name"] = data["name"].strip()
    data["description"] = (data.get("description") or "").strip()

    if not _has_match_condition(data):
        raise HTTPException(
            status_code=400,
            detail="Provide at least one match condition (source, level, event_id, or keyword).",
        )

    now_iso = utc_iso()
    data.update(
        {
            "is_builtin": False,
            "trigger_count": 0,
            "last_triggered": None,
            "created_at": now_iso,
            "updated_at": now_iso,
        }
    )

    rules_col, _ = get_rule_collections()
    res = await rules_col.insert_one(data)
    rule_id = str(res.inserted_id)
    data["_id"] = rule_id

    await reload_rules_cache()

    try:
        await record_audit_log(
            user=admin.get("username", "admin"),
            action="RULE_CREATE",
            resource=rule_id,
            details=f"Created correlation rule: {data['name']}",
        )
    except Exception as audit_err:
        print(f"[Audit Log Error]: {audit_err}")

    return serialize_rule(data)


@router.patch("/{rule_id}")
async def update_rule(
    rule_id: str,
    payload: RuleUpdateSchema,
    admin=Depends(require_admin),
):
    oid = _parse_object_id(rule_id)
    rules_col, _ = get_rule_collections()
    existing = await rules_col.find_one({"_id": oid})
    if not existing:
        raise HTTPException(status_code=404, detail="Correlation rule not found.")

    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return serialize_rule(existing)

    for field in ("match_source", "match_level", "keyword", "mitre_id", "mitre_tactic"):
        if field in updates:
            updates[field] = _normalize_optional_str(updates[field])
    if "name" in updates and updates["name"] is not None:
        updates["name"] = updates["name"].strip()
    if "description" in updates and updates["description"] is not None:
        updates["description"] = updates["description"].strip()

    merged = {**existing, **updates}
    if not _has_match_condition(merged):
        raise HTTPException(
            status_code=400,
            detail="Rule must keep at least one match condition (source, level, event_id, or keyword).",
        )

    updates["updated_at"] = utc_iso()
    await rules_col.update_one({"_id": oid}, {"$set": updates})
    updated_doc = await rules_col.find_one({"_id": oid})

    clear_rule_state(rule_id)
    await reload_rules_cache()

    try:
        await record_audit_log(
            user=admin.get("username", "admin"),
            action="RULE_UPDATE",
            resource=rule_id,
            details=f"Updated correlation rule: {updated_doc.get('name', rule_id)}",
        )
    except Exception as audit_err:
        print(f"[Audit Log Error]: {audit_err}")

    return serialize_rule(updated_doc)


@router.patch("/{rule_id}/toggle")
async def toggle_rule(rule_id: str, admin=Depends(require_admin)):
    oid = _parse_object_id(rule_id)
    rules_col, _ = get_rule_collections()
    existing = await rules_col.find_one({"_id": oid})
    if not existing:
        raise HTTPException(status_code=404, detail="Correlation rule not found.")

    new_state = not bool(existing.get("enabled", True))
    await rules_col.update_one(
        {"_id": oid},
        {"$set": {"enabled": new_state, "updated_at": utc_iso()}},
    )
    updated_doc = await rules_col.find_one({"_id": oid})

    clear_rule_state(rule_id)
    await reload_rules_cache()

    try:
        await record_audit_log(
            user=admin.get("username", "admin"),
            action="RULE_TOGGLE",
            resource=rule_id,
            details=f"Set rule '{existing.get('name', rule_id)}' enabled={new_state}",
        )
    except Exception as audit_err:
        print(f"[Audit Log Error]: {audit_err}")

    return serialize_rule(updated_doc)


@router.delete("/{rule_id}")
async def delete_rule(rule_id: str, admin=Depends(require_admin)):
    oid = _parse_object_id(rule_id)
    rules_col, _ = get_rule_collections()
    existing = await rules_col.find_one({"_id": oid})
    if not existing:
        raise HTTPException(status_code=404, detail="Correlation rule not found.")

    await rules_col.delete_one({"_id": oid})
    clear_rule_state(rule_id)
    await reload_rules_cache()

    try:
        await record_audit_log(
            user=admin.get("username", "admin"),
            action="RULE_DELETE",
            resource=rule_id,
            details=f"Deleted correlation rule: {existing.get('name', rule_id)}",
        )
    except Exception as audit_err:
        print(f"[Audit Log Error]: {audit_err}")

    return {"message": "Correlation rule deleted.", "id": rule_id}