from datetime import datetime, timezone
from typing import Optional

from app.core.security import (
    create_access_token,
    hash_password,
    verify_password,
)
from app.models.user import get_user_collection
from app.schemas.user import AdminCreateUser, AdminUpdateUser, UserRegister


def _serialize_user(doc: dict) -> dict:
    def _iso(val):
        if isinstance(val, datetime):
            dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
            return dt.isoformat()
        return val

    return {
        "id": str(doc["_id"]),
        "username": doc["username"],
        "email": doc["email"],
        "role": doc.get("role", "analyst"),
        "is_active": bool(doc.get("is_active", True)),
        "created_at": _iso(doc.get("created_at")),
        "last_login": _iso(doc.get("last_login")),
    }


async def register_user(user: UserRegister):
    users = get_user_collection()
    existing = await users.find_one(
        {"$or": [{"username": user.username}, {"email": user.email}]}
    )
    if existing:
        return None

    document = {
        "username": user.username,
        "email": user.email,
        "password": hash_password(user.password),
        "role": "analyst",  # Always lowest privilege on self-registration
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
        "last_login": None,
    }
    await users.insert_one(document)
    return {
        "username": document["username"],
        "email": document["email"],
        "role": document["role"],
    }


async def admin_create_user(payload: AdminCreateUser) -> Optional[dict]:
    users = get_user_collection()
    existing = await users.find_one(
        {"$or": [{"username": payload.username}, {"email": payload.email}]}
    )
    if existing:
        return None

    document = {
        "username": payload.username.strip(),
        "email": str(payload.email).strip().lower(),
        "password": hash_password(payload.password),
        "role": payload.role,
        "is_active": bool(payload.is_active),
        "created_at": datetime.now(timezone.utc),
        "last_login": None,
    }
    res = await users.insert_one(document)
    document["_id"] = res.inserted_id
    return _serialize_user(document)


async def list_all_users() -> list[dict]:
    users = get_user_collection()
    docs = await users.find({}, {"password": 0}).sort("created_at", -1).to_list(length=500)
    return [_serialize_user(d) for d in docs]


async def admin_update_user(username: str, payload: AdminUpdateUser) -> Optional[dict]:
    users = get_user_collection()
    existing = await users.find_one({"username": username})
    if not existing:
        return None

    updates = {}
    if payload.role is not None:
        updates["role"] = payload.role
    if payload.is_active is not None:
        updates["is_active"] = bool(payload.is_active)
    if payload.password:
        updates["password"] = hash_password(payload.password)

    if updates:
        await users.update_one({"_id": existing["_id"]}, {"$set": updates})
        existing.update(updates)

    return _serialize_user(existing)


async def admin_delete_user(username: str) -> bool:
    users = get_user_collection()
    res = await users.delete_one({"username": username})
    return res.deleted_count > 0


async def login_user(username: str, password: str):
    users = get_user_collection()
    db_user = await users.find_one({"username": username})
    if not db_user:
        return None
    if not db_user.get("is_active", True):
        return None
    if not verify_password(password, db_user["password"]):
        return None

    await users.update_one(
        {"_id": db_user["_id"]},
        {"$set": {"last_login": datetime.now(timezone.utc)}},
    )

    token = create_access_token(
        {"sub": db_user["username"], "role": db_user["role"]}
    )
    return {"access_token": token, "token_type": "bearer"}