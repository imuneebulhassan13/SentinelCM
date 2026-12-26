from typing import Optional
from fastapi import Depends, HTTPException, status

from app.core.security import oauth2_scheme, verify_access_token
from app.models.user import get_user_collection


async def get_user_from_token(token: str) -> Optional[dict]:
    payload = verify_access_token(token)
    if payload is None:
        return None

    username = payload.get("sub")
    if not username:
        return None

    users = get_user_collection()
    user = await users.find_one({"username": username})
    if user is None or not user.get("is_active", True):
        return None

    return user


async def get_current_user(token: str = Depends(oauth2_scheme)):
    user = await get_user_from_token(token)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or inactive token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def require_admin(current_user=Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user