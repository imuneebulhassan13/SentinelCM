from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from passlib.exc import UnknownHashError

from app.core.config import settings

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
)

ALLOWED_JWT_ALGORITHMS = {"HS256", "HS384", "HS512"}


def _get_jwt_algorithm() -> str:
    alg = str(settings.JWT_ALGORITHM or "").upper()
    if alg not in ALLOWED_JWT_ALGORITHMS:
        raise ValueError(f"Unsupported or insecure JWT algorithm: {alg}")
    return alg


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    if not password or not hashed:
        return False
    try:
        return pwd_context.verify(password, hashed)
    except (UnknownHashError, ValueError, TypeError):
        return False


def create_access_token(data: dict) -> str:
    payload = data.copy()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload.update(
        {
            "iat": int(now.timestamp()),
            "exp": int(expire.timestamp()),
            "type": "access",
        }
    )

    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=_get_jwt_algorithm(),
    )


def verify_access_token(token: str) -> Optional[dict]:
    if not token:
        return None
    try:
        alg = _get_jwt_algorithm()
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[alg],
        )
    except (JWTError, ValueError):
        return None

    if payload.get("type") != "access":
        return None
    if not payload.get("sub") or payload.get("exp") is None:
        return None

    return payload