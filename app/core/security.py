import bcrypt
import jwt
import uuid
import os
from datetime import datetime, timezone, timedelta

SECRET         = os.getenv("SECRET_KEY", "dev-secret-change-in-prod")
ACCESS_EXPIRE  = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 15))
REFRESH_EXPIRE = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", 7))


def hash_pw(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def verify_pw(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def create_access_token(user_id: int, role: str) -> str:
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_EXPIRE)
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "access",
        "exp": expires_at,
    }
    return jwt.encode(payload, SECRET, algorithm="HS256")


def create_refresh_token(user_id: int) -> tuple[str, str]:
    """
    Returns (signed_token, jti).
    Caller must store jti in Redis — that's what makes revocation possible.
    """
    jti        = str(uuid.uuid4())
    expires_at = datetime.now(timezone.utc) + timedelta(days=REFRESH_EXPIRE)
    payload = {
        "sub": str(user_id),
        "type": "refresh",
        "jti": jti,
        "exp": expires_at,
    }
    return jwt.encode(payload, SECRET, algorithm="HS256"), jti


def decode_token(token: str) -> dict:
    """Raises jwt.InvalidTokenError family on any failure — let callers decide HTTP status."""
    return jwt.decode(token, SECRET, algorithms=["HS256"])
