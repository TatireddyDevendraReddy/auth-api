import jwt
import secrets
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from app.database import get_db, cache
from app.models import User
from app.schemas import RegisterRequest, LoginRequest, TokenResponse, RefreshRequest
from app.core.security import (
    hash_pw, verify_pw,
    create_access_token, create_refresh_token,
    decode_token, REFRESH_EXPIRE
)

router = APIRouter(prefix="/auth")

REFRESH_TTL = REFRESH_EXPIRE * 86400
VERIFY_TTL  = 86400  # 24h

# precomputed so login always runs verify_pw regardless of whether the user exists
# — prevents timing attacks that reveal valid email addresses
_DUMMY_HASH = hash_pw("__dummy_constant__")


@router.post("/register", status_code=201)
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    user = User(
        email=body.email,
        username=body.username,
        hashed_pw=hash_pw(body.password),
    )
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email or username already taken")

    verify_token = secrets.token_urlsafe(32)
    cache.setex(f"verify:{verify_token}", VERIFY_TTL, str(user.id))

    return {
        "message": "Registered. Verify your email to unlock all features.",
        "verify_token": verify_token,  # email this in production
    }


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter_by(email=body.email).first()

    # always call verify_pw — skipping it when user is None leaks timing info
    check = user.hashed_pw if user else _DUMMY_HASH
    if not user or not verify_pw(body.password, check):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    access = create_access_token(user.id, user.role)
    refresh, jti = create_refresh_token(user.id)
    cache.setex(f"rt:{jti}", REFRESH_TTL, str(user.id))

    return {"access_token": access, "refresh_token": refresh}


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, db: Session = Depends(get_db)):
    try:
        payload = decode_token(body.refresh_token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Wrong token type")

    jti     = payload.get("jti")
    user_id = payload.get("sub")

    if not cache.get(f"rt:{jti}"):
        raise HTTPException(status_code=401, detail="Refresh token revoked or expired")

    user = db.query(User).filter_by(id=int(user_id)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    # rotate — delete old before issuing new
    cache.delete(f"rt:{jti}")

    access = create_access_token(user.id, user.role)
    new_refresh, new_jti = create_refresh_token(user.id)
    cache.setex(f"rt:{new_jti}", REFRESH_TTL, str(user.id))

    return {"access_token": access, "refresh_token": new_refresh}


@router.post("/logout", status_code=204)
def logout(body: RefreshRequest):
    try:
        payload = decode_token(body.refresh_token)
        jti = payload.get("jti")
        if jti:
            cache.delete(f"rt:{jti}")
    except jwt.InvalidTokenError:
        pass  # token already invalid — nothing to revoke
    return None


@router.get("/verify-email")
def verify_email(token: str, db: Session = Depends(get_db)):
    user_id = cache.get(f"verify:{token}")
    if not user_id:
        raise HTTPException(status_code=400, detail="Invalid or expired link")

    user = db.query(User).filter_by(id=int(user_id)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.is_verified = True
    db.commit()
    cache.delete(f"verify:{token}")

    return {"message": "Email verified"}
