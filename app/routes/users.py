from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import User
from app.schemas import UserOut, UpdateMeRequest, UpdateRoleRequest
from app.core.deps import get_current_user, require_verified, require_admin
from app.core.security import hash_pw

router = APIRouter(prefix="/users")


@router.get("/me", response_model=UserOut)
def get_my_profile(user: User = Depends(get_current_user)):
    return user


@router.patch("/me", response_model=UserOut)
def update_my_profile(
    body: UpdateMeRequest,
    current_user: User = Depends(require_verified),
    db: Session = Depends(get_db),
):
    if body.username:
        # make sure nobody else already has this username
        clash = db.query(User).filter(
            User.username == body.username,
            User.id != current_user.id
        ).first()
        if clash:
            raise HTTPException(status_code=409, detail="Username already taken")
        current_user.username = body.username

    if body.password:
        current_user.hashed_pw = hash_pw(body.password)

    db.commit()
    db.refresh(current_user)
    return current_user


# ---- admin-only endpoints ----

@router.get("", response_model=list[UserOut])
def list_all_users(
    skip: int = 0,
    limit: int = 50,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return db.query(User).offset(skip).limit(limit).all()


@router.patch("/{user_id}/role", response_model=UserOut)
def change_user_role(
    user_id: int,
    body: UpdateRoleRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if admin.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot change your own role")

    target = db.query(User).filter_by(id=user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    target.role = body.role
    db.commit()
    db.refresh(target)
    return target
