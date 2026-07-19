import enum
from sqlalchemy import Column, String, Integer, DateTime, Boolean, Enum
from datetime import datetime, timezone
from app.database import Base


class Role(str, enum.Enum):
    user = "user"
    admin = "admin"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, nullable=False, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    hashed_pw = Column(String, nullable=False)
    role = Column(Enum(Role), default=Role.user, nullable=False)
    is_verified = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
