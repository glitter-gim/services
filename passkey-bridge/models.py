from sqlalchemy import Column, Integer, String, LargeBinary, Boolean, DateTime, ForeignKey, Index
from db import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False)

class PasskeyCredential(Base):
    __tablename__ = "passkey_credentials"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    credential_id = Column(String(1024), unique=True, nullable=False)
    public_key = Column(LargeBinary, nullable=False)
    sign_count = Column(Integer, default=0, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_used_at = Column(DateTime, nullable=True)

    __table_args__ = (Index("idx_passkey_credentials_user_id", "user_id"),)

class PasskeyState(Base):
    __tablename__ = "passkey_state"
    state = Column(String(128), primary_key=True)
    mode = Column(String(32), nullable=False)
    email = Column(String(255), nullable=True)
    challenge = Column(String(1024), nullable=False)
    expires_at = Column(DateTime, nullable=False)
