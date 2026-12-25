"""Database models: analyses + threat-intel indicators."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import (JSON, Column, DateTime, Float, ForeignKey, Integer,
                        String, Text, create_engine, Index)
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import settings

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
Base = declarative_base()


def _now():
    return datetime.now(timezone.utc)


class Analysis(Base):
    __tablename__ = "analyses"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    filename = Column(String(512))
    sha256 = Column(String(64), index=True)
    package = Column(String(512), index=True)
    app_name = Column(String(512))
    status = Column(String(20), default="queued")      # queued|running|done|failed
    stage = Column(Integer, default=0)                   # 1..9
    stage_name = Column(String(64), default="Queued")
    progress = Column(Float, default=0.0)                # 0..100
    stage_log = Column(JSON, default=list)               # [{stage, name, status, msg, t}]
    risk_score = Column(Float)
    severity = Column(String(16))
    result = Column(JSON)                                # full result blob
    error = Column(Text)
    created_at = Column(DateTime(timezone=True), default=_now)
    finished_at = Column(DateTime(timezone=True))


class Indicator(Base):
    """One row per (analysis, indicator). Indexed for millisecond matching."""
    __tablename__ = "indicators"
    id = Column(Integer, primary_key=True, autoincrement=True)
    analysis_id = Column(String(36), ForeignKey("analyses.id", ondelete="CASCADE"), index=True)
    type = Column(String(32))      # domain|ip|phone|upi|url|cert|code_fp|telegram_bot
    value = Column(String(1024))
    __table_args__ = (Index("ix_indicator_type_value", "type", "value"),)


def init_db():
    Base.metadata.create_all(engine)
