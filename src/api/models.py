# -*- coding: utf-8 -*-
"""6 张表的 ORM 映射，对应 deploy/init.sql。

字段与 init.sql 一一对应，改表结构必须两边同步改，
否则上线时会出现「列不存在」这类运行期错误。
"""
from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    SmallInteger,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.api.db import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="analyst")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )


class AttackType(Base):
    """攻击类型字典。raw_label 与 contracts.LABELS 逐字节一致，用于反查。"""

    __tablename__ = "attack_types"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    raw_label: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    family: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)


class FlowRecord(Base):
    """一条流量的检测记录。features 存 68 维原始入模值。"""

    __tablename__ = "flow_records"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    features: Mapped[dict] = mapped_column(JSON, nullable=False)
    predict_label: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    family: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[float] = mapped_column(Numeric(6, 5), nullable=False)
    is_attack: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0, index=True)
    create_time: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), index=True
    )

    alerts: Mapped[list["Alert"]] = relationship(back_populates="flow")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    flow_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("flow_records.id", ondelete="SET NULL"), nullable=True
    )
    attack_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="未处理", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), index=True
    )
    handle_time: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    flow: Mapped[FlowRecord | None] = relationship(back_populates="alerts")


class ModelInfo(Base):
    __tablename__ = "model_info"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    accuracy: Mapped[float | None] = mapped_column(Numeric(6, 5), nullable=True)
    f1_macro: Mapped[float | None] = mapped_column(Numeric(6, 5), nullable=True)
    path: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    create_time: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )


class DetectionStat(Base):
    __tablename__ = "detection_stats"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    stat_date: Mapped[date] = mapped_column(Date, unique=True, nullable=False)
    total_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    attack_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_alarms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class OperationLog(Base):
    """操作日志：记录登录、告警处置等写操作，满足 F6「操作日志」要求。"""

    __tablename__ = "operation_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True, index=True, comment="为空表示系统自动操作"
    )
    username: Mapped[str] = mapped_column(
        String(64), nullable=False, default="anonymous", index=True
    )
    action: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True, comment="login/logout/register/handle_alert/..."
    )
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[str | None] = mapped_column(String(255), nullable=True)
    create_time: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), index=True
    )
