# -*- coding: utf-8 -*-
"""数据一致性测试：字典表必须与契约逐字节对齐。

需要 MySQL 容器在跑；连不上时跳过而不是失败，
免得队友没起数据库就整套测试飘红。

跑法：
    pytest tests/ -v
"""
from __future__ import annotations

import pytest
from sqlalchemy import inspect, select

from src.api.config import DATABASE_URL
from src.api.db import SessionLocal, engine
from src.api.models import (
    Alert,
    AttackType,
    DetectionStat,
    FlowRecord,
    ModelInfo,
    OperationLog,
    User,
)
from src.common.contracts import FAMILY, LABELS, RISK


def _db_ready() -> bool:
    try:
        with engine.connect():
            return True
    except Exception:  # noqa: BLE001
        return False


needs_db = pytest.mark.skipif(not _db_ready(), reason=f"数据库未启动: {DATABASE_URL}")


@needs_db
def test_orm_matches_table_structure() -> None:
    """ORM 定义的列必须与 init.sql 建出来的列完全一致。"""
    insp = inspect(engine)
    for model in (User, AttackType, FlowRecord, Alert, ModelInfo, DetectionStat, OperationLog):
        db_cols = {c["name"] for c in insp.get_columns(model.__tablename__)}
        orm_cols = {c.name for c in model.__table__.columns}
        assert db_cols == orm_cols, f"{model.__tablename__} 列不一致: {db_cols ^ orm_cols}"


@needs_db
def test_attack_types_match_contract_labels() -> None:
    """字典表的 raw_label 集合必须等于 LABELS 去掉 BENIGN，且族名/风险等级一致。"""
    db = SessionLocal()
    try:
        rows = db.execute(select(AttackType)).scalars().all()
        db_labels = {r.raw_label for r in rows}
        expected = set(LABELS) - {"BENIGN"}
        assert db_labels == expected, f"多出 {db_labels - expected}，缺少 {expected - db_labels}"

        for r in rows:
            assert r.family == FAMILY[r.raw_label], f"{r.raw_label} 的族名不匹配"
            assert r.severity == RISK[r.family], f"{r.raw_label} 的风险等级不匹配"
    finally:
        db.close()


@needs_db
def test_weird_label_survives_roundtrip() -> None:
    """Web Attack 三类标签里有 U+FFFD 替换字符，存取必须不变形。"""
    db = SessionLocal()
    try:
        weird = [x for x in LABELS if "\ufffd" in x]
        assert len(weird) == 3, "契约里应有 3 个含替换字符的 Web Attack 标签"
        for label in weird:
            row = db.execute(
                select(AttackType).where(AttackType.raw_label == label)
            ).scalar_one_or_none()
            assert row is not None, f"字典表查不到 {label!r}"
            assert row.raw_label == label
    finally:
        db.close()


@needs_db
def test_default_values_of_chinese_fields() -> None:
    """alerts.status 默认值 '未处理' 能正常写入（字符集不够宽时这里会炸）。"""
    db = SessionLocal()
    try:
        alert = Alert(attack_type="测试", severity="低")
        db.add(alert)
        db.flush()
        assert alert.status == "未处理"
        db.rollback()
    finally:
        db.close()
