# -*- coding: utf-8 -*-
"""清理性能压测写入的脏数据。

压测用全 0 的 68 维向量调接口，这些记录的特征值全为 0，真实流量不可能出现。
按此特征精确识别并删除，不会误伤演示数据。

用法：
    python tests/cleanup_perf_rows.py --dry-run   # 先看会删多少
    python tests/cleanup_perf_rows.py             # 真删
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import delete, func, select  # noqa: E402

from src.api.db import SessionLocal  # noqa: E402
from src.api.models import Alert, FlowRecord  # noqa: E402
from src.common.contracts import FEATURE_ORDER  # noqa: E402
from src.api.table_sync import refresh_detection_stats  # noqa: E402

ZERO_JSON = "0.0"


def _is_all_zero(features: dict) -> bool:
    """特征字典是否全部为 0。"""
    if not features:
        return False
    try:
        return all(float(features.get(k, 1)) == 0.0 for k in FEATURE_ORDER)
    except (TypeError, ValueError):
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="清理压测脏数据")
    ap.add_argument("--dry-run", action="store_true", help="只统计不删除")
    args = ap.parse_args()

    db = SessionLocal()
    try:
        rows = db.execute(
            select(FlowRecord.id, FlowRecord.features)
        ).all()
        targets = [rid for rid, feat in rows if _is_all_zero(feat)]

        print(f"总记录 {len(rows)} 条，其中全 0 特征 {len(targets)} 条")
        if not targets:
            print("没有需要清理的记录")
            return 0

        if args.dry_run:
            print("--dry-run：未删除。去掉该参数即执行删除。")
            return 0

        # 先删关联告警（外键 ON DELETE SET NULL，但直接删更干净）
        a_deleted = db.execute(
            delete(Alert).where(Alert.flow_id.in_(targets))
        ).rowcount
        f_deleted = db.execute(
            delete(FlowRecord).where(FlowRecord.id.in_(targets))
        ).rowcount
        db.commit()

        print(f"已删除 flow_records {f_deleted} 条、alerts {a_deleted} 条")

        # 重算每日统计，避免 total_flows 虚高
        refresh_detection_stats(db)
        print("detection_stats 已重算")

        left = db.execute(select(func.count(FlowRecord.id))).scalar()
        print(f"剩余 flow_records {left} 条")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
