# -*- coding: utf-8 -*-
"""把两处「旁路统计」接到数据库表。

- model_info：启动时登记当前模型版本与离线指标；
- detection_stats：按天维护检测总量/攻击数，启动时回填历史。

false_alarms 没有可靠真值来源，暂保持 0；要填必须有人工误报确认或测试集真值。
"""
from __future__ import annotations

import logging
from datetime import date

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from src.api.detector import detector
from src.api.models import DetectionStat, FlowRecord, ModelInfo

logger = logging.getLogger(__name__)


def sync_model_info(db: Session) -> None:
    """将当前 joblib 的版本/指标登记到 model_info；只保留一个 active 版本。"""
    try:
        meta = detector.meta()
        metrics = meta.get("metrics") or {}
        version = str(meta.get("stem") or "unknown")

        row = db.execute(
            select(ModelInfo).where(ModelInfo.version == version)
        ).scalar_one_or_none()
        if row is None:
            row = ModelInfo(
                name="LightGBM",
                version=version,
                path=f"models/{version}.joblib",
            )
            db.add(row)

        row.name = "LightGBM"
        row.accuracy = metrics.get("accuracy")
        row.f1_macro = metrics.get("macro_f1_common")
        row.path = f"models/{version}.joblib"
        row.is_active = 1

        db.execute(
            update(ModelInfo)
            .where(ModelInfo.version != version)
            .values(is_active=0)
        )
        db.commit()
    except Exception as exc:  # noqa: BLE001 - 登记失败不能拖垮服务启动
        db.rollback()
        logger.warning("model_info 同步失败: %s", exc)


def refresh_detection_stats(db: Session) -> None:
    """按 flow_records 的实际日期回填 detection_stats，可重复执行。"""
    try:
        rows = db.execute(
            select(
                func.date(FlowRecord.create_time).label("stat_date"),
                func.count(FlowRecord.id).label("total_flows"),
                func.sum(FlowRecord.is_attack).label("attack_flows"),
            )
            .group_by(func.date(FlowRecord.create_time))
            .order_by(func.date(FlowRecord.create_time))
        ).all()

        for stat_date, total, attack in rows:
            row = db.execute(
                select(DetectionStat).where(DetectionStat.stat_date == stat_date)
            ).scalar_one_or_none()
            if row is None:
                row = DetectionStat(stat_date=stat_date)
                db.add(row)
            row.total_flows = int(total or 0)
            row.attack_flows = int(attack or 0)
            # 没有可靠真值，先不伪造误报数
            row.false_alarms = row.false_alarms or 0

        db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.warning("detection_stats 回填失败: %s", exc)


def bump_detection_stats_bulk(db: Session, total: int, attack: int) -> None:
    """批量检测用：整批只累加一次，避免每行 SELECT+UPDATE+commit。

    与 bump_detection_stats 的区别只在于「提交次数」，语义完全一致：
    total_flows 累加 total，attack_flows 累加 attack。

    用增量 UPDATE 而不是读出来加再写回，避免并发下丢失更新。
    """
    if total <= 0:
        return
    try:
        today = date.today()
        row = db.execute(
            select(DetectionStat).where(DetectionStat.stat_date == today)
        ).scalar_one_or_none()

        if row is None:
            db.add(
                DetectionStat(
                    stat_date=today,
                    total_flows=int(total),
                    attack_flows=int(attack),
                    false_alarms=0,
                )
            )
            db.commit()
        else:
            db.execute(
                update(DetectionStat)
                .where(DetectionStat.stat_date == today)
                .values(
                    total_flows=DetectionStat.total_flows + int(total),
                    attack_flows=DetectionStat.attack_flows + int(attack),
                )
            )
            db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.warning("detection_stats 批量增量更新失败: %s", exc)


def bump_detection_stats(db: Session, is_attack: bool) -> None:
    """每检测一条，更新当天汇总。失败只记日志，不影响检测主流程。"""
    try:
        today = date.today()
        row = db.execute(
            select(DetectionStat).where(DetectionStat.stat_date == today)
        ).scalar_one_or_none()
        if row is None:
            row = DetectionStat(
                stat_date=today,
                total_flows=0,
                attack_flows=0,
                false_alarms=0,
            )
            db.add(row)

        row.total_flows = int(row.total_flows or 0) + 1
        if is_attack:
            row.attack_flows = int(row.attack_flows or 0) + 1
        db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.warning("detection_stats 增量更新失败: %s", exc)
