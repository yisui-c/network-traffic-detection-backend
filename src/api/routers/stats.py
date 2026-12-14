# -*- coding: utf-8 -*-
"""统计概览：大屏的数据源。"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.api.db import get_db
from src.api.models import Alert, FlowRecord
from src.api.schemas import FamilyCount, StatsOverview, TrendPoint

router = APIRouter(prefix="/stats", tags=["统计"])


@router.get("/overview", response_model=StatsOverview, summary="统计概览")
def overview(
    days: int = Query(default=7, ge=1, le=30, description="趋势统计的天数"),
    db: Session = Depends(get_db),
) -> StatsOverview:
    total = db.execute(select(func.count(FlowRecord.id))).scalar_one()
    attack = db.execute(
        select(func.count(FlowRecord.id)).where(FlowRecord.is_attack == 1)
    ).scalar_one()
    pending = db.execute(
        select(func.count(Alert.id)).where(Alert.status == "未处理")
    ).scalar_one()

    # 按族分布：同一个 family 下正常/攻击分开统计，前端要画堆叠柱
    family_rows = db.execute(
        select(FlowRecord.family, FlowRecord.is_attack, func.count(FlowRecord.id))
        .group_by(FlowRecord.family, FlowRecord.is_attack)
        .order_by(func.count(FlowRecord.id).desc())
    ).all()
    by_family = [
        FamilyCount(family=f, count=c, is_attack=bool(a)) for f, a, c in family_rows
    ]

    # 近 N 天趋势：先按天聚合，再补齐没有数据的日期，前端折线才连续
    since = date.today() - timedelta(days=days - 1)
    trend_rows = db.execute(
        select(
            func.date(FlowRecord.create_time),
            func.count(FlowRecord.id),
            func.sum(FlowRecord.is_attack),
        )
        .where(FlowRecord.create_time >= datetime.combine(since, datetime.min.time()))
        .group_by(func.date(FlowRecord.create_time))
    ).all()

    by_date = {
        (d if isinstance(d, date) else datetime.strptime(str(d), "%Y-%m-%d").date()): (
            int(t),
            int(a or 0),
        )
        for d, t, a in trend_rows
    }
    trend = [
        TrendPoint(
            date=(since + timedelta(days=i)).isoformat(),
            total=by_date.get(since + timedelta(days=i), (0, 0))[0],
            attack=by_date.get(since + timedelta(days=i), (0, 0))[1],
        )
        for i in range(days)
    ]

    return StatsOverview(
        total_flows=total,
        attack_flows=attack,
        benign_flows=total - attack,
        attack_rate=round(attack / total, 4) if total else 0.0,
        pending_alerts=pending,
        by_family=by_family,
        trend=trend,
    )
