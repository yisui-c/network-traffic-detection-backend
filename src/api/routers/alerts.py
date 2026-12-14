# -*- coding: utf-8 -*-
"""告警查询与处置。"""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.api.audit import write_log
from src.api.db import get_db
from src.api.errors import RESOURCE_NOT_FOUND, ApiError
from src.api.models import Alert, FlowRecord
from src.api.routers.auth import require_admin
from src.api.schemas import AlertDetail, AlertHandleIn, AlertOut, AlertPage, FlowDetail

router = APIRouter(prefix="/alerts", tags=["告警"])


@router.get("", response_model=AlertPage, summary="查询告警")
def list_alerts(
    severity: str | None = Query(default=None, description="低 / 中 / 高"),
    status: str | None = Query(default=None, description="未处理 / 已处理 / 忽略"),
    attack_type: str | None = Query(default=None, description="按攻击类型名称过滤"),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> AlertPage:
    conditions = []
    if severity:
        conditions.append(Alert.severity == severity)
    if status:
        conditions.append(Alert.status == status)
    if attack_type:
        conditions.append(Alert.attack_type == attack_type)

    total = db.execute(select(func.count(Alert.id)).where(*conditions)).scalar_one()

    rows = (
        db.execute(
            select(Alert)
            .where(*conditions)
            .order_by(Alert.created_at.desc(), Alert.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )

    return AlertPage(total=total, items=[AlertOut.model_validate(r) for r in rows])


@router.get("/{alert_id}", response_model=AlertDetail, summary="告警详情（含原始特征）")
def get_alert(alert_id: int, db: Session = Depends(get_db)) -> AlertDetail:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise ApiError(404, RESOURCE_NOT_FOUND, f"告警 {alert_id} 不存在")

    flow = db.get(FlowRecord, alert.flow_id) if alert.flow_id else None
    return AlertDetail(
        **AlertOut.model_validate(alert).model_dump(),
        flow=FlowDetail.model_validate(flow) if flow else None,
    )


@router.patch("/{alert_id}/handle", response_model=AlertOut, summary="标记告警状态")
def handle_alert(
    alert_id: int,
    body: AlertHandleIn,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
) -> AlertOut:
    """处置告警。

    权限：只有 admin 可以操作；未登录和 viewer 一律 403。
    """

    alert = db.get(Alert, alert_id)
    if alert is None:
        raise ApiError(404, RESOURCE_NOT_FOUND, f"告警 {alert_id} 不存在")

    previous = alert.status
    alert.status = body.status
    # 只有从「未处理」变成其它状态才记处置时间，改回未处理时清空
    alert.handle_time = None if body.status == "未处理" else datetime.now()

    write_log(
        db,
        action="handle_alert",
        user=user,
        target_type="alert",
        target_id=alert.id,
        detail=f"{previous} → {body.status}",
    )
    db.commit()
    db.refresh(alert)
    return AlertOut.model_validate(alert)
