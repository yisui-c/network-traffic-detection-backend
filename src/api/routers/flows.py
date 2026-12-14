# -*- coding: utf-8 -*-
"""检测记录查询。

告警是「判为攻击」的子集，这里是全量记录，用于前端做记录列表与按族下钻。
"""
from __future__ import annotations

import time

import pandas as pd
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.api.db import get_db
from src.api.detector import detector
from src.api.errors import (
    DETECT_FAILED,
    DETECT_FEATURE_MISSING,
    RESOURCE_NOT_FOUND,
    ApiError,
)
from src.api.impute import impute_frame
from src.api.models import FlowRecord
from src.api.schemas import FlowDecisionOut, FlowDetail, FlowPage
from src.common.contracts import FEATURE_ORDER

router = APIRouter(prefix="/flows", tags=["检测记录"])


@router.get("", response_model=FlowPage, summary="检测记录列表")
def list_flows(
    id: int | None = Query(default=None, description="按记录 id 精确查询"),
    since_id: int | None = Query(default=None, description="只取 id 大于该值的记录，用于增量拉取"),
    family: str | None = Query(default=None, description="按攻击族过滤，如「Web攻击」"),
    label: str | None = Query(default=None, description="按原始标签精确过滤"),
    is_attack: bool | None = Query(default=None, description="true 只看攻击，false 只看正常"),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> FlowPage:
    conditions = []
    if id is not None:
        conditions.append(FlowRecord.id == id)
    if since_id is not None:
        conditions.append(FlowRecord.id > since_id)
    if family:
        conditions.append(FlowRecord.family == family)
    if label:
        conditions.append(FlowRecord.predict_label == label)
    if is_attack is not None:
        conditions.append(FlowRecord.is_attack == int(is_attack))

    total = db.execute(select(func.count(FlowRecord.id)).where(*conditions)).scalar_one()
    rows = (
        db.execute(
            select(FlowRecord)
            .where(*conditions)
            .order_by(FlowRecord.create_time.desc(), FlowRecord.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )

    return FlowPage(total=total, items=[FlowDetail.model_validate(r) for r in rows])


@router.get(
    "/{flow_id}/decision",
    response_model=FlowDecisionOut,
    summary="复算一条历史记录的模型概率",
)
def flow_decision(flow_id: int, db: Session = Depends(get_db)) -> FlowDecisionOut:
    """非实时详情用：按已落库的 68 维特征复算一次概率分布。

    不写数据库、不生成告警，只用于把检测记录详情做成模型决策面板。
    """
    record = db.get(FlowRecord, flow_id)
    if record is None:
        raise ApiError(404, RESOURCE_NOT_FOUND, f"检测记录 #{flow_id} 不存在")

    frame = pd.DataFrame([record.features])
    missing = [c for c in FEATURE_ORDER if c not in frame.columns]
    if missing:
        raise ApiError(
            422,
            DETECT_FEATURE_MISSING,
            f"记录 #{flow_id} 缺少 {len(missing)} 个特征，无法复算",
        )

    frame = impute_frame(frame)
    started = time.perf_counter()
    try:
        result = detector.detect(frame)[0]
        probabilities = detector.detect_with_proba(frame)[0]
    except ValueError as exc:
        raise ApiError(422, DETECT_FAILED, str(exc)) from exc
    cost_ms = round((time.perf_counter() - started) * 1000, 2)

    ranked = sorted(probabilities.items(), key=lambda kv: kv[1], reverse=True)
    top1, p1 = ranked[0]
    top2, p2 = ranked[1] if len(ranked) > 1 else ("-", 0.0)
    return FlowDecisionOut(
        flow_id=flow_id,
        result=result,
        probabilities=probabilities,
        top1=top1,
        top2=top2,
        margin=round((float(p1) - float(p2)) * 100, 2),
        cost_ms=cost_ms,
    )
