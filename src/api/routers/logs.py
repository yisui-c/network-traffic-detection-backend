# -*- coding: utf-8 -*-
"""操作日志查询（F6 系统管理 · 操作日志）。

只读接口，写入由各处业务代码在同事务里完成。
查询需要 admin 角色——普通 viewer 不该看到全量操作记录。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.api.db import get_db
from src.api.models import OperationLog, User
from src.api.routers.auth import require_admin
from src.api.schemas import LogOut, LogPage

router = APIRouter(prefix="/logs", tags=["操作日志"])


@router.get("", response_model=LogPage, summary="操作日志列表")
def list_logs(
    action: str | None = Query(default=None, description="按动作过滤，如 handle_alert"),
    username: str | None = Query(default=None, description="按操作者过滤"),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> LogPage:
    conditions = []
    if action:
        conditions.append(OperationLog.action == action)
    if username:
        conditions.append(OperationLog.username == username)

    total = db.execute(select(func.count(OperationLog.id)).where(*conditions)).scalar_one()
    rows = (
        db.execute(
            select(OperationLog)
            .where(*conditions)
            .order_by(OperationLog.create_time.desc(), OperationLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return LogPage(total=total, items=[LogOut.model_validate(r) for r in rows])
