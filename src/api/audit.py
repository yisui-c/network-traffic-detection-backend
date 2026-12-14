# -*- coding: utf-8 -*-
"""操作日志写入辅助。

单独成模块，避免 auth / alerts 之间互相 import 造成循环依赖。
写入方负责在同一事务里 commit，日志与业务操作同生共死。
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from src.api.models import OperationLog, User


def write_log(
    db: Session,
    *,
    action: str,
    user: User | None = None,
    target_type: str | None = None,
    target_id: int | None = None,
    detail: str | None = None,
) -> None:
    """登记一条操作日志。user 为 None 时记为系统自动操作。"""
    db.add(
        OperationLog(
            user_id=user.id if user is not None else None,
            username=user.username if user is not None else "anonymous",
            action=action,
            target_type=target_type,
            target_id=target_id,
            detail=(detail or "")[:255] or None,
        )
    )
