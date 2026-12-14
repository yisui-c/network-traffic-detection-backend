# -*- coding: utf-8 -*-
"""攻击类型字典的进程内缓存。

`attack_types` 是一张 15 行的静态字典（`deploy/init.sql` 里写死，运行期不变），
但原先每次检测命中攻击都要查一次库。压测显示单条检测路径上这次查询占到
约 4 ms 的往返，而且它和写事务挤在同一个会话里，会拉长锁的持有时间。

这里做进程内缓存：首次访问整表读入，之后直接命中内存。字典是只读的，
所以不设过期时间，只在显式调用 `invalidate()` 时重载（改字典后调用即可，
或直接重启服务）。

多 worker 部署时每个进程各存一份，互不影响——字典不变，天然一致。
"""
from __future__ import annotations

import logging
import threading

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.api.models import AttackType

logger = logging.getLogger(__name__)

# raw_label -> (展示名, 风险等级)
_MAP: dict[str, tuple[str, str]] | None = None
_LOCK = threading.Lock()


def attack_type_map(db: Session) -> dict[str, tuple[str, str]]:
    """返回 raw_label → (name, severity) 的映射，首次调用时从库里加载。"""
    global _MAP
    if _MAP is not None:
        return _MAP

    with _LOCK:
        if _MAP is not None:  # 双检，避免并发首次访问重复加载
            return _MAP
        rows = db.execute(select(AttackType)).scalars().all()
        _MAP = {r.raw_label: (r.name, r.severity) for r in rows}
        logger.info("攻击类型字典已缓存 %d 条", len(_MAP))
        return _MAP


def lookup(db: Session, raw_label: str) -> tuple[str, str] | None:
    """按原始标签取 (展示名, 风险等级)；字典里没有返回 None。"""
    return attack_type_map(db).get(raw_label)


def invalidate() -> None:
    """清空缓存，下次访问重新加载（改完字典或初始化数据后调用）。"""
    global _MAP
    with _LOCK:
        _MAP = None
