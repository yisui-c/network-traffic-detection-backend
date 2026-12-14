# -*- coding: utf-8 -*-
"""最新一次模型决策的进程内缓存。

为什么需要：
- 独立发生器直接 POST /api/detect/single，网页不是请求方，拿不到那次响应；
- 15 类概率、决策耗时这些信息不落库，避免改数据库字段；
- 演示服务是单进程 uvicorn，内存缓存足够支撑大屏轮询展示。

约束：
- 只缓存展示字段，不参与落库、告警判定和训练；
- 每次读取返回副本，调用方改不到缓存本体。
"""
from __future__ import annotations

import copy
import threading
from typing import Any

_lock = threading.Lock()
_latest: dict[str, Any] | None = None


def set_latest(payload: dict[str, Any]) -> None:
    """覆盖最新决策。"""
    global _latest
    with _lock:
        _latest = copy.deepcopy(payload)


def get_latest() -> dict[str, Any] | None:
    """读取最新决策副本；没有则返回 None。"""
    with _lock:
        if _latest is None:
            return None
        return copy.deepcopy(_latest)


def clear_latest() -> None:
    """仅供测试使用。"""
    global _latest
    with _lock:
        _latest = None
