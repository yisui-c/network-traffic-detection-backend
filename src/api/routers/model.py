# -*- coding: utf-8 -*-
"""模型相关：指标查询与训练任务。

关于「在线训练」的边界：
按分工（docs/开发规则.md），models/ 下的模型文件由 A（算法工程师）产出，
重新训练会覆盖同名的 .joblib。服务端若自动触发训练，等于跨目录写别人的产物，
而且训练要 20 分钟、依赖 B 的清洗数据，放进同步 HTTP 请求里必然超时。

所以这里实现的是「训练任务登记 + 前置条件检查」：
- 任务真跑在后台线程，状态可查
- 缺 clean.parquet 就明确失败，告诉调用方该先跑什么
- 数据就绪也返回 blocked，说明训练需由 A 离线执行

对外口径应是「登记训练任务 → 返回任务 ID」，不把在线接口说成实际训练。
"""
from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from src.api.detector import detector
from src.api.errors import MODEL_NOT_AVAILABLE, RESOURCE_NOT_FOUND, ApiError
from src.common.contracts import CLEAN_PARQUET, SPLIT_INDEX

router = APIRouter(prefix="/model", tags=["模型"])

_TASKS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()


class TrainIn(BaseModel):
    note: str | None = Field(default=None, max_length=200, description="任务备注")


class TrainTaskOut(BaseModel):
    task_id: str
    status: Literal["queued", "running", "failed", "blocked", "succeeded"]
    message: str
    created_at: str
    finished_at: str | None = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _run_task(task_id: str) -> None:
    with _LOCK:
        task = _TASKS[task_id]
        task["status"] = "running"

    message: str
    status: str

    if not SPLIT_INDEX.exists() or not CLEAN_PARQUET.exists():
        status = "failed"
        message = (
            "缺少清洗后数据：需要 data/processed/clean.parquet 与 data/split_index.json。"
            "请数据工程师先执行 python -m src.data.preprocess"
        )
    else:
        status = "blocked"
        message = (
            "数据已就绪，但按分工在线训练会覆盖 models/ 下的模型文件（归算法工程师），"
            "请由 A 离线执行 python -m src.models.train"
        )

    with _LOCK:
        task["status"] = status
        task["message"] = message
        task["finished_at"] = _now()


@router.get("/metrics", summary="模型指标")
def model_metrics() -> dict[str, Any]:
    try:
        return detector.meta()
    except FileNotFoundError as exc:
        raise ApiError(503, MODEL_NOT_AVAILABLE, str(exc)) from exc


@router.post(
    "/train",
    response_model=TrainTaskOut,
    status_code=202,
    summary="登记训练任务（A 离线执行）",
)
def register_train_task(body: TrainIn | None = None) -> TrainTaskOut:
    task_id = uuid.uuid4().hex[:12]
    record: dict[str, Any] = {
        "task_id": task_id,
        "status": "queued",
        "message": "训练任务已登记（实际训练由 A 离线执行）"
        + (f"：{body.note}" if body and body.note else ""),
        "created_at": _now(),
        "finished_at": None,
    }
    with _LOCK:
        _TASKS[task_id] = record

    threading.Thread(target=_run_task, args=(task_id,), daemon=True).start()
    return TrainTaskOut(**record)


@router.get("/train/{task_id}", response_model=TrainTaskOut, summary="查询训练任务状态")
def get_train_task(task_id: str) -> TrainTaskOut:
    with _LOCK:
        task = _TASKS.get(task_id)
        if task is None:
            raise ApiError(404, RESOURCE_NOT_FOUND, f"任务 {task_id} 不存在")
        return TrainTaskOut(**task)
