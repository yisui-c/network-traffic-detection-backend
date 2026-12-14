# -*- coding: utf-8 -*-
"""FastAPI 入口：只做应用装配与健康检查，业务逻辑在 routers/ 下。

启动：
    python -m src.api.app
    或 uvicorn src.api.app:app --reload

约定：
- 特征顺序、标签映射、模型路径全部来自 src/common/contracts.py，本文件不重复定义
- 模型在 lifespan 里加载一次，失败不阻塞启动，/api/health 会显示 loaded=false
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from src.api.config import WEB_DIR
from src.api.db import SessionLocal
from src.api.detector import detector
from src.api.errors import install_error_handlers
from src.api.routers import alerts, auth, detect, flows, logs, model, stats
from src.api.table_sync import refresh_detection_stats, sync_model_info
from src.common.contracts import FEATURE_ORDER

N_FEATURES = len(FEATURE_ORDER)
logger = logging.getLogger(__name__)


def _sync_side_tables() -> None:
    """启动时登记模型、回填每日统计；失败不影响主服务。"""
    db = SessionLocal()
    try:
        if detector.loaded:
            sync_model_info(db)
        refresh_detection_stats(db)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(application: FastAPI):
    # 17MB 模型同步读取，放线程里，避免阻塞事件循环
    # try_load 失败不抛异常：模型缺失时服务以降级模式（规则判定）继续可用
    try:
        ok = await asyncio.to_thread(detector.try_load)
        if not ok:
            logger.warning("服务以降级模式启动：%s", detector.fallback_reason)
    except Exception as exc:  # noqa: BLE001 - 降级本身不该再抛错
        application.state.model_error = str(exc)

    try:
        await asyncio.to_thread(_sync_side_tables)
    except Exception as exc:  # noqa: BLE001 - 旁路表失败不阻塞启动
        logger.warning("旁路表同步失败: %s", exc)

    yield


app = FastAPI(
    title="企业网络流量攻击检测系统",
    description="基于 CIC-IDS-2017 与 LightGBM 的流量检测服务",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def attach_request_id(request: Request, call_next):
    """给每个请求打一个 request_id，并回写到响应头。

    为什么放在中间件而不是各处生成：
    错误处理器只能拿到 request.state，中间件是唯一能在进入路由前统一注入的地方。
    响应头也带一份，前端报错时可以把 X-Request-Id 一起报给后端对日志。
    """
    rid = request.headers.get("X-Request-Id") or uuid.uuid4().hex[:16]
    request.state.request_id = rid
    response = await call_next(request)
    response.headers["X-Request-Id"] = rid
    return response


# 统一错误响应：code / message / request_id / detail（兼容字段）
install_error_handlers(app)

app.include_router(auth.router, prefix="/api")
app.include_router(detect.router, prefix="/api")
app.include_router(alerts.router, prefix="/api")
app.include_router(stats.router, prefix="/api")
app.include_router(model.router, prefix="/api")
app.include_router(flows.router, prefix="/api")
app.include_router(logs.router, prefix="/api")


@app.get("/api/health", tags=["系统"], summary="健康检查")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "model": {
            "stem": detector.stem,
            "loaded": detector.loaded,
            "degraded": detector.degraded,
            "fallback_reason": detector.fallback_reason,
            "error": getattr(app.state, "model_error", None),
        },
        "n_features": N_FEATURES,
    }


# 前端静态资源。必须放在所有 API 路由之后：mount("/") 会兜住一切未匹配路径，
# 提前挂载会把 /api/* 全部吃掉。目录不存在时跳过，避免开发中间状态起不来。
if WEB_DIR.exists() and (WEB_DIR / "index.html").exists():
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")


if __name__ == "__main__":
    import os

    import uvicorn

    # 单进程吞吐受 GIL 限制（压测实测约 41 req/s，加线程到 32 也不再涨），
    # 而推理与 JSON 序列化都占 CPU，多开进程能近线性提升。默认 1 进程保持
    # 单机演示简单；并发场景用 NTAD_WORKERS=4 启动（实测 234 req/s）。
    workers = int(os.environ.get("NTAD_WORKERS", "1"))
    if workers > 1:
        # 多进程必须传导入字符串：传 app 对象时各 worker 无法重新导入
        uvicorn.run("src.api.app:app", host="127.0.0.1", port=8000, workers=workers)
    else:
        uvicorn.run(app, host="127.0.0.1", port=8000)
