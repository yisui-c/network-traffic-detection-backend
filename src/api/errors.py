# -*- coding: utf-8 -*-
"""统一错误响应。

为什么需要：
    改造前 25 处零散 `raise HTTPException(status_code=..., detail="中文")`：
    - 前端只能靠 HTTP 状态码区分错误，`detail` 是中文自由文本，无法程序化判断；
    - 未捕获异常直接落到框架默认的 `{"detail":"Internal Server Error"}`，格式与业务错误不一致；
    - 没有 request_id，出问题无法把前端报错和服务端日志对上。

统一后的响应体（**所有错误都长这样**）：

    {
      "code": "FEATURE_MISSING",        # 稳定的机器可读错误码
      "message": "缺少 3 个必需特征: [...]",  # 给人看的中文描述
      "request_id": "a1b2c3d4",         # 便于对日志
      "detail": "缺少 3 个必需特征: [...]"    # 兼容字段，见下
    }

为什么保留 `detail`：
    前端 `login.html` / `batch.html` 已经在读 `data.detail`（字符串与数组两种形态都做了兼容）。
    一次性删掉会让现有页面全部报“请求失败”。
    所以保留 `detail` 作为**同值的兼容别名**，等前端全部迁到 `message` 后再删。
    这不是妥协，是不在同一个改动里同时动前后端的边界。

错误码命名规则：
    `大写下划线`，按领域前缀分组：`AUTH_*` / `DETECT_*` / `MODEL_*` / `COMMON_*`。
    同一个 code 在不同接口下语义一致，前端可据此做分支处理（如 401 统一跳登录）。
"""
from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger(__name__)

# --- 错误码常量 ---------------------------------------------------------
# 通用
E_INTERNAL = "COMMON_INTERNAL_ERROR"
E_VALIDATION = "COMMON_VALIDATION_FAILED"
E_NOT_FOUND = "COMMON_NOT_FOUND"
E_UNAUTHORIZED = "COMMON_UNAUTHORIZED"
E_FORBIDDEN = "COMMON_FORBIDDEN"

# 认证
AUTH_BAD_CREDENTIALS = "AUTH_BAD_CREDENTIALS"
AUTH_USER_EXISTS = "AUTH_USER_EXISTS"
AUTH_TOKEN_INVALID = "AUTH_TOKEN_INVALID"
AUTH_ADMIN_REQUIRED = "AUTH_ADMIN_REQUIRED"

# 检测
DETECT_FEATURE_MISSING = "DETECT_FEATURE_MISSING"
DETECT_FEATURE_COUNT = "DETECT_FEATURE_COUNT"
DETECT_PAYLOAD_EMPTY = "DETECT_PAYLOAD_EMPTY"
DETECT_CSV_PARSE = "DETECT_CSV_PARSE"
DETECT_CSV_EMPTY = "DETECT_CSV_EMPTY"
DETECT_CSV_TOO_LARGE = "DETECT_CSV_TOO_LARGE"
DETECT_CSV_ENCODING = "DETECT_CSV_ENCODING"
DETECT_FAILED = "DETECT_FAILED"

# 模型
MODEL_NOT_AVAILABLE = "MODEL_NOT_AVAILABLE"
MODEL_TASK_NOT_FOUND = "MODEL_TASK_NOT_FOUND"

# 资源
RESOURCE_NOT_FOUND = "RESOURCE_NOT_FOUND"


class ApiError(HTTPException):
    """带稳定错误码的 HTTPException。

    用法：
        raise ApiError(422, DETECT_FEATURE_MISSING, f"缺少 {n} 个特征")

    与原生 HTTPException 的区别只在于多一个 `code`，
    全局处理器会把它转成统一响应体。
    """

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=message, headers=headers)
        self.code = code
        self.message = message


def _request_id(request: Request | None) -> str:
    """取或生成 request_id。

    优先用中间件塞进去的，没有就临时生成一个；
    这样即使没走中间件（如单元测试直调），响应体结构也一致。
    """
    if request is not None:
        existing = getattr(request.state, "request_id", None)
        if existing:
            return str(existing)
    return uuid.uuid4().hex[:16]


def _body(code: str, message: str, request_id: str) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "request_id": request_id,
        # 兼容字段：前端仍读 detail，等前端迁完再删
        "detail": message,
    }


def _code_from_status(status_code: int) -> str:
    """原生 HTTPException 没有 code，按状态码给个兜底错误码。"""
    return {
        400: E_VALIDATION,
        401: E_UNAUTHORIZED,
        403: E_FORBIDDEN,
        404: E_NOT_FOUND,
        422: E_VALIDATION,
        503: MODEL_NOT_AVAILABLE,
    }.get(status_code, E_INTERNAL)


async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
    """处理我们自己的 ApiError。"""
    body = _body(exc.code, exc.message, _request_id(request))
    return JSONResponse(
        status_code=exc.status_code, content=body, headers=exc.headers
    )


async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """处理原生 HTTPException（含未改造的旧代码）。

    这样即使某处还在用 `raise HTTPException(404, "xx 不存在")`，
    返回体也能统一，不会出现两种格式。
    """
    code = _code_from_status(exc.status_code)
    message = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    body = _body(code, message, _request_id(request))
    return JSONResponse(status_code=exc.status_code, content=body)


async def validation_error_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """处理 Pydantic 请求校验失败。

    原生的 detail 是数组（每个字段一条），这里压成一句中文，
    避免前端拿到嵌套结构还要自己拼。
    """
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", []) if x != "body")
        msg = err.get("msg", "参数不合法")
        parts.append(f"{loc}: {msg}" if loc else msg)
    message = "；".join(parts[:3]) or "请求参数校验失败"
    body = _body(E_VALIDATION, message, _request_id(request))
    return JSONResponse(status_code=422, content=body)


async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """兜底：未捕获异常统一成 500，且不把堆栈泄露给调用方。

    完整异常写日志（带 request_id），响应里只给一句通用描述。
    """
    request_id = _request_id(request)
    logger.exception("未捕获异常 request_id=%s path=%s", request_id, request.url.path)
    body = _body(E_INTERNAL, "服务器内部错误，请凭 request_id 联系管理员", request_id)
    return JSONResponse(status_code=500, content=body)


def install_error_handlers(app: Any) -> None:
    """把上述处理器挂到 FastAPI 应用上。"""
    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(Exception, unhandled_error_handler)
