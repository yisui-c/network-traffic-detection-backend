# -*- coding: utf-8 -*-
"""统一错误响应测试。

验证报告 §4.5 承诺的「异常请求返回统一错误码」：
无论哪条路径出错，响应体都必须是
    {code, message, request_id, detail}
且 code 是稳定的机器可读值。

为什么不用 TestClient：
    本项目 requirements.txt 未包含 httpx，加依赖要走 PR。
    这里改为直接调用错误处理器与构造请求对象，
    测的是「处理器产出的响应体」这一核心约定，不依赖 HTTP 栈。
"""
from __future__ import annotations

import json

import pytest
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from src.api.errors import (
    AUTH_BAD_CREDENTIALS,
    DETECT_CSV_EMPTY,
    E_INTERNAL,
    E_VALIDATION,
    MODEL_NOT_AVAILABLE,
    RESOURCE_NOT_FOUND,
    ApiError,
    _body,
    _code_from_status,
    api_error_handler,
    http_error_handler,
    unhandled_error_handler,
    validation_error_handler,
)

REQUIRED_KEYS = {"code", "message", "request_id", "detail"}


class _FakeRequest:
    """最小 Request 替身，只提供 state.request_id 与 url.path。"""

    def __init__(self, rid: str | None = None) -> None:
        self.state = type("S", (), {})()
        if rid is not None:
            self.state.request_id = rid
        self.url = type("U", (), {"path": "/api/detect/single"})()

    @property
    def headers(self):
        return {}


def _parse(resp) -> dict:
    return json.loads(resp.body.decode("utf-8"))


def _assert_uniform(resp, expect_status: int, expect_code: str | None = None) -> dict:
    assert resp.status_code == expect_status, resp.body
    body = _parse(resp)
    assert REQUIRED_KEYS <= set(body), f"缺少统一字段: {set(body)}"
    assert isinstance(body["code"], str) and body["code"]
    assert isinstance(body["message"], str) and body["message"]
    assert isinstance(body["request_id"], str) and len(body["request_id"]) >= 8
    # detail 必须与 message 一致（兼容旧前端）
    assert body["detail"] == body["message"]
    if expect_code:
        assert body["code"] == expect_code, f"期望 {expect_code}，实际 {body['code']}"
    return body


@pytest.mark.anyio
async def test_api_error_is_uniform() -> None:
    """ApiError 必须转成统一结构。"""
    exc = ApiError(422, DETECT_CSV_EMPTY, "CSV 内容为空")
    resp = await api_error_handler(_FakeRequest(), exc)
    body = _assert_uniform(resp, 422, DETECT_CSV_EMPTY)
    assert body["message"] == "CSV 内容为空"


@pytest.mark.anyio
async def test_api_error_keeps_headers() -> None:
    """401 的 WWW-Authenticate 头不能丢。"""
    exc = ApiError(401, AUTH_BAD_CREDENTIALS, "用户名或密码错误",
                   headers={"WWW-Authenticate": "Bearer"})
    resp = await api_error_handler(_FakeRequest(), exc)
    assert resp.headers.get("www-authenticate") == "Bearer"


@pytest.mark.anyio
async def test_native_http_exception_also_uniform() -> None:
    """未改造的旧代码抛 StarletteHTTPException 也要统一。

    它没有业务错误码，走状态码兜底 → COMMON_NOT_FOUND。
    """
    exc = StarletteHTTPException(status_code=404, detail="告警 1 不存在")
    resp = await http_error_handler(_FakeRequest(), exc)
    _assert_uniform(resp, 404, "COMMON_NOT_FOUND")


@pytest.mark.anyio
async def test_503_maps_to_model_unavailable() -> None:
    """503 归类为模型不可用。"""
    exc = StarletteHTTPException(status_code=503, detail="模型文件缺失")
    resp = await http_error_handler(_FakeRequest(), exc)
    _assert_uniform(resp, 503, MODEL_NOT_AVAILABLE)


@pytest.mark.anyio
async def test_validation_error_flattened() -> None:
    """Pydantic 的数组型 detail 要压成一句中文。"""
    exc = RequestValidationError(
        [
            {"loc": ("body", "username"), "msg": "String should have at least 1 character"},
            {"loc": ("body", "password"), "msg": "Field required"},
        ]
    )
    resp = await validation_error_handler(_FakeRequest(), exc)
    body = _assert_uniform(resp, 422, E_VALIDATION)
    assert "username" in body["message"]
    assert "password" in body["message"]
    assert "；" in body["message"]  # 多条用分号连接


@pytest.mark.anyio
async def test_unhandled_exception_hides_stack() -> None:
    """未捕获异常只给通用描述，不泄露堆栈。"""
    resp = await unhandled_error_handler(_FakeRequest(), RuntimeError("内部炸了"))
    body = _assert_uniform(resp, 500, E_INTERNAL)
    assert "内部炸了" not in body["message"]
    assert "request_id" in body["message"]


@pytest.mark.anyio
async def test_request_id_reused_when_present() -> None:
    """请求里已有 request_id 就沿用，便于跨日志串联。"""
    exc = ApiError(404, RESOURCE_NOT_FOUND, "不存在")
    resp = await api_error_handler(_FakeRequest(rid="fixed-rid-0001"), exc)
    assert _parse(resp)["request_id"] == "fixed-rid-0001"


@pytest.mark.anyio
async def test_request_id_generated_when_absent() -> None:
    """没有 request_id 时自动生成，不返回空。"""
    exc = ApiError(404, RESOURCE_NOT_FOUND, "不存在")
    resp = await api_error_handler(_FakeRequest(), exc)
    assert len(_parse(resp)["request_id"]) >= 8


def test_status_to_code_mapping() -> None:
    """状态码到错误码的兜底映射要稳定。"""
    assert _code_from_status(401) == "COMMON_UNAUTHORIZED"
    assert _code_from_status(403) == "COMMON_FORBIDDEN"
    assert _code_from_status(404) == "COMMON_NOT_FOUND"
    assert _code_from_status(422) == E_VALIDATION
    assert _code_from_status(503) == MODEL_NOT_AVAILABLE
    assert _code_from_status(418) == E_INTERNAL  # 未定义的状态码兜底


def test_body_shape_is_stable() -> None:
    """_body 的四个键固定存在，供前端与文档引用。"""
    body = _body("X_CODE", "msg", "rid12345678")
    assert set(body) == REQUIRED_KEYS
    assert body["code"] == "X_CODE"
    assert body["detail"] == "msg"
