# -*- coding: utf-8 -*-
"""最新决策缓存测试：只测展示缓存，不连数据库、不发 HTTP。

跑法：
    ntad
    pytest tests/test_latest.py -v
"""
from __future__ import annotations

from src.api.latest import clear_latest, get_latest, set_latest
from src.api.routers import flows


def setup_function() -> None:
    clear_latest()


def test_latest_is_none_before_first_detection() -> None:
    assert get_latest() is None


def test_latest_returns_copy_not_reference() -> None:
    payload = {
        "flow_id": 7,
        "probabilities": {"BENIGN": 0.99, "DDoS": 0.01},
        "source": "b_testset",
    }
    set_latest(payload)

    first = get_latest()
    assert first is not None
    assert first["flow_id"] == 7

    first["probabilities"]["BENIGN"] = 0.0
    second = get_latest()
    assert second is not None
    assert second["probabilities"]["BENIGN"] == 0.99


def test_latest_can_be_overwritten() -> None:
    set_latest({"flow_id": 1})
    set_latest({"flow_id": 2})
    latest = get_latest()
    assert latest is not None
    assert latest["flow_id"] == 2


def test_flow_decision_route_is_registered() -> None:
    routes = [getattr(r, "path", "") for r in flows.router.routes]
    assert "/flows/{flow_id}/decision" in routes
