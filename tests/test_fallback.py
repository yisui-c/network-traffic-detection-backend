# -*- coding: utf-8 -*-
"""降级路径测试：模型不可用时仍能出结论，且结论被明确标记为 degraded。

对应报告 §4.5「模型加载失败降级为规则检测」。
测试不依赖真实模型文件，用 monkeypatch 制造「模型不可用」的场景。
"""
from __future__ import annotations

import pandas as pd
import pytest

from src.api import fallback
from src.api.detector import Detector
from src.common.contracts import FEATURE_ORDER


def _frame(**overrides: float) -> pd.DataFrame:
    """构造一行 68 维特征，可覆盖任意字段。"""
    row = {c: 0.0 for c in FEATURE_ORDER}
    row.update(overrides)
    return pd.DataFrame([row])


def _broken_detector() -> Detector:
    """返回一个模型加载必定失败的 Detector。"""
    d = Detector(stem="__no_such_model__")
    d.try_load()  # 必然失败，设置 fallback_reason
    return d


# --- fallback 模块本身 ---------------------------------------------------

def test_normal_flow_not_flagged() -> None:
    """全 0 的正常流量不应被判为攻击。"""
    hit, rules = fallback.judge_row(_frame().iloc[0])
    assert hit is False
    assert rules == []


def test_flood_rate_flagged() -> None:
    """包速率超阈值应命中 R1。"""
    hit, rules = fallback.judge_row(_frame(**{"Flow Packets/s": 50_000.0}).iloc[0])
    assert hit is True
    assert any(r.code == "R1_FLOOD_RATE" for r in rules)


def test_flood_bytes_flagged() -> None:
    """字节速率超阈值应命中 R2。"""
    hit, rules = fallback.judge_row(_frame(**{"Flow Bytes/s": 50_000_000.0}).iloc[0])
    assert hit is True
    assert any(r.code == "R2_FLOOD_BYTES" for r in rules)


def test_syn_flood_flagged() -> None:
    """大量 SYN 无 ACK 应命中 R3。"""
    hit, rules = fallback.judge_row(
        _frame(**{"SYN Flag Count": 200.0, "ACK Flag Count": 0.0}).iloc[0]
    )
    assert hit is True
    assert any(r.code == "R3_SYN_FLOOD" for r in rules)


def test_scan_like_flagged() -> None:
    """常见端口 + 极少包应命中 R4。"""
    hit, rules = fallback.judge_row(
        _frame(
            **{
                "Destination Port": 22.0,
                "Total Fwd Packets": 1.0,
                "Flow Packets/s": 5.0,
            }
        ).iloc[0]
    )
    assert hit is True
    assert any(r.code == "R4_SCAN_LIKE" for r in rules)


def test_confidence_capped() -> None:
    """规则置信度不得超过上限，避免把规则结论伪装成高可信模型输出。"""
    out = fallback.detect(_frame(**{"Flow Packets/s": 99_999.0, "Flow Bytes/s": 99_999_999.0}))
    assert out[0]["confidence"] <= fallback.RULE_CONFIDENCE_CAP


def test_nan_inf_do_not_crash() -> None:
    """NaN / inf 不应让规则判定崩溃。"""
    df = _frame()
    df.loc[0, "Flow Packets/s"] = float("inf")
    df.loc[0, "Flow Bytes/s"] = float("nan")
    out = fallback.detect(df)
    assert len(out) == 1
    assert out[0]["degraded"] is True


def test_degraded_label_is_not_a_real_class() -> None:
    """降级标签必须与模型的 15 类区分开，不能被误当成多分类结果。"""
    from src.common.contracts import LABEL_MAP

    assert fallback.DEGRADED_LABEL not in LABEL_MAP


# --- Detector 降级集成 ---------------------------------------------------

def test_detector_falls_back_when_model_missing() -> None:
    """模型不可用时 detect() 不抛异常，而是返回规则结果并标 degraded。"""
    d = _broken_detector()
    assert d.degraded is True
    assert d.fallback_reason is not None

    out = d.detect(_frame(**{"Flow Packets/s": 50_000.0}))
    assert len(out) == 1
    assert out[0]["degraded"] is True
    assert out[0]["is_attack"] is True
    assert out[0]["label"] == fallback.DEGRADED_LABEL
    assert out[0]["rule_hits"]


def test_detector_fallback_benign() -> None:
    """降级状态下正常流量仍判为 BENIGN。"""
    d = _broken_detector()
    out = d.detect(_frame())
    assert out[0]["is_attack"] is False
    assert out[0]["label"] == "BENIGN"
    assert out[0]["degraded"] is True


def test_detector_still_raises_on_missing_features() -> None:
    """特征缺失是入参错误，降级也不该掩盖——仍要报错。"""
    d = _broken_detector()
    df = _frame().drop(columns=[FEATURE_ORDER[0]])
    with pytest.raises(ValueError, match="缺少"):
        d.detect(df)


def test_proba_returns_empty_when_degraded() -> None:
    """降级状态下没有概率分布，返回空 dict 而不是抛异常。"""
    d = _broken_detector()
    out = d.detect_with_proba(_frame())
    assert out == [{}]


def test_try_load_reports_failure() -> None:
    """try_load 失败返回 False 且记录原因，不抛异常。"""
    d = Detector(stem="__no_such_model__")
    assert d.try_load() is False
    assert d.degraded is True
    assert d.fallback_reason
