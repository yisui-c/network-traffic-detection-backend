# -*- coding: utf-8 -*-
"""模型推理的单元测试，不依赖数据库和 HTTP 服务。

跑法：
    pytest tests/ -v
"""
from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from src.api.detector import Detector
from src.common.contracts import FAMILY, FEATURE_ORDER, LABELS, RISK


@pytest.fixture(scope="module")
def det() -> Detector:
    d = Detector()
    d.load()
    return d


def test_feature_order_is_68_dims() -> None:
    """契约里的入模维度是 68，前端与文档都按这个数写死。"""
    assert len(FEATURE_ORDER) == 68
    assert len(set(FEATURE_ORDER)) == 68


def test_label_map_covers_15_classes() -> None:
    assert len(LABELS) == 15
    assert LABELS[0] == "BENIGN"
    assert set(FAMILY) == set(LABELS)
    for family in FAMILY.values():
        assert family in RISK, f"{family} 缺少风险等级"


def test_detect_returns_one_result_per_row(det: Detector) -> None:
    frame = pd.DataFrame(np.zeros((3, len(FEATURE_ORDER))), columns=FEATURE_ORDER)
    results = det.detect(frame)
    assert len(results) == 3
    for r in results:
        assert set(r) == {"label", "family", "risk", "confidence", "is_attack"}
        assert r["label"] in LABELS
        assert 0.0 <= r["confidence"] <= 1.0


def test_missing_feature_raises(det: Detector) -> None:
    """缺列必须报错，不能静默补 0 —— 补 0 会算出一个看似正常的错结论。"""
    frame = pd.DataFrame([{FEATURE_ORDER[0]: 1.0}])
    with pytest.raises(ValueError, match="缺少"):
        det.detect(frame)


def test_column_order_is_normalized(det: Detector) -> None:
    """列顺序颠倒也会被按 FEATURE_ORDER 重排，结果与正序一致。

    detector 用 df[FEATURE_ORDER] 取列，主动纠正顺序；
    contracts.predict 里的顺序校验因此不会被触发。两层都保了一道。
    """
    normal = pd.DataFrame(np.zeros((1, len(FEATURE_ORDER))), columns=FEATURE_ORDER)
    shuffled = pd.DataFrame(
        np.zeros((1, len(FEATURE_ORDER))), columns=list(reversed(FEATURE_ORDER))
    )
    assert det.detect(normal) == det.detect(shuffled)


def test_meta_reports_contract_dims(det: Detector) -> None:
    meta = det.meta()
    assert meta["n_features"] == len(FEATURE_ORDER)
    assert meta["n_labels"] == len(LABELS)
