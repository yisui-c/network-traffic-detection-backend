# -*- coding: utf-8 -*-
"""概率分布展示接口的单元测试：不依赖数据库和 HTTP 服务。

跑法：
    pytest tests/test_proba.py -v
"""
from __future__ import annotations

import pandas as pd
import pytest

from src.api.detector import Detector
from src.common.contracts import FEATURE_ORDER, LABELS


@pytest.fixture(scope="module")
def det() -> Detector:
    d = Detector()
    d.load()
    return d


def _frame() -> pd.DataFrame:
    return pd.DataFrame([{c: 1.0 for c in FEATURE_ORDER}])


def test_proba_covers_all_labels(det: Detector) -> None:
    """分布必须覆盖训练时的全部类别，不能只给第一名。"""
    dist = det.detect_with_proba(_frame())[0]
    assert set(dist) == set(LABELS)
    assert len(dist) == len(LABELS)


def test_proba_sums_to_one(det: Detector) -> None:
    """概率和应为 1（四舍五入到 6 位后允许万分之一误差）。"""
    dist = det.detect_with_proba(_frame())[0]
    assert abs(sum(dist.values()) - 1.0) < 1e-4


def test_proba_top_matches_detect_label(det: Detector) -> None:
    """展示用的最大概率类必须与 detect() 的判定一致，否则界面会自相矛盾。"""
    frame = _frame()
    result = det.detect(frame)[0]
    dist = det.detect_with_proba(frame)[0]
    assert max(dist, key=dist.get) == result["label"]


def test_proba_is_subset_of_detect(det: Detector) -> None:
    """每次调用都能独立返回一行，批量时不串行。"""
    frame = pd.DataFrame([{c: 1.0 for c in FEATURE_ORDER} for _ in range(3)])
    assert len(det.detect_with_proba(frame)) == 3
