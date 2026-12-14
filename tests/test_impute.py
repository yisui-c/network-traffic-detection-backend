# -*- coding: utf-8 -*-
"""推理补值的单元测试：训练/推理补值口径必须一致。

跑法：
    pytest tests/test_impute.py -v
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from src.api.impute import FILL_VALUES_PATH, impute_frame, load_fill_values
from src.common.contracts import FEATURE_ORDER


def test_fill_values_file_exists_and_covers_all_features() -> None:
    """B 入库的补值表必须存在且覆盖全部 68 维，否则 C 推理口径不可信。"""
    assert FILL_VALUES_PATH.exists(), f"缺少补值表: {FILL_VALUES_PATH}"
    values = load_fill_values()
    assert set(values) == set(FEATURE_ORDER)
    assert all(np.isfinite(v) for v in values.values())


def test_nan_and_inf_are_replaced_by_training_median() -> None:
    """NaN/+inf/-inf 三种缺失都补成训练集中位数，而不是 0 或原样。"""
    values = load_fill_values()
    frame = pd.DataFrame([{c: 1.0 for c in FEATURE_ORDER}])
    c_nan, c_pos, c_neg = FEATURE_ORDER[0], FEATURE_ORDER[1], FEATURE_ORDER[2]
    frame.loc[0, c_nan] = np.nan
    frame.loc[0, c_pos] = np.inf
    frame.loc[0, c_neg] = -np.inf

    out = impute_frame(frame)

    assert out.loc[0, c_nan] == values[c_nan]
    assert out.loc[0, c_pos] == values[c_pos]
    assert out.loc[0, c_neg] == values[c_neg]
    assert out.loc[0, FEATURE_ORDER[3]] == 1.0  # 正常值不动


def test_median_is_not_zero_for_at_least_one_feature() -> None:
    """守住「不是 fillna(0)」这条线：至少有一个特征的中位数非 0。"""
    values = load_fill_values()
    assert any(v != 0.0 for v in values.values())


def test_extra_columns_are_preserved() -> None:
    """多余列原样保留，补值只作用于 FEATURE_ORDER。"""
    frame = pd.DataFrame([{**{c: 1.0 for c in FEATURE_ORDER}, "src_ip": "10.0.0.1"}])
    out = impute_frame(frame)
    assert out.loc[0, "src_ip"] == "10.0.0.1"
