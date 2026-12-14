# -*- coding: utf-8 -*-
"""独立发生器的纯逻辑测试：不连数据库、不发 HTTP、不加载全量数据。

跑法：
    ntad
    pytest tests/test_feed_agent.py -v
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "feed_agent", ROOT / "deploy" / "feed_agent.py"
)
assert SPEC is not None and SPEC.loader is not None
feed_agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(feed_agent)

from src.common.contracts import FEATURE_ORDER  # noqa: E402


def test_random_indices_are_deterministic_and_in_range() -> None:
    a = feed_agent.select_sample_indices(100, 12, seed=7)
    b = feed_agent.select_sample_indices(100, 12, seed=7)
    assert a == b
    assert len(a) == 12
    assert all(0 <= i < 100 for i in a)
    assert len(set(a)) == 12


def test_sequential_indices_wrap_around() -> None:
    got = feed_agent.select_sample_indices(5, 7, mode="sequential", start=3)
    assert got == [3, 4, 0, 1, 2, 3, 4]


def test_row_to_values_fills_bad_values_and_keeps_68_order() -> None:
    row = pd.Series({c: 1.0 for c in FEATURE_ORDER}, dtype=object)
    row["Label"] = "DDoS"
    row[FEATURE_ORDER[0]] = np.nan
    row[FEATURE_ORDER[1]] = np.inf

    values = feed_agent.row_to_values(row)

    assert len(values) == len(FEATURE_ORDER) == 68
    assert all(np.isfinite(v) for v in values)
    assert values[2] == 1.0


def test_payload_never_carries_label_or_ip() -> None:
    payload = feed_agent.build_payload(
        [1.0] * 68, source="b_testset", sample_id=42
    )
    assert set(payload) == {"values", "source", "sample_id"}
    assert len(payload["values"]) == 68
    assert payload["source"] == "b_testset"
    assert payload["sample_id"] == 42
    assert "Label" not in payload
    assert "src_ip" not in payload
    assert "dst_ip" not in payload
    assert set(feed_agent.build_payload([1.0] * 68)) == {"values"}


def test_payload_rejects_wrong_width() -> None:
    with pytest.raises(ValueError):
        feed_agent.build_payload([1.0] * 67)


def test_raw_fallback_keeps_only_features(tmp_path: Path) -> None:
    frame = pd.DataFrame([{c: 1.0 for c in FEATURE_ORDER} for _ in range(2)])
    frame["Label"] = "BENIGN"
    frame.to_csv(tmp_path / "sample.csv", index=False)

    pool = feed_agent.load_raw_pool(tmp_path, max_rows_per_file=10)

    assert len(pool) == 2
    assert list(pool.columns) == FEATURE_ORDER
    assert "Label" not in pool.columns
