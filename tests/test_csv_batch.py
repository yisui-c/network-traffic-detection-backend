# -*- coding: utf-8 -*-
"""CSV 批量检测的解析测试，不连数据库、不发 HTTP。"""
from __future__ import annotations

import pandas as pd
import pytest
from fastapi import HTTPException

from src.api.routers.detect import _parse_csv
from src.common.contracts import FEATURE_ORDER


def _csv_text(rows: int = 2) -> str:
    data = [{c: 1.0 for c in FEATURE_ORDER} for _ in range(rows)]
    frame = pd.DataFrame(data)
    frame["Label"] = "BENIGN"
    return frame.to_csv(index=False)


def test_parse_csv_keeps_only_feature_columns() -> None:
    frame, ignored = _parse_csv(_csv_text(2))
    assert frame.shape == (2, len(FEATURE_ORDER))
    assert list(frame.columns) == FEATURE_ORDER
    assert ignored == ["Label"]


def test_parse_csv_rejects_missing_feature() -> None:
    frame = pd.DataFrame([{c: 1.0 for c in FEATURE_ORDER[:-1]}])
    with pytest.raises(HTTPException) as exc:
        _parse_csv(frame.to_csv(index=False))
    assert exc.value.status_code == 422
    assert "缺少" in exc.value.detail


def test_parse_csv_rejects_empty_body() -> None:
    with pytest.raises(HTTPException) as exc:
        _parse_csv("")
    assert exc.value.status_code == 422
