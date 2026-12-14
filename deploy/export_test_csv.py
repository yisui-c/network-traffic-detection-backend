# -*- coding: utf-8 -*-
"""从 B 的清洗测试集（clean.parquet 的 test split）导出批量检测用 CSV。

输出 68 维特征表（列名 = FEATURE_ORDER），可直接上传到 /batch.html。
A 电脑上有 clean.parquet，跑这个脚本即可；C 本机没有该文件，需向 A/B 要。

用法：python deploy/export_test_csv.py [行数] [输出路径]
  行数默认 100（不超过接口上限 500）
"""
from __future__ import annotations

import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from src.common.contracts import FEATURE_ORDER, load_clean_data  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "测试集批量检测样本.csv"

with warnings.catch_warnings():
    warnings.simplefilter("ignore", RuntimeWarning)
    _, test_df = load_clean_data()  # 自动定位 clean.parquet 或 train/test.parquet

# 校验 68 特征列齐全
missing = [c for c in FEATURE_ORDER if c not in test_df.columns]
if missing:
    raise SystemExit(f"测试集缺少 {len(missing)} 个特征列，例如 {missing[:8]}")

# 只取 68 维特征，不带标签（推理不需要标签）
sample = test_df[FEATURE_ORDER].head(N)
sample.to_csv(OUT, index=False, encoding="utf-8-sig")

print(f"已导出 {len(sample)} 行 × {len(sample.columns)} 列 -> {OUT}")
print(f"来源：B 的清洗测试集（test split，共 {len(test_df):,} 条），取前 {len(sample)} 条")
