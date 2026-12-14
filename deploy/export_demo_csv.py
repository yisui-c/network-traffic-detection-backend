# -*- coding: utf-8 -*-
"""从 flow_records 导出 68 维特征 CSV，供批量检测页面手动演示。

不依赖 B 的 clean.parquet：数据库每条记录本来就存着完整 features 字典。
用法：python deploy/export_demo_csv.py [输出路径]
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
from sqlalchemy import select

# 直接 python deploy/export_demo_csv.py 时 sys.path[0] 是 deploy/，需补项目根
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.api.db import SessionLocal
from src.api.models import FlowRecord
from src.common.contracts import FEATURE_ORDER, PROJECT_ROOT

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else PROJECT_ROOT / "批量检测演示样本.csv"

db = SessionLocal()
try:
    rows = db.execute(select(FlowRecord).order_by(FlowRecord.id)).scalars().all()
finally:
    db.close()

# 正常类取 8 条、每种攻击取 2 条，控制在 40 行以内（页面上限 500）
per_label: dict[str, int] = {}
picked: list[FlowRecord] = []
for r in rows:
    label = r.predict_label or ""
    cap = 8 if label == "BENIGN" else 2
    if per_label.get(label, 0) >= cap:
        continue
    per_label[label] = per_label.get(label, 0) + 1
    picked.append(r)

frame = pd.DataFrame([r.features for r in picked], columns=FEATURE_ORDER)
frame.to_csv(OUT, index=False, encoding="utf-8-sig")
print(f"已导出 {len(frame)} 行 × {len(frame.columns)} 列 -> {OUT}")
print("标签分布:", per_label)
