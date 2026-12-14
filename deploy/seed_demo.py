# -*- coding: utf-8 -*-
"""演示数据播种：从 CICIDS2017 原始 CSV 抽样，走 /api/detect/batch 灌入数据库。

用法（先确保服务已启动）：
    python deploy/seed_demo.py --data-dir D:/Python_Work/MachineLearningCVE
    python deploy/seed_demo.py --per-class 6 --spread-days 7

说明：
- 样本来自 CICIDS2017 公开数据集，不是编造的特征
- --spread-days 只改 create_time / created_at 两个时间字段，把记录随机分布到过去 N 天，
  目的是让大屏趋势图有曲线可看；特征值与预测结果一律不动。
  答辩时如需说明数据来源，直接讲这一步即可。
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.api.impute import load_fill_values  # noqa: E402
from src.common.contracts import FEATURE_ORDER, RAW_DATA_DIR  # noqa: E402

DEFAULT_API = "http://127.0.0.1:8000"


def collect(data_dir: Path, per_class: int, nrows: int) -> list[dict[str, float]]:
    """逐文件读前 nrows 行，每类最多取 per_class 条。"""
    if not data_dir.exists():
        raise SystemExit(
            f"数据目录不存在: {data_dir}\n"
            f"用 --data-dir 指向 MachineLearningCVE 的实际位置（原始 CSV 不入库）"
        )

    samples: list[dict[str, float]] = []
    for csv in sorted(data_dir.glob("*.csv")):
        try:
            df = pd.read_csv(csv, nrows=nrows, low_memory=False)
        except Exception as exc:  # noqa: BLE001
            print(f"  跳过 {csv.name}: {exc}")
            continue

        df.columns = [c.strip() for c in df.columns]
        # 补值口径与 B 训练一致：inf -> nan -> 训练集中位数，不能填 0。
        df = df.replace([np.inf, -np.inf], np.nan).fillna(value=load_fill_values())

        label_col = next((c for c in ("Label", " Label", "label") if c in df.columns), None)
        if label_col is None:
            print(f"  跳过 {csv.name}: 找不到标签列")
            continue

        for label, group in df.groupby(label_col):
            picked = group.head(per_class)
            for _, row in picked.iterrows():
                samples.append({k: float(row[k]) for k in FEATURE_ORDER})
            print(f"  {csv.name[:28]:30} {str(label).strip():28} +{len(picked)}")

    return samples


def post_batch(api: str, items: list[dict], batch_size: int) -> tuple[int, int]:
    """分批调 /api/detect/batch，返回 (总条数, 判为攻击的条数)。"""
    total = attack = 0
    for i in range(0, len(items), batch_size):
        chunk = items[i : i + batch_size]
        payload = {"items": [{"features": f} for f in chunk]}
        req = urllib.request.Request(
            f"{api}/api/detect/batch",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                body = json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"接口返回 {exc.code}: {exc.read()[:300]}") from exc
        total += body["total"]
        attack += body["attack"]
        print(f"  批次 {i // batch_size + 1}: 写入 {body['total']} 条，其中攻击 {body['attack']} 条")
    return total, attack


def spread_time(days: int) -> None:
    """把已有记录的时间随机分布到过去 days 天，仅用于演示展示。"""
    from src.api.db import SessionLocal
    from src.api.models import Alert, FlowRecord

    db = SessionLocal()
    try:
        records = db.query(FlowRecord).all()
        now = datetime.now()
        flow_time: dict[int, datetime] = {}
        for rec in records:
            ts = now - timedelta(
                days=random.randint(0, days - 1),
                hours=random.randint(0, 23),
                minutes=random.randint(0, 59),
            )
            rec.create_time = ts
            flow_time[rec.id] = ts
        for alert in db.query(Alert).all():
            ts = flow_time.get(alert.flow_id)
            if ts:
                alert.created_at = ts
        db.commit()
        print(f"  已把 {len(records)} 条记录的时间分布到过去 {days} 天")
    finally:
        db.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="灌入演示数据")
    ap.add_argument("--data-dir", type=Path, default=RAW_DATA_DIR)
    ap.add_argument("--api", default=DEFAULT_API)
    ap.add_argument("--per-class", type=int, default=6, help="每个文件每个类别抽几条")
    ap.add_argument("--nrows", type=int, default=20000, help="每个文件先读多少行")
    ap.add_argument("--batch-size", type=int, default=100)
    ap.add_argument("--spread-days", type=int, default=0, help=">0 时把时间分布到过去 N 天")
    args = ap.parse_args()

    print(f"读取数据: {args.data_dir}")
    samples = collect(args.data_dir, args.per_class, args.nrows)
    if not samples:
        raise SystemExit("没有抽到任何样本")

    print(f"\n共抽到 {len(samples)} 条，开始写入 {args.api}")
    total, attack = post_batch(args.api, samples, args.batch_size)
    print(f"\n完成: 写入 {total} 条，判为攻击 {attack} 条")

    if args.spread_days > 0:
        print("\n打散时间分布（仅演示用）：")
        spread_time(args.spread_days)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
