# -*- coding: utf-8 -*-
"""接口性能压测：产出报告 §6.1「并发与性能」所需的实测数据。

设计要点：
- 不依赖 B 的 clean.parquet / 测试集 CSV。压测测的是**接口耗时**，与标签无关，
  因此用全 0 的 68 维向量即可，模型照样走完整的 predict_proba 路径。
- 分两层测：
  1) 进程内直调 detector，测纯推理耗时（排除 HTTP/DB 开销）
  2) 走 HTTP 打 /api/detect/single，测端到端耗时（含落库）
  这样报告里能区分「模型慢」还是「接口慢」。
- 落库会写 flow_records，压测默认 --no-db 只测推理；要测端到端才写库并给出清理方式。

用法：
    # 只测推理（不写库，最快）
    python scripts/perf_test.py --mode infer --n 1000

    # 测端到端（需先启动服务）
    python scripts/perf_test.py --mode http --n 1000

    # 批量接口
    python scripts/perf_test.py --mode batch --rows 500 --repeat 3
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402

from src.common.contracts import FEATURE_ORDER  # noqa: E402

N_FEATURES = len(FEATURE_ORDER)


def _percentile(values: list[float], p: float) -> float:
    """线性插值分位数，不引入 numpy 依赖。"""
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def _summary(label: str, costs: list[float]) -> dict:
    return {
        "scene": label,
        "n": len(costs),
        "min_ms": round(min(costs), 2),
        "p50_ms": round(statistics.median(costs), 2),
        "p95_ms": round(_percentile(costs, 95), 2),
        "p99_ms": round(_percentile(costs, 99), 2),
        "max_ms": round(max(costs), 2),
        "mean_ms": round(statistics.fmean(costs), 2),
    }


def run_infer(n: int) -> dict:
    """进程内直调模型，测纯推理耗时。"""
    from src.api.detector import detector

    detector.load()
    frame = pd.DataFrame([[0.0] * N_FEATURES], columns=FEATURE_ORDER)

    # 预热，避免首次调用的模型内部初始化混进统计
    for _ in range(10):
        detector.detect(frame)

    costs: list[float] = []
    for _ in range(n):
        t0 = time.perf_counter()
        detector.detect(frame)
        costs.append((time.perf_counter() - t0) * 1000)

    # 批量：一次调用 500 行，测吞吐
    batch = pd.DataFrame([[0.0] * N_FEATURES] * 500, columns=FEATURE_ORDER)
    t0 = time.perf_counter()
    detector.detect(batch)
    batch_ms = (time.perf_counter() - t0) * 1000

    return {
        "mode": "infer",
        "n_features": N_FEATURES,
        "single": _summary("推理（进程内直调）", costs),
        "batch_500": {
            "scene": "推理（500 行一次调用）",
            "total_ms": round(batch_ms, 2),
            "per_row_ms": round(batch_ms / 500, 3),
            "rows_per_sec": round(500 / (batch_ms / 1000), 1),
        },
    }


def _post(path: str, payload: dict, timeout: int = 120) -> dict:
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:8000{path}",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def run_http(n: int) -> dict:
    """走 HTTP 打单条检测，测端到端（含落库）。"""
    payload = {"values": [0.0] * N_FEATURES}

    for _ in range(5):
        _post("/api/detect/single", payload)

    costs: list[float] = []
    flow_ids: list[int | None] = []
    for _ in range(n):
        t0 = time.perf_counter()
        out = _post("/api/detect/single", payload)
        costs.append((time.perf_counter() - t0) * 1000)
        flow_ids.append(out.get("flow_id"))

    persisted = sum(1 for x in flow_ids if x is not None)
    return {
        "mode": "http",
        "single": _summary("单条检测（HTTP 端到端）", costs),
        "persist_ok": f"{persisted}/{n}",
        "note": f"压测写入了 {persisted} 条 flow_records，可用 deploy/cleanup_perf_rows.py 清理",
    }


def run_batch(rows: int, repeat: int) -> dict:
    """批量接口：一次提交 rows 行。"""
    items = [{"values": [0.0] * N_FEATURES} for _ in range(rows)]

    results = []
    for i in range(repeat):
        t0 = time.perf_counter()
        try:
            out = _post("/api/detect/batch", {"items": items}, timeout=600)
            cost = (time.perf_counter() - t0) * 1000
            results.append(
                {
                    "round": i + 1,
                    "rows": out.get("total"),
                    "total_ms": round(cost, 2),
                    "per_row_ms": round(cost / rows, 3),
                    "rows_per_sec": round(rows / (cost / 1000), 1),
                    "ok": True,
                }
            )
        except Exception as exc:  # noqa: BLE001 - 压测要记录失败而不是中断
            results.append({"round": i + 1, "ok": False, "error": str(exc)[:200]})

    return {"mode": "batch", "rows_per_round": rows, "rounds": results}


def main() -> int:
    ap = argparse.ArgumentParser(description="接口性能压测")
    ap.add_argument("--mode", choices=["infer", "http", "batch"], required=True)
    ap.add_argument("--n", type=int, default=1000, help="http/infer 的调用次数")
    ap.add_argument("--rows", type=int, default=500, help="batch 每轮行数")
    ap.add_argument("--repeat", type=int, default=3, help="batch 轮数")
    ap.add_argument("--out", type=str, default=None, help="结果写入的 JSON 路径")
    args = ap.parse_args()

    if args.mode == "infer":
        result = run_infer(args.n)
    elif args.mode == "http":
        result = run_http(args.n)
    else:
        result = run_batch(args.rows, args.repeat)

    text = json.dumps(result, ensure_ascii=False, indent=2)
    print(text)

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"\n已写入 {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
