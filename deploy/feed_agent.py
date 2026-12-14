# -*- coding: utf-8 -*-
"""独立流量发生器：从 B 产出的测试集抽样，推送给检测后端。

用法（先进入项目根目录并激活 .venv，确认服务已启动）：
    python deploy/feed_agent.py --count 30 --interval 1.5
    python deploy/feed_agent.py --count 10 --mode sequential --start 0
    python deploy/feed_agent.py --count 3 --dry-run
    python deploy/feed_agent.py --count 10 --allow-raw --data-dir D:/Python_Work/MachineLearningCVE

设计边界：
- 只读 data/ 与 src/common/contracts.py，不修改它们；
- 优先只从 load_clean_data() 返回的测试集取样本，绝不自己 train_test_split；
- 只有显式 --allow-raw 时才用原始 CSV 做本机临时演示，并在输出中明确警告；
- 请求体只带 68 维特征，不带真实 Label，不编造 IP；
- 通过标准 HTTP POST 调 /api/detect/single?include_proba=1；
- 网页不参与产生流量，只负责接收并展示检测结果。
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.api.impute import load_fill_values  # noqa: E402
from src.common.contracts import (  # noqa: E402
    FEATURE_ORDER,
    RAW_DATA_DIR,
    load_clean_data,
)

DEFAULT_API = "http://127.0.0.1:8000"
LOCAL_RAW_DIR = Path(r"D:\Python_Work\MachineLearningCVE")
DEFAULT_RAW_DIR = RAW_DATA_DIR if RAW_DATA_DIR.exists() else LOCAL_RAW_DIR


def select_sample_indices(
    n_rows: int,
    count: int,
    *,
    seed: int = 42,
    mode: str = "random",
    start: int = 0,
) -> list[int]:
    """返回测试集行号；只产生索引，不接触标签。"""
    if n_rows <= 0:
        raise ValueError("测试集为空，无法抽样")
    if count <= 0:
        raise ValueError("count 必须大于 0")

    if mode == "sequential":
        base = start % n_rows
        return [(base + i) % n_rows for i in range(count)]

    if mode != "random":
        raise ValueError(f"未知抽样模式: {mode}")

    rng = random.Random(seed)
    if count <= n_rows:
        return sorted(rng.sample(range(n_rows), count))
    return sorted(rng.choices(range(n_rows), k=count))


def load_raw_pool(
    data_dir: Path | None = None,
    *,
    max_rows_per_file: int = 50_000,
) -> pd.DataFrame:
    """降级演示源：从原始 CSV 读有限行，只保留 FEATURE_ORDER，不带标签。

    这不是 B 的正式测试集，只是本机没有清洗数据时的人工演示兜底。
    """
    base = Path(data_dir) if data_dir is not None else RAW_DATA_DIR
    if not base.exists():
        raise FileNotFoundError(f"原始 CSV 目录不存在: {base}")

    parts: list[pd.DataFrame] = []
    for csv in sorted(base.glob("*.csv")):
        try:
            df = pd.read_csv(csv, nrows=max_rows_per_file, low_memory=False)
        except Exception as exc:  # noqa: BLE001
            print(f"  跳过 {csv.name}: {exc}")
            continue
        df.columns = [str(c).strip() for c in df.columns]
        missing = [c for c in FEATURE_ORDER if c not in df.columns]
        if missing:
            print(f"  跳过 {csv.name}: 缺少 {len(missing)} 个契约特征")
            continue
        parts.append(df[FEATURE_ORDER].copy())
        print(f"  {csv.name[:36]:38} +{len(df)} 行")

    if not parts:
        raise RuntimeError(f"原始 CSV 目录里没有可用样本: {base}")
    return pd.concat(parts, ignore_index=True)


def load_test_source(
    *,
    allow_raw: bool = False,
    data_dir: Path | None = None,
    max_rows_per_file: int = 50_000,
) -> tuple[pd.DataFrame, str]:
    """优先用 B 的测试集；没有时才在显式允许下退回原始 CSV。"""
    try:
        _, test_df = load_clean_data()
        return test_df, "B 产出的正式测试集"
    except FileNotFoundError as exc:
        if not allow_raw:
            raise SystemExit(
                "未找到 B 的清洗测试集（train/test.parquet 或 clean.parquet）。\n"
                "正式演示请向 B 要清洗数据；若只是本机临时演示，可显式加 --allow-raw。\n"
                f"原始错误: {exc}"
            ) from exc

        print("警告：未找到 B 的清洗测试集，正在使用原始 CSV 降级演示源。")
        print("      这不是 B 的正式测试集，答辩口径不能称为“测试集样本”。")
        return (
            load_raw_pool(data_dir, max_rows_per_file=max_rows_per_file),
            "原始 CSV 降级演示源",
        )


def row_to_values(row: pd.Series) -> list[float]:
    """把一行测试样本转成 68 维 values，补值口径与训练一致。"""
    fill = load_fill_values()
    values: list[float] = []
    for col in FEATURE_ORDER:
        raw = row.get(col, np.nan)
        try:
            val = float(raw)
        except (TypeError, ValueError):
            val = float("nan")
        if not math.isfinite(val):
            val = float(fill.get(col, 0.0))
        values.append(val)
    return values


def build_payload(
    values: Iterable[float],
    *,
    source: str | None = None,
    sample_id: int | None = None,
) -> dict[str, Any]:
    """构造单条检测请求体：不带标签、不带 IP。

    source / sample_id 只用于前端展示来源，后端不落库。
    """
    values = list(values)
    if len(values) != len(FEATURE_ORDER):
        raise ValueError(
            f"特征值数量应为 {len(FEATURE_ORDER)}，实际 {len(values)}"
        )
    payload: dict[str, Any] = {"values": values}
    if source:
        payload["source"] = source
    if sample_id is not None:
        payload["sample_id"] = int(sample_id)
    return payload


def post_single(api: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    """POST 单条检测接口，并返回 JSON。"""
    req = urllib.request.Request(
        f"{api.rstrip('/')}/api/detect/single?include_proba=1",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"检测接口返回 {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接检测服务 {api}: {exc.reason}") from exc


def get_current_max_flow_id(api: str, timeout: float) -> int | None:
    """读取当前最大记录编号，方便事后完整回放本轮流量。"""
    req = urllib.request.Request(f"{api.rstrip('/')}/api/flows?limit=1")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - 查询失败不影响推送主流程
        print(f"提示：未能读取当前最大记录编号（{exc}）")
        return None
    items = body.get("items") or []
    if not items:
        return 0
    try:
        return int(items[0]["id"])
    except (KeyError, TypeError, ValueError):
        return None


def format_result(sample_index: int, out: dict[str, Any]) -> str:
    """给终端看的简洁结果，不把标签写进 HTTP 请求。"""
    r = out.get("result") or {}
    probs = out.get("probabilities") or {}
    ranked = sorted(probs.items(), key=lambda kv: kv[1], reverse=True) if probs else []
    top2 = ""
    if len(ranked) >= 2:
        top2 = (
            f" | top2={ranked[1][0]}:{float(ranked[1][1]) * 100:.2f}%"
        )
    return (
        f"外部样本 #{sample_index:<6} "
        f"→ {r.get('label', '-'):<24} "
        f"族={r.get('family', '-'):<8} "
        f"置信度={float(r.get('confidence', 0)) * 100:5.2f}% "
        f"攻击={'是' if r.get('is_attack') else '否'} "
        f"flow_id={out.get('flow_id')} "
        f"alert_id={out.get('alert_id')}{top2}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="从测试集推送外部流量到检测系统")
    parser.add_argument("--api", default=DEFAULT_API, help=f"后端地址，默认 {DEFAULT_API}")
    parser.add_argument("--count", type=int, default=20, help="本次推送条数，默认 20")
    parser.add_argument("--interval", type=float, default=1.5, help="推送间隔秒，默认 1.5")
    parser.add_argument("--seed", type=int, default=42, help="随机种子，默认 42")
    parser.add_argument(
        "--mode", choices=("random", "sequential"), default="random", help="抽样方式"
    )
    parser.add_argument("--start", type=int, default=0, help="sequential 模式起始行，默认 0")
    parser.add_argument("--timeout", type=float, default=30.0, help="单次请求超时秒")
    parser.add_argument(
        "--allow-raw",
        action="store_true",
        help="本机没有 B 的清洗测试集时，允许用原始 CSV 做临时演示（非正式测试集）",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_RAW_DIR,
        help=f"--allow-raw 时的原始 CSV 目录，默认 {DEFAULT_RAW_DIR}",
    )
    parser.add_argument(
        "--max-rows-per-file",
        type=int,
        default=50_000,
        help="--allow-raw 时每个 CSV 最多读取行数，默认 50000",
    )
    parser.add_argument("--dry-run", action="store_true", help="只生成请求体，不发送")
    args = parser.parse_args(argv)

    if args.count <= 0:
        parser.error("--count 必须大于 0")
    if args.interval < 0:
        parser.error("--interval 不能小于 0")

    print("加载流量源（只读）…")
    sample_df, source_name = load_test_source(
        allow_raw=args.allow_raw,
        data_dir=args.data_dir,
        max_rows_per_file=args.max_rows_per_file,
    )
    print(f"数据源：{source_name}，共 {len(sample_df):,} 条。")
    source_code = (
        "b_testset"
        if source_name == "B 产出的正式测试集"
        else "raw_csv_fallback"
    )
    start_id = None if args.dry_run else get_current_max_flow_id(args.api, args.timeout)
    if start_id is not None and not args.dry_run:
        print(f"开始前最大记录编号：{start_id}")
        print(
            f"演示结束后打开 /simulate.html?since={start_id} "
            "可完整回放本轮新增记录。"
        )

    print(f"开始生成 {args.count} 条外部流量。")

    indices = select_sample_indices(
        len(sample_df),
        args.count,
        seed=args.seed,
        mode=args.mode,
        start=args.start,
    )

    ok = 0
    for i, idx in enumerate(indices, start=1):
        values = row_to_values(sample_df.iloc[idx])
        payload = build_payload(values, source=source_code, sample_id=idx)
        if args.dry_run:
            print(f"[dry-run {i}/{args.count}] 样本 #{idx} → {len(values)} 维请求体")
            ok += 1
            continue
        try:
            out = post_single(args.api, payload, args.timeout)
        except RuntimeError as exc:
            print(f"[{i}/{args.count}] 样本 #{idx} 推送失败: {exc}", file=sys.stderr)
            continue
        print(f"[{i}/{args.count}] " + format_result(idx, out))
        ok += 1
        if i < args.count and args.interval:
            time.sleep(args.interval)

    print(f"完成：成功推送 {ok}/{args.count} 条。")
    return 0 if ok == args.count else 1


if __name__ == "__main__":
    raise SystemExit(main())
