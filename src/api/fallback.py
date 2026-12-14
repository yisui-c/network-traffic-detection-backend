# -*- coding: utf-8 -*-
"""模型不可用时的规则降级检测。

为什么需要这一层：
    报告 §4.5 承诺「模型加载失败降级为规则检测」。原先只把错误记进
    `app.state.model_error`，接口仍然抛 500——模型文件丢失时服务等于不可用。
    本模块提供一组可解释的阈值规则，在模型不可用时顶上，保证「能出结论」。

设计边界（重要）：
    - 这是**降级**，不是第二套模型。只判断「像不像攻击」，不细分类别。
      命中即报 `is_attack=True`，`label` 用 `ANOMALOUS_BEHAVIOR` 这个显式占位值，
      与 `contracts.LABELS` 的 15 类区分开，前端一眼能看出「这是规则判的」。
    - 置信度固定上限 0.5（`RULE_CONFIDENCE_CAP`），且不随命中条数升高到 1。
      规则不具备统计学意义，给高置信度是误导。
    - `degraded=True` 必须一路带到响应体，让调用方知道结论来自降级路径。

规则选取原则：
    只用**单条流量的绝对特征**判断，不做需要历史基线的统计（比如"比昨天突增"），
    因为降级场景下没有可靠的历史基线。每条规则都能一句话解释，
    答辩时能说清"为什么这条被判成攻击"。

    阈值来自 CIC-IDS-2017 的常见分布区间，取保守值：
    宁可漏报也不乱报——降级路径的存在意义是"不瞎报"，
    报错了会消耗值班员对整套系统的信任。
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import pandas as pd

logger = logging.getLogger(__name__)

# 降级判定的标签名。故意不用 contracts.LABELS 里的任何值，
# 避免规则结果被误当成模型的多分类结果。
DEGRADED_LABEL = "ANOMALOUS_BEHAVIOR"
DEGRADED_FAMILY = "规则判定"
DEGRADED_RISK = "中"

# 规则命中的置信度上限：规则不是统计模型，不该给出高置信
RULE_CONFIDENCE_CAP = 0.5


@dataclass(frozen=True)
class Rule:
    """一条降级规则。命中即视为可疑。"""

    code: str
    reason: str
    confidence: float


# --- 单特征阈值（保守取值，宁可漏报） ---------------------------------
# 端口扫描：目标端口是常见扫描关注的低位端口，且单流包数极少
SCAN_PORTS = frozenset({21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                        1433, 1521, 3306, 3389, 5432, 6379, 8080, 9200, 27017})

# 洪泛类：包速率极高
FLOOD_PACKETS_PER_SEC = 10_000.0
# 洪泛类：字节速率极高（约 80 Mbps 单流，正常业务流很少达到）
FLOOD_BYTES_PER_SEC = 10_000_000.0
# 大量 SYN 而无 ACK 完成握手，疑似 SYN Flood
SYN_FLOOD_SYN_COUNT = 100


def _num(row: pd.Series, name: str, default: float = 0.0) -> float:
    """安全取数值；缺列或非法值返回 default。"""
    try:
        value = float(row.get(name, default))
    except (TypeError, ValueError):
        return default
    # NaN 与 inf 都视为无效
    if value != value or value in (float("inf"), float("-inf")):
        return default
    return value


def judge_row(row: pd.Series) -> tuple[bool, list[Rule]]:
    """对单条流量做规则判定，返回 (是否命中, 命中规则列表)。"""
    hits: list[Rule] = []

    port = _num(row, "Destination Port")
    pkts_per_sec = _num(row, "Flow Packets/s")
    bytes_per_sec = _num(row, "Flow Bytes/s")
    syn = _num(row, "SYN Flag Count")
    ack = _num(row, "ACK Flag Count")
    fwd_pkts = _num(row, "Total Fwd Packets")

    # 规则 1：高速率洪泛
    if pkts_per_sec >= FLOOD_PACKETS_PER_SEC:
        hits.append(
            Rule("R1_FLOOD_RATE", f"包速率 {pkts_per_sec:.0f} 包/秒，超过洪泛阈值", 0.45)
        )
    if bytes_per_sec >= FLOOD_BYTES_PER_SEC:
        hits.append(
            Rule("R2_FLOOD_BYTES", f"字节速率 {bytes_per_sec:.0f} B/秒，超过洪泛阈值", 0.45)
        )

    # 规则 2：SYN 远多于 ACK，且 SYN 数量大 → 疑似 SYN Flood
    if syn >= SYN_FLOOD_SYN_COUNT and ack == 0:
        hits.append(
            Rule("R3_SYN_FLOOD", f"SYN {syn:.0f} 次且无 ACK 完成握手，疑似 SYN Flood", 0.45)
        )

    # 规则 3：扫描特征——常见服务端口 + 极少的包
    if int(port) in SCAN_PORTS and fwd_pkts <= 2 and pkts_per_sec > 0:
        hits.append(
            Rule("R4_SCAN_LIKE", f"目标端口 {int(port)} 且前向包数仅 {fwd_pkts:.0f}，疑似扫描探测", 0.35)
        )

    return (len(hits) > 0), hits


def detect(df: pd.DataFrame) -> list[dict[str, Any]]:
    """对一批行执行规则判定，返回结构与 Detector.detect() 一致。

    返回的每一项都带 `degraded=True` 与 `rule_hits`，便于前端区分来源。
    """
    results: list[dict[str, Any]] = []
    for _, row in df.iterrows():
        hit, rules = judge_row(row)
        if hit:
            # 多条规则命中时取最高单条置信度，但不超过上限
            confidence = max(r.confidence for r in rules)
            confidence = min(confidence, RULE_CONFIDENCE_CAP)
        else:
            confidence = min(0.5, RULE_CONFIDENCE_CAP)

        results.append(
            {
                "label": DEGRADED_LABEL if hit else "BENIGN",
                "family": DEGRADED_FAMILY if hit else "正常",
                "risk": DEGRADED_RISK if hit else "低",
                "confidence": round(float(confidence), 6),
                "is_attack": hit,
                "degraded": True,
                "rule_hits": [
                    {"code": r.code, "reason": r.reason, "confidence": r.confidence}
                    for r in rules
                ],
            }
        )

    logger.warning("降级规则判定：%d 行，其中 %d 行命中规则", len(df), sum(1 for r in results if r["is_attack"]))
    return results
