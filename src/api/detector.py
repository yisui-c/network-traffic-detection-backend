# -*- coding: utf-8 -*-
"""模型服务：把 A 的 joblib 包成进程内单例，供接口调用。

设计要点：
- 模型 17MB，只在启动时加载一次，之后并发只读，不加锁
- 判定结果走 contracts.predict()，不自己调 predict_proba，
  避免绕开 classes_ 反查逻辑导致标签错位
- detect_with_proba() 是唯一例外：只为「展示模型判断依据」读完整概率分布，
  仍按同样的 classes_ 规则反查标签，不参与落库和告警判定
- 特征顺序由 contracts.FEATURE_ORDER 强制，缺列直接报错而不是补 0
"""
from __future__ import annotations

import logging
import threading
import warnings
from typing import Any

import pandas as pd

from src.api import fallback
from src.common.contracts import (
    FAMILY,
    FEATURE_ORDER,
    RISK,
    load_bundle,
    predict,
)

logger = logging.getLogger(__name__)

DEFAULT_MODEL_STEM = "lgbm_v1"


class Detector:
    """模型单例。线程安全的一次性加载。"""

    def __init__(self, stem: str = DEFAULT_MODEL_STEM) -> None:
        self.stem = stem
        self._bundle: dict[str, Any] | None = None
        self._lock = threading.Lock()
        # 模型不可用时的降级原因；为 None 表示走正常模型路径
        self.fallback_reason: str | None = None

    def load(self) -> dict[str, Any]:
        """加载模型；已加载则直接返回。首次调用会读 17MB 文件。"""
        with self._lock:
            if self._bundle is None:
                self._bundle = load_bundle(self.stem)
            return self._bundle

    def try_load(self) -> bool:
        """尝试加载，失败不抛异常，改为记录降级原因。

        供启动时使用：模型缺失不该让进程起不来，
        而应让服务以降级模式继续提供规则判定。
        """
        try:
            self.load()
            self.fallback_reason = None
            return True
        except Exception as exc:  # noqa: BLE001 - 任何加载失败都走降级
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            logger.warning("模型加载失败，转入规则降级: %s", self.fallback_reason)
            return False

    @property
    def loaded(self) -> bool:
        return self._bundle is not None

    @property
    def degraded(self) -> bool:
        """当前是否处于降级状态（模型未加载成功）。"""
        return self._bundle is None

    def meta(self) -> dict[str, Any]:
        """模型元信息，供 /api/model/metrics 使用。

        降级状态下返回占位信息而不抛异常：前端调指标接口时
        应当看到「模型不可用」的明确状态，而不是一个 500。
        """
        if self.degraded:
            return {
                "stem": self.stem,
                "trained_at": None,
                "n_features": len(FEATURE_ORDER),
                "n_labels": 0,
                "metrics": {},
                "degraded": True,
                "fallback_reason": self.fallback_reason,
            }

        try:
            b = self.load()
        except Exception as exc:  # noqa: BLE001 - 读取失败同样降级返回
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            return {
                "stem": self.stem,
                "trained_at": None,
                "n_features": len(FEATURE_ORDER),
                "n_labels": 0,
                "metrics": {},
                "degraded": True,
                "fallback_reason": self.fallback_reason,
            }

        return {
            "stem": b.get("stem", self.stem),
            "trained_at": b.get("trained_at"),
            "n_features": len(b.get("features", [])),
            "n_labels": len(b.get("labels", [])),
            "metrics": b.get("metrics", {}),
        }

    def detect(self, df: pd.DataFrame) -> list[dict[str, Any]]:
        """对一批特征做推理。

        df 必须包含 FEATURE_ORDER 的全部列（可以是超集）。
        返回每行的标签、中文族名、风险等级、置信度。

        降级行为：模型未加载成功时不抛异常，改用 fallback 的阈值规则判定，
        结果带 `degraded=True` 与 `rule_hits`。特征缺失仍然报错——
        那是调用方的入参问题，与模型是否可用无关。
        """
        missing = [c for c in FEATURE_ORDER if c not in df.columns]
        if missing:
            raise ValueError(
                f"缺少 {len(missing)} 个必需特征，例如 {missing[:5]}。"
                f"完整列表见 src/common/contracts.py 的 FEATURE_ORDER。"
            )

        # 降级路径：模型不可用，用规则保住「能出结论」
        if self.degraded:
            return fallback.detect(df)

        try:
            bundle = self.load()
        except Exception as exc:  # noqa: BLE001 - 加载失败也要降级而不是 500
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            logger.warning("推理时模型不可用，转入规则降级: %s", self.fallback_reason)
            return fallback.detect(df)

        # 严格按训练时的顺序取列，顺序错会静默算错，这里由 predict() 再校验一次
        X = df[FEATURE_ORDER]
        try:
            names, conf = predict(bundle, X)
        except Exception as exc:  # noqa: BLE001 - 推理异常同样降级
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            logger.warning("模型推理失败，转入规则降级: %s", self.fallback_reason)
            return fallback.detect(df)

        results: list[dict[str, Any]] = []
        for name, score in zip(names, conf):
            family = FAMILY.get(name, "未知")
            results.append(
                {
                    "label": name,
                    "family": family,
                    "risk": RISK.get(family, "未知"),
                    "confidence": round(float(score), 6),
                    "is_attack": name != "BENIGN",
                }
            )
        return results

    def detect_with_proba(self, df: pd.DataFrame) -> list[dict[str, float]]:
        """返回每行在全部类别上的概率分布，供前端展示「模型在判断什么」。

        与 detect() 的关系：
        - 判定结果仍以 detect() / contracts.predict() 为准，本方法不参与落库；
        - 标签反查严格照抄 contracts.predict() 的 classes_ 逻辑，不假设 15 列。

        注意：LightGBM 用 numpy 训练，传 DataFrame 会有 feature names 警告，
        列名顺序已由 FEATURE_ORDER 保证，这里按 contracts 的同样方式抑制。
        """
        missing = [c for c in FEATURE_ORDER if c not in df.columns]
        if missing:
            raise ValueError(
                f"缺少 {len(missing)} 个必需特征，例如 {missing[:5]}。"
                f"完整列表见 src/common/contracts.py 的 FEATURE_ORDER。"
            )
        X = df[FEATURE_ORDER]
        # 降级状态下没有模型概率可读；返回空 dict，
        # 由调用方决定是否展示（front-end 拿到空 dict 就不画概率面板）
        if self.degraded:
            return [{} for _ in range(len(df))]

        bundle = self.load()
        with warnings.catch_warnings():
            warnings.filterwarnings(
                "ignore", message=".*does not have valid feature names.*"
            )
            proba = bundle["model"].predict_proba(X)

        labels: list[str] = bundle["labels"]
        classes = getattr(bundle["model"], "classes_", None)
        mapping = (
            list(range(len(labels)))
            if classes is None
            else [int(k) for k in classes]
        )

        out: list[dict[str, float]] = []
        for row in proba:
            if len(mapping) != len(row):
                raise ValueError(
                    f"predict_proba 返回 {len(row)} 列，但 classes_ 有 {len(mapping)} 个，"
                    f"无法确定列与标签的对应关系"
                )
            dist: dict[str, float] = {}
            for j, value in enumerate(row):
                name = labels[mapping[j]]
                dist[name] = round(float(value), 6)
            out.append(dist)
        return out


detector = Detector()
