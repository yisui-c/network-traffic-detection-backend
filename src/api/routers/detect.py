# -*- coding: utf-8 -*-
"""检测接口：单条与批量。

职责边界：
- 推理交给 detector（内部再走 contracts.predict）
- 落库在这里做：检测结果写 flow_records，命中攻击再写一条 alerts
- 落库失败不让检测失败——数据库挂了也要能出结果，只是没有 flow_id
"""
from __future__ import annotations

import io
import logging
import time
from datetime import datetime, timezone
from typing import Any

import pandas as pd
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.api.db import get_db
from src.api.errors import (
    DETECT_CSV_EMPTY,
    DETECT_CSV_ENCODING,
    DETECT_CSV_PARSE,
    DETECT_CSV_TOO_LARGE,
    DETECT_FAILED,
    DETECT_FEATURE_COUNT,
    DETECT_FEATURE_MISSING,
    DETECT_PAYLOAD_EMPTY,
    ApiError,
)
from src.api.detector import detector
from src.api.dict_cache import lookup
from src.api.impute import impute_frame
from src.api.latest import get_latest, set_latest
from src.api.models import Alert, AttackType, FlowRecord
from src.api.table_sync import bump_detection_stats, bump_detection_stats_bulk
from src.api.schemas import (
    BatchDetectIn,
    BatchDetectOut,
    DetectOut,
    DetectResult,
    LatestDetectOut,
    SingleDetectIn,
)
from src.common.contracts import FEATURE_ORDER

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/detect", tags=["检测"])

N_FEATURES = len(FEATURE_ORDER)
MAX_BATCH_ROWS = 500


@router.get("/latest", response_model=LatestDetectOut | None, summary="最近一次模型决策")
def latest_detection() -> LatestDetectOut | None:
    """给首页模型决策面板用；不落库、不参与告警判定。"""
    return get_latest()


@router.get("/samples", summary="取几条历史流量作为检测页样例")
def detect_samples(
    limit: int = Query(default=20, ge=1, le=50), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    """检测页用：68 维特征手输不现实，这里从已有记录里每种标签取一条重放。"""
    labels = db.execute(select(FlowRecord.predict_label).distinct()).scalars().all()
    out: list[dict[str, Any]] = []
    for label in labels:
        rec = db.execute(
            select(FlowRecord)
            .where(FlowRecord.predict_label == label)
            .order_by(FlowRecord.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        if rec is None:
            continue
        out.append(
            {
                "label": rec.predict_label,
                "family": rec.family,
                "features": rec.features,
            }
        )
        if len(out) >= limit:
            break
    return out


def _to_frame(payload: SingleDetectIn) -> tuple[pd.DataFrame, list[str]]:
    """把入参转成 68 列 DataFrame，补缺失值/inf，并返回被忽略的多余列。

    补值口径与 B 训练时一致（训练集中位数），见 src/api/impute.py。
    """
    if payload.features:
        missing = [c for c in FEATURE_ORDER if c not in payload.features]
        if missing:
            raise ApiError(
                422,
                DETECT_FEATURE_MISSING,
                f"缺少 {len(missing)} 个特征: {missing[:8]}"
                + ("..." if len(missing) > 8 else ""),
            )
        ignored = [k for k in payload.features if k not in FEATURE_ORDER]
        return impute_frame(pd.DataFrame([payload.features])), ignored

    if payload.values:
        if len(payload.values) != N_FEATURES:
            raise ApiError(
                422,
                DETECT_FEATURE_COUNT,
                f"values 需要 {N_FEATURES} 个，实际 {len(payload.values)} 个",
            )
        return impute_frame(pd.DataFrame([payload.values], columns=FEATURE_ORDER)), []

    raise ApiError(422, DETECT_PAYLOAD_EMPTY, "features 与 values 至少提供一个")


def _parse_csv(text: str) -> tuple[pd.DataFrame, list[str]]:
    """解析带表头的 CSV：必须覆盖 FEATURE_ORDER 全部 68 列。

    不依赖 python-multipart，所以接口收的是 CSV 原文，不是 multipart 文件。
    """
    try:
        frame = pd.read_csv(io.StringIO(text))
    except Exception as exc:  # noqa: BLE001 - pandas 的异常信息直接给前端
        raise ApiError(422, DETECT_CSV_PARSE, f"CSV 解析失败：{exc}") from exc

    if frame.empty:
        raise ApiError(422, DETECT_CSV_EMPTY, "CSV 没有数据行")
    if len(frame) > MAX_BATCH_ROWS:
        raise ApiError(
            422,
            DETECT_CSV_TOO_LARGE,
            f"单次最多 {MAX_BATCH_ROWS} 行，当前 {len(frame)} 行",
        )

    frame.columns = [str(c).strip() for c in frame.columns]
    missing = [c for c in FEATURE_ORDER if c not in frame.columns]
    if missing:
        raise ApiError(
            422,
            DETECT_FEATURE_MISSING,
            f"CSV 缺少 {len(missing)} 个特征，例如 {missing[:8]}",
        )

    ignored = [c for c in frame.columns if c not in FEATURE_ORDER]
    return impute_frame(frame[FEATURE_ORDER]), ignored


def _persist_bulk(
    db: Session, items: list[SingleDetectIn], frames: list[pd.DataFrame], results: list[dict[str, Any]]
) -> list[tuple[int | None, int | None]]:
    """批量落库：整批一个事务，避免每行两次 commit。

    与原 _persist 的差异只在「提交次数」：
    - 原 _persist 每行 commit 一次，供单条接口用（一条一事务是对的）
    - 本函数整批 flush 一次、commit 一次，供批量接口用

    失败语义也照原设计：落库是旁路，失败不让检测失败，
    整批回滚并返回全 None，但 results 仍然正常返回给调用方。
    """
    out: list[tuple[int | None, int | None]] = [(None, None) for _ in items]
    try:
        # 1) 记录插入前的水位线，之后只按 id > max_before 回读本批记录
        max_before = db.execute(
            select(func.coalesce(func.max(FlowRecord.id), 0))
        ).scalar_one()
        max_alert_before = db.execute(
            select(func.coalesce(func.max(Alert.id), 0))
        ).scalar_one()

        # 2) 一次性插入全部 flow_records
        db.bulk_insert_mappings(
            FlowRecord,
            [
                {
                    "src_ip": item.src_ip,
                    "dst_ip": item.dst_ip,
                    "features": {k: float(v) for k, v in frame.iloc[0].items()},
                    "predict_label": result["label"],
                    "family": result["family"],
                    "confidence": result["confidence"],
                    "is_attack": int(result["is_attack"]),
                }
                for item, frame, result in zip(items, frames, results, strict=True)
            ],
        )
        db.flush()

        # 3) 回读本批 id（id 单调递增，按区间取即与插入顺序一一对应）
        ids = list(
            db.execute(
                select(FlowRecord.id)
                .where(FlowRecord.id > max_before)
                .order_by(FlowRecord.id)
            ).scalars().all()
        )
        if len(ids) != len(items):
            raise RuntimeError(f"回读 id 数量不符：期望 {len(items)}，实际 {len(ids)}")

        # 4) 命中攻击的再插 alerts
        alert_rows: list[dict[str, Any]] = []
        at_map = {
            at.raw_label: at for at in db.execute(select(AttackType)).scalars().all()
        }
        for idx, (flow_id, result) in enumerate(zip(ids, results, strict=True)):
            out[idx] = (flow_id, None)
            if not result["is_attack"]:
                continue
            at = at_map.get(result["label"])
            alert_rows.append(
                {
                    "flow_id": flow_id,
                    "attack_type": at.name if at else result["label"],
                    "severity": at.severity if at else result["risk"],
                }
            )

        if alert_rows:
            db.bulk_insert_mappings(Alert, alert_rows)
            db.flush()
            alert_pairs = db.execute(
                select(Alert.id, Alert.flow_id)
                .where(Alert.id > max_alert_before)
                .order_by(Alert.id)
            ).all()
            flow_to_alert = {fid: aid for aid, fid in alert_pairs}
            for idx, (flow_id, _) in enumerate(out):
                if flow_id is not None and flow_id in flow_to_alert:
                    out[idx] = (flow_id, flow_to_alert[flow_id])

        db.commit()
        bump_detection_stats_bulk(
            db, total=len(items), attack=sum(1 for r in results if r["is_attack"])
        )
        return out
    except Exception as exc:  # noqa: BLE001 - 落库是旁路，不能拖垮推理
        db.rollback()
        logger.warning("批量检测结果落库失败: %s", exc)
        return [(None, None) for _ in items]


def _build(db: Session, payload: SingleDetectIn, frame: pd.DataFrame, result: dict[str, Any]) -> tuple[FlowRecord, Alert | None]:
    """只构造 ORM 对象，不提交——由调用方决定单条提交还是整批提交。"""
    record = FlowRecord(
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        features={k: float(v) for k, v in frame.iloc[0].items()},
        predict_label=result["label"],
        family=result["family"],
        confidence=result["confidence"],
        is_attack=int(result["is_attack"]),
    )
    db.add(record)

    alert: Alert | None = None
    if result["is_attack"]:
        # 用 raw_label 反查字典，拿展示名与 severity；查不到就退回契约里的值。
        # 字典是 15 行静态表，走进程内缓存，不再每次查库（见 dict_cache）。
        at = lookup(db, result["label"])
        alert = Alert(
            attack_type=at[0] if at else result["label"],
            severity=at[1] if at else result["risk"],
        )
        # 用关系赋值而不是手填 flow_id：此刻 record 还没 flush，id 还是 None，
        # 交给 SQLAlchemy 在同一次 flush 里按依赖顺序回填外键。
        alert.flow = record
        db.add(alert)

    return record, alert


def _persist(
    db: Session, payload: SingleDetectIn, frame: pd.DataFrame, result: dict[str, Any]
) -> tuple[int | None, int | None]:
    """写 flow_records；命中攻击再写 alerts。失败返回 (None, None) 并记日志。"""
    try:
        record, alert = _build(db, payload, frame, result)
        db.flush()  # 一次 flush 拿到 record.id 与 alert.id（原先要两次）
        record_id, alert_id = record.id, (alert.id if alert is not None else None)
        db.commit()
        bump_detection_stats(db, bool(result["is_attack"]))
        return record_id, alert_id
    except Exception as exc:  # noqa: BLE001 - 落库是旁路，不能拖垮推理
        db.rollback()
        logger.warning("检测结果落库失败: %s", exc)
        return None, None


def _to_detect_result(result: dict[str, Any]) -> DetectResult:
    """把 detector 返回的字典转成 DetectResult。

    降级模式下 result 会多出 degraded / rule_hits 两个键，
    DetectResult 不接受它们（放 Pydantic 的 extra 校验之外），
    所以这里显式挑字段，而不是 **result 直接塞。
    """
    return DetectResult(
        label=result["label"],
        family=result["family"],
        risk=result["risk"],
        confidence=result["confidence"],
        is_attack=result["is_attack"],
    )


@router.post("/single", response_model=DetectOut, summary="单条流量检测")
def detect_single(
    payload: SingleDetectIn,
    db: Session = Depends(get_db),
    include_proba: bool = Query(
        default=False, description="是否附带各类别概率分布（仅演示用，默认关闭）"
    ),
) -> DetectOut:
    frame, ignored = _to_frame(payload)
    started = time.perf_counter()
    try:
        # result 仍以 contracts.predict() 为准；proba 只用于展示模型判断过程。
        result = detector.detect(frame)[0]
        proba_all = detector.detect_with_proba(frame)[0]
    except ValueError as exc:
        raise ApiError(422, DETECT_FAILED, str(exc)) from exc
    cost_ms = round((time.perf_counter() - started) * 1000, 2)

    flow_id, alert_id = _persist(db, payload, frame, result)
    model_version = str(detector.meta().get("stem") or detector.stem)
    set_latest(
        {
            "result": result,
            "probabilities": proba_all,
            "flow_id": flow_id,
            "alert_id": alert_id,
            "cost_ms": cost_ms,
            "model_version": model_version,
            "source": payload.source,
            "sample_id": payload.sample_id,
            "degraded": bool(result.get("degraded", False)),
            "rule_hits": result.get("rule_hits", []),
            "created_at": datetime.now(timezone.utc),
        }
    )
    return DetectOut(
        result=_to_detect_result(result),
        flow_id=flow_id,
        alert_id=alert_id,
        ignored_columns=ignored,
        probabilities=proba_all if include_proba else None,
        degraded=bool(result.get("degraded", False)),
        rule_hits=result.get("rule_hits", []),
    )


@router.post("/batch", response_model=BatchDetectOut, summary="批量检测（JSON 数组）")
def detect_batch(payload: BatchDetectIn, db: Session = Depends(get_db)) -> BatchDetectOut:
    frames: list[pd.DataFrame] = []
    ignored_all: list[list[str]] = []
    for item in payload.items:
        frame, ignored = _to_frame(item)
        frames.append(frame)
        ignored_all.append(ignored)

    merged = pd.concat(frames, ignore_index=True)
    try:
        results = detector.detect(merged)
    except ValueError as exc:
        raise ApiError(422, DETECT_FAILED, str(exc)) from exc

    # 整批一个事务落库（原实现每行两次 commit，500 行即 1000 次提交）
    persisted = _persist_bulk(db, payload.items, frames, results)

    outs: list[DetectOut] = []
    for result, (flow_id, alert_id), ignored in zip(
        results, persisted, ignored_all, strict=True
    ):
        outs.append(
            DetectOut(
                result=_to_detect_result(result),
                flow_id=flow_id,
                alert_id=alert_id,
                ignored_columns=ignored,
                degraded=bool(result.get("degraded", False)),
                rule_hits=result.get("rule_hits", []),
            )
        )

    return BatchDetectOut(
        total=len(outs),
        attack=sum(1 for o in outs if o.result.is_attack),
        results=outs,
    )


@router.post(
    "/batch/csv",
    response_model=BatchDetectOut,
    summary="批量检测（CSV 原文，Content-Type: text/csv）",
)
async def detect_batch_csv(
    request: Request, db: Session = Depends(get_db)
) -> BatchDetectOut:
    """接收带表头的 CSV 原文，避免引入 python-multipart 依赖。

    用法：
        curl --data-binary @flows.csv -H "Content-Type: text/csv" \\
             http://127.0.0.1:8000/api/detect/batch/csv
    """
    raw = await request.body()
    if not raw:
        raise ApiError(422, DETECT_CSV_EMPTY, "CSV 内容为空")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw.decode("gb18030")
        except UnicodeDecodeError as exc:
            raise ApiError(422, DETECT_CSV_ENCODING, "CSV 编码需为 UTF-8 或 GB18030") from exc

    frame, ignored = _parse_csv(text)
    try:
        results = detector.detect(frame)
    except ValueError as exc:
        raise ApiError(422, DETECT_FAILED, str(exc)) from exc

    outs: list[DetectOut] = []
    items: list[SingleDetectIn] = []
    frames: list[pd.DataFrame] = []
    for i in range(len(results)):
        row = frame.iloc[[i]]
        features = {k: float(row.iloc[0][k]) for k in FEATURE_ORDER}
        items.append(SingleDetectIn(features=features))
        frames.append(row)

    persisted = _persist_bulk(db, items, frames, results)

    for result, (flow_id, alert_id) in zip(results, persisted, strict=True):
        outs.append(
            DetectOut(
                result=_to_detect_result(result),
                flow_id=flow_id,
                alert_id=alert_id,
                ignored_columns=ignored,
                degraded=bool(result.get("degraded", False)),
                rule_hits=result.get("rule_hits", []),
            )
        )

    return BatchDetectOut(
        total=len(outs),
        attack=sum(1 for o in outs if o.result.is_attack),
        results=outs,
    )
