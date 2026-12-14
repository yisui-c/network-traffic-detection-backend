# -*- coding: utf-8 -*-
"""把当前库的演示数据导出为 MySQL INSERT 脚本，供队友 clone 后一键还原。

导出范围：flow_records / alerts / detection_stats / operation_logs / model_info
不导出：users（init.sql 已建初始管理员，避免覆盖密码）、attack_types（init.sql 已建字典）

用法：python deploy/export_demo_sql.py [输出路径]
"""
from __future__ import annotations

import json
import sys
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from src.api.db import SessionLocal  # noqa: E402
from src.api.models import (  # noqa: E402
    Alert,
    DetectionStat,
    FlowRecord,
    ModelInfo,
    OperationLog,
)

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "deploy" / "demo_data.sql"


def lit(v: object) -> str:
    """SQL 字面量：None→NULL，字符串转义，JSON 列按 JSON 文本写。"""
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, datetime):
        return "'" + v.strftime("%Y-%m-%d %H:%M:%S") + "'"
    if isinstance(v, date):
        return "'" + v.strftime("%Y-%m-%d") + "'"
    if isinstance(v, dict):
        v = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return "'" + str(v).replace("\\", "\\\\").replace("'", "''") + "'"


def dump_rows(lines: list[str], table: str, cols: list[str], rows: list[tuple]) -> int:
    if not rows:
        return 0
    col_list = ", ".join(f"`{c}`" for c in cols)
    # 单条一行，便于 diff 与查看；1443 条约 2.5 MB
    for row in rows:
        vals = ", ".join(lit(v) for v in row)
        lines.append(f"INSERT INTO `{table}` ({col_list}) VALUES ({vals});")
    lines.append("")
    return len(rows)


db = SessionLocal()
try:
    flows = db.execute(select(FlowRecord).order_by(FlowRecord.id)).scalars().all()
    alerts = db.execute(select(Alert).order_by(Alert.id)).scalars().all()
    stats = db.execute(select(DetectionStat).order_by(DetectionStat.id)).scalars().all()
    logs = db.execute(select(OperationLog).order_by(OperationLog.id)).scalars().all()
    models = db.execute(select(ModelInfo).order_by(ModelInfo.id)).scalars().all()

    lines = [
        "-- 企业网络流量攻击检测系统 · 演示数据",
        "-- 由 deploy/export_demo_sql.py 从运行中的库导出，含检测记录/告警/统计/日志/模型登记。",
        "-- 不含 users（init.sql 已建 admin）与 attack_types（init.sql 已建字典）。",
        "-- 导入方式（先执行 init.sql 建表）：",
        "--   mysql -u ntad -p ntad < deploy/demo_data.sql",
        "-- 数据是 CIC-IDS-2017 公开样本经系统真实推理后的快照，时间分布用于演示趋势图。",
        "SET NAMES utf8mb4;",
        "",
    ]
    n_flow = dump_rows(
        lines, "flow_records",
        ["id", "src_ip", "dst_ip", "features", "predict_label", "family",
         "confidence", "is_attack", "create_time"],
        [(r.id, r.src_ip, r.dst_ip, r.features, r.predict_label, r.family,
          r.confidence, r.is_attack, r.create_time) for r in flows],
    )
    n_alert = dump_rows(
        lines, "alerts",
        ["id", "flow_id", "attack_type", "severity", "status", "created_at", "handle_time"],
        [(r.id, r.flow_id, r.attack_type, r.severity, r.status, r.created_at, r.handle_time)
         for r in alerts],
    )
    n_stat = dump_rows(
        lines, "detection_stats",
        ["id", "stat_date", "total_flows", "attack_flows", "false_alarms"],
        [(r.id, r.stat_date, r.total_flows, r.attack_flows, r.false_alarms) for r in stats],
    )
    n_log = dump_rows(
        lines, "operation_logs",
        ["id", "user_id", "username", "action", "target_type", "target_id", "detail", "create_time"],
        [(r.id, r.user_id, r.username, r.action, r.target_type, r.target_id,
          r.detail, r.create_time) for r in logs],
    )
    n_model = dump_rows(
        lines, "model_info",
        ["id", "name", "version", "accuracy", "f1_macro", "path", "is_active", "create_time"],
        [(r.id, r.name, r.version, r.accuracy, r.f1_macro, r.path, r.is_active, r.create_time)
         for r in models],
    )
finally:
    db.close()

OUT.write_text("\n".join(lines), encoding="utf-8")
print(
    f"导出完成 -> {OUT}\n"
    f"flow_records={n_flow} alerts={n_alert} detection_stats={n_stat} "
    f"operation_logs={n_log} model_info={n_model}\n"
    f"大小 {OUT.stat().st_size / 1024 / 1024:.2f} MB"
)
