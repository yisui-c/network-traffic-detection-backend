# -*- coding: utf-8 -*-
"""接口的请求/响应模型。

入参严格校验到字段级，出参统一结构，前端只认这一套。
"""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str


class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterIn(BaseModel):
    """注册只允许创建 viewer 账号，管理员由 init.sql 预置。

    否则任何人都能通过注册接口拿到 admin 权限。
    """

    username: str = Field(
        ..., min_length=3, max_length=32, pattern="^[A-Za-z0-9_]+$",
        description="3~32 位，仅字母、数字、下划线",
    )
    password: str = Field(..., min_length=6, max_length=64, description="至少 6 位")


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class SingleDetectIn(BaseModel):
    """单条检测入参：features 与 values 二选一。"""

    features: dict[str, float] | None = Field(
        default=None, description="按列名给出特征，必须覆盖 FEATURE_ORDER 全部 68 列"
    )
    values: list[float] | None = Field(
        default=None, description="按 FEATURE_ORDER 顺序给出 68 个值"
    )
    src_ip: str | None = Field(default=None, max_length=45, description="来源 IP，兼容旧调用方；展示层不显示")
    dst_ip: str | None = Field(default=None, max_length=45, description="目标 IP，兼容旧调用方；展示层不显示")
    source: str | None = Field(
        default=None, max_length=80, description="流量来源标识，仅用于展示，不落库"
    )
    sample_id: int | None = Field(
        default=None, ge=0, description="发生器样本编号，仅用于展示，不落库"
    )


class BatchDetectIn(BaseModel):
    """批量检测（JSON 数组形式；文件上传版本待补 python-multipart）。"""

    items: list[SingleDetectIn] = Field(..., min_length=1, max_length=500)


class DetectResult(BaseModel):
    label: str = Field(description="contracts.LABELS 之一")
    family: str = Field(description="中文族名")
    risk: str = Field(description="低 / 中 / 高")
    confidence: float
    is_attack: bool


class DetectOut(BaseModel):
    result: DetectResult
    flow_id: int | None = Field(default=None, description="写入 flow_records 的主键")
    alert_id: int | None = Field(default=None, description="命中攻击时生成的告警主键")
    ignored_columns: list[str] = Field(default_factory=list)
    probabilities: dict[str, float] | None = Field(
        default=None, description="可选：模型在各类别上的完整概率分布，仅演示用"
    )
    degraded: bool = Field(
        default=False,
        description="true 表示模型不可用，本结论来自降级规则判定而非模型",
    )
    rule_hits: list[dict] = Field(
        default_factory=list,
        description="降级模式下命中的规则明细（code / reason / confidence）",
    )


class LatestDetectOut(BaseModel):
    """最近一次单条检测的完整决策信息，供首页模型决策面板展示。"""

    result: DetectResult
    probabilities: dict[str, float]
    flow_id: int | None
    alert_id: int | None
    cost_ms: float
    model_version: str
    source: str | None = None
    sample_id: int | None = None
    degraded: bool = Field(
        default=False,
        description="true 表示本条结论来自降级规则判定，不是模型输出",
    )
    rule_hits: list[dict] = Field(default_factory=list)
    created_at: datetime


class BatchDetectOut(BaseModel):
    total: int
    attack: int
    results: list[DetectOut]


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    flow_id: int | None
    attack_type: str
    severity: str
    status: str
    created_at: datetime
    handle_time: datetime | None


class AlertPage(BaseModel):
    total: int
    items: list[AlertOut]


class FlowDetail(BaseModel):
    """一条检测记录的完整信息，含 68 维原始入模特征。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    src_ip: str | None
    dst_ip: str | None
    predict_label: str
    family: str
    confidence: float
    is_attack: bool
    create_time: datetime
    features: dict[str, float]


class FlowPage(BaseModel):
    total: int
    items: list[FlowDetail]


class FlowDecisionOut(BaseModel):
    """历史记录详情里的模型概率复算结果。"""

    flow_id: int
    result: DetectResult
    probabilities: dict[str, float]
    top1: str
    top2: str
    margin: float
    cost_ms: float
    recomputed: bool = True


class AlertDetail(AlertOut):
    flow: FlowDetail | None = None


class LogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    action: str
    target_type: str | None = None
    target_id: int | None = None
    detail: str | None = None
    create_time: datetime


class LogPage(BaseModel):
    total: int
    items: list[LogOut]


class AlertHandleIn(BaseModel):
    """告警处置。status 只允许这三种，写别的值会污染列表筛选。"""

    status: str = Field(default="已处理", pattern="^(未处理|已处理|忽略)$")


class FamilyCount(BaseModel):
    family: str
    count: int
    is_attack: bool


class TrendPoint(BaseModel):
    date: str
    total: int
    attack: int


class StatsOverview(BaseModel):
    total_flows: int
    attack_flows: int
    benign_flows: int
    attack_rate: float
    pending_alerts: int
    by_family: list[FamilyCount]
    trend: list[TrendPoint]
