# -*- coding: utf-8 -*-
"""静态约束测试：展示层不能自己造流量，也不能提前暴露攻击类型。

跑法：
    ntad
    pytest tests/test_realtime_receiver.py -v
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "src" / "web"


def test_simulate_page_is_receiver_only() -> None:
    html = (WEB / "simulate.html").read_text(encoding="utf-8")
    assert "实时接收显示器" in html
    assert "/api/sim/start" not in html
    assert "/api/sim/stop" not in html
    assert "开始注入" not in html
    assert "192.168." not in html
    assert "10.0.0." not in html
    assert "/api/flows?since_id=" in html
    assert "起始记录编号" in html
    assert "loadRange(" in html
    assert "fetchAllSince(" in html
    assert "from current latest" not in html


def test_index_page_has_no_attack_buttons() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    assert "/api/detect/samples" not in html
    assert "点击按钮模拟一条流量" not in html
    assert "192.168.1.100" not in html
    assert "10.0.0.5" not in html
    assert "网页不再选择攻击类型" not in html
    assert "外部发生器推送 · 页面只读展示" not in html
    assert "模型决策面板" in html
    assert "/api/detect/latest" in html


def test_pages_do_not_display_ip_fields() -> None:
    for name in ("index.html", "flows.html", "simulate.html", "model.html", "login.html"):
        html = (WEB / name).read_text(encoding="utf-8")
        assert "src_ip" not in html, name
        assert "dst_ip" not in html, name
        assert "来源 IP" not in html, name
        assert "目标 IP" not in html, name


def test_old_simulator_is_removed() -> None:
    assert not (ROOT / "src" / "api" / "routers" / "sim.py").exists()
    app_py = (ROOT / "src" / "api" / "app.py").read_text(encoding="utf-8")
    assert "routers import" in app_py
    assert "sim.router" not in app_py
    assert "/api/sim" not in app_py


def test_model_page_labels_metrics_as_offline() -> None:
    html = (WEB / "model.html").read_text(encoding="utf-8")
    assert "离线测试集快照" in html
    assert "离线测试集结果，不随实时流量更新" in html
    assert "预测类型" in html
    assert "真实类型" in html
    assert "XSS 子类精确召回较低" in html
    assert "仅 3/130 被判为正常" in html
    assert "Web Attack 族级召回 98.83%" in html
    assert "离线测试集（共" in html
    assert "测试样本" in html


def test_batch_page_uploads_csv_to_batch_endpoint() -> None:
    html = (WEB / "batch.html").read_text(encoding="utf-8")
    assert "/api/detect/batch/csv" in html
    assert "Content-Type" in html and "text/csv" in html
    assert "type=\"file\"" in html
    assert "单次最多 500 行" in html
    index = (WEB / "index.html").read_text(encoding="utf-8")
    assert 'href="/batch.html"' in index


def test_train_endpoint_is_registration_only() -> None:
    model = (ROOT / "src" / "api" / "routers" / "model.py").read_text(encoding="utf-8")
    assert "登记训练任务（A 离线执行）" in model
    assert "训练任务已登记" in model
    assert "触发训练（异步）" not in model


def test_side_tables_are_wired() -> None:
    app_py = (ROOT / "src" / "api" / "app.py").read_text(encoding="utf-8")
    detect_py = (ROOT / "src" / "api" / "routers" / "detect.py").read_text(encoding="utf-8")
    assert "sync_model_info" in app_py
    assert "refresh_detection_stats" in app_py
    assert "bump_detection_stats" in detect_py
    assert (ROOT / "src" / "api" / "table_sync.py").exists()


def test_index_alerts_use_attack_filter_link() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    assert "/flows.html?is_attack=true" in html
    assert "/api/alerts?limit=5" in html
    assert "id=\"alertMask\"" not in html
    assert "loadModal(" not in html
    assert "openModal(" not in html


def test_flows_page_groups_features_and_reads_attack_filter() -> None:
    html = (WEB / "flows.html").read_text(encoding="utf-8")
    assert "按特征族分组" in html
    assert "按特征族查看本条样本取值，便于快速定位。" in html
    assert "异常偏离提示" not in html
    assert "不等于因果归因" not in html
    assert "params.get('is_attack')" in html


def test_flows_page_has_model_probability_panel_without_version() -> None:
    html = (WEB / "flows.html").read_text(encoding="utf-8")
    assert "模型判断概率" in html
    assert "与第二名差距" in html
    assert "不是 68 维输入特征" in html
    assert "模型版本" not in html


def test_role_ui_and_admin_logs() -> None:
    index = (WEB / "index.html").read_text(encoding="utf-8")
    assert "roleBanner" in index
    assert "logsNav" in index
    assert "只读用户" in index
    assert "管理员" in index
    assert "当前角色只读，告警处置需管理员登录" in index

    logs = (WEB / "logs.html").read_text(encoding="utf-8")
    assert "需要管理员权限" in logs
    assert "/api/logs" in logs
    assert "操作日志" in logs

    alerts = (ROOT / "src" / "api" / "routers" / "alerts.py").read_text(encoding="utf-8")
    assert "require_admin" in alerts
    assert "optional_user" not in alerts
