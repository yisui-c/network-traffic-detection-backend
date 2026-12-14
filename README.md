# 企业网络流量攻击检测系统 · 后端与前端

个人负责部分的代码归档（小组项目，3 人协作）。原项目仓库由组长维护、为私有仓库，本仓库仅存放本人承担的开发内容，便于展示与面试演示。

## 我负责的部分（软件开发工程师，工作量约 32%）

- `src/api/` — FastAPI 后端服务：检测、告警、统计、审计等 19 个 REST 路由；模型单例加载、特征契约校验；模型不可用时降级为可解释阈值规则（`fallback.py`）；JWT 登录与角色鉴权。
- `src/web/` — 7 个前端页面（态势大屏、检测、批量检测、检测记录、审计日志、模型指标、登录），ECharts 可视化。
- `deploy/` — MySQL 建表脚本、演示数据、Docker 与手动部署配置、数据导出脚本。
- `tests/` — 66 项测试（pytest），含检测、降级规则、鉴权、数据库一致性与并发性能测试。

## 关于 `src/common/contracts.py`

该文件由组长（算法工程师）维护，定义 68 维特征顺序、标签映射与模型文件契约，**本人仅只读引用**，未做修改。此处附带仅为保证本仓库代码可独立运行。数据集、训练代码与模型文件属于组长/数据工程师，未包含在本仓库。

## 本地运行

```bash
pip install -r requirements.txt
# 按 deploy/README.md 启动 MySQL 并导入 deploy/init.sql
python -m src.api.app
# 浏览器打开 http://127.0.0.1:8000
```

`deploy/.env` 含数据库密码与 JWT 密钥，**不会也不需要提交**；请从 `deploy/.env.example` 复制后自行填写。

## 技术栈

Python 3.13 · FastAPI · SQLAlchemy · MySQL · LightGBM（模型服务化接入）· pytest · ECharts
