# 部署说明

两种方式任选其一。**SQL 脚本是标准 MySQL 8 语法，不依赖 Docker**——Docker 只是替你装了一个 MySQL。

---

## 方式一：Docker（推荐，一条命令）

```bash
cp deploy/.env.example deploy/.env          # 首次需要，按需改密码
docker compose -f deploy/docker-compose.yml up -d
```

compose 会自动完成三件事：拉取 `mysql:8.0`、创建数据库 `ntad` 与账号 `ntad`、把 `init.sql` 挂载到 `/docker-entrypoint-initdb.d` 自动执行。

验证：

```bash
docker exec ntad-mysql mysql -untad -p$(grep MYSQL_PASSWORD deploy/.env | cut -d= -f2) -e "USE ntad; SHOW TABLES;"
```

应看到 7 张表：`users` `attack_types` `flow_records` `alerts` `model_info` `detection_stats` `operation_logs`。

---

## 方式二：已有 MySQL 8.0（不需要 Docker）

### 1. 建账号

**`init.sql` 会自己建库和表，但不会建 MySQL 账号**——账号原本由 compose 的环境变量代劳，手动安装时必须自己建：

```sql
CREATE USER 'ntad'@'%' IDENTIFIED BY '换成你自己的密码';
GRANT ALL PRIVILEGES ON ntad.* TO 'ntad'@'%';
FLUSH PRIVILEGES;
```

> 若你的 MySQL 只允许本机连接，把 `'%'` 换成 `'localhost'`。

### 2. 导入表结构

```bash
mysql -u root -p < deploy/init.sql
```

脚本第一句是 `CREATE DATABASE IF NOT EXISTS ntad`，所以**库不用预先建**。导入后会得到 7 张表、14 条攻击类型字典，以及一个初始管理员 `admin / admin123`（**提交前请改掉默认密码**）。

### 3. 配置连接串

复制 `deploy/.env.example` 为 `deploy/.env`，改这三处：

```ini
DATABASE_URL=mysql+pymysql://ntad:你的密码@你的主机:3306/ntad?charset=utf8mb4
```

- `ntad` —— 第 1 步建的账号
- 密码 —— 同上
- 主机端口 —— 本机是 `127.0.0.1:3306`；连别人的库就换成对应地址

`?charset=utf8mb4` **不能删**：攻击类型里有中文族名，也有 `Web Attack` 的 U+FFFD 替换字符，字符集不对会变成乱码。

### 4. 验证

```bash
python deploy/seed_demo.py --data-dir D:/Python_Work/MachineLearningCVE --per-class 2 --nrows 20000
```

能跑通就说明表结构、字符集、连接串全对。若报 `Access denied` 是账号问题，报 `Unknown database` 是 `init.sql` 没导入。

---

## 启动服务

```bash
python -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000
```

看到 `Application startup complete` 后访问：

| 地址 | 内容 |
|---|---|
| http://127.0.0.1:8000/ | 可视化大屏 |
| http://127.0.0.1:8000/flows.html | 检测记录 |
| http://127.0.0.1:8000/model.html | 模型指标 |
| http://127.0.0.1:8000/simulate.html | 实时接收 |
| http://127.0.0.1:8000/batch.html | 批量检测（CSV） |
| http://127.0.0.1:8000/logs.html | 操作日志（仅 admin） |
| http://127.0.0.1:8000/docs | 接口文档（可在线试调） |

---

## 常见问题

**`Invalid default value for 'status'`（错误码 1067）**

`init.sql` 开头缺 `SET NAMES utf8mb4`。本脚本已包含这一句；若你改过脚本，确认它还在。

**`Access denied for user 'ntad'`**

账号没建，或密码与 `.env` 不一致。回到方式二第 1 步。

**`Unknown database 'ntad'`**

`init.sql` 没有完整导入。重新执行 `mysql -u root -p < deploy/init.sql`。

**表建了一半**

`init.sql` 中途报错会留下残缺的表。先 `DROP DATABASE ntad;` 再重新导入。

**演示数据为空**

大屏数字是 0 说明库里没有记录，执行 `python deploy/seed_demo.py` 灌入（需先准备 CICIDS2017 原始 CSV，见下）。

---

## 数据文件说明

原始数据集 `MachineLearningCVE/`（8 个 CSV，844 MB）**不入库**，需要自行下载 [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html)。

`clean.parquet`（306 MB，321,049,701 字节，由数据治理模块产出）同样不入库，由小组内部同步。**只有模型训练需要它；运行系统与演示不需要。**

---

## 文件说明

| 文件 | 用途 | 是否入库 |
|---|---|---|
| `init.sql` | 建库、建表、攻击类型字典、初始管理员 | ✅ |
| `docker-compose.yml` | MySQL 8 容器定义 | ✅ |
| `.env.example` | 配置模板（**不含真实密码**） | ✅ |
| `.env` | 实际配置（含密码） | ❌ 被 `.gitignore` 忽略 |
| `seed_demo.py` | 灌入演示数据 | ✅ |
| `export_demo_csv.py` | 从 `flow_records` 导出 68 维特征 CSV，供批量检测演示 | ✅ |
| `demo_data.sql` | 演示数据快照（1443 条检测记录 + 868 条告警等，2.8 MB） | ✅ |
| `export_demo_sql.py` | 从运行中的库重新导出 `demo_data.sql` | ✅ |

---

## 队友快速还原演示现场（无需原始数据集）

`init.sql` 只有表结构和字典，**不含检测记录**。要让大屏、告警、趋势图有数据，执行：

```bash
mysql -u ntad -p ntad < deploy/init.sql          # 建表 + 字典（首次）
mysql -u ntad -p ntad < deploy/demo_data.sql     # 导入演示数据快照
```

导入后启动服务即可看到与 C 侧一致的画面（1443 条记录、868 条告警、10 天统计）。
数据来自 CIC-IDS-2017 公开样本经系统真实推理的结果，时间分布用于演示趋势图。
需要重新生成快照时：`python deploy/export_demo_sql.py`（会覆盖 `demo_data.sql`）。

---

## 批量检测 CSV 演示（不需要 B 的 `clean.parquet`）

批量检测收的是**68 维特征表**（列名与 `FEATURE_ORDER` 一致），不是原始流量 CSV，也不是训练用的 parquet。
库里每条 `flow_records` 本来就存着完整特征，直接导出即可：

```bash
# 先进入项目根目录并激活项目专属 venv（Python 3.13）
cd D:/Python_Work/network-traffic-attack-detection
.venv\Scripts\activate.ps1            # PowerShell；Git Bash 用 source .venv/Scripts/activate
python deploy/export_demo_csv.py     # 生成项目根目录的「批量检测演示样本.csv」（32 行，13 类）
```

然后浏览器打开 http://127.0.0.1:8000/batch.html → 选这个文件 → 上传，即可看到逐行预测与汇总。
也可用 curl 直接调接口：

```bash
curl -H "Content-Type: text/csv" --data-binary @批量检测演示样本.csv \
     http://127.0.0.1:8000/api/detect/batch/csv
```

导入模板也可自己造：带表头的 CSV，包含全部 68 个特征列（多出的列会被忽略，缺失会报错）。
