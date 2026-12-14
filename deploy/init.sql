-- ============================================================
-- 企业网络流量攻击检测系统 · MySQL 8 初始化脚本
-- 由 docker-compose 挂载到 /docker-entrypoint-initdb.d 自动执行
-- 字符集统一 utf8mb4：标签里有中文族名，也有 Web Attack 的替换字符
-- ============================================================

CREATE DATABASE IF NOT EXISTS ntad
  DEFAULT CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE ntad;

-- 必须显式声明连接字符集：容器初始化时客户端默认可能是 latin1，
-- 那样中文默认值 '未处理' 会被按单字节解释成 9 个字符，超出 VARCHAR(8) 报 1067
SET NAMES utf8mb4;

-- ------------------------------------------------------------
-- 1. users 用户与权限
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  username      VARCHAR(64)     NOT NULL,
  password_hash VARCHAR(255)    NOT NULL,
  role          VARCHAR(16)     NOT NULL DEFAULT 'analyst' COMMENT 'admin / analyst / viewer',
  created_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户信息与权限';

-- 初始管理员：admin / admin123（bcrypt cost=12）
-- 提交前务必改掉默认密码，或改成从环境变量注入
INSERT INTO users (username, password_hash, role) VALUES
  ('admin', '$2b$12$z2IWVtxLzzlkpA5/wDOxzuOVT2ROigf40PSjCqgtAMZvZFAnuGz6e', 'admin')
ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash);

-- ------------------------------------------------------------
-- 2. attack_types 攻击类型字典
--    14 条 = contracts.LABELS 去掉 BENIGN
--    raw_label 必须与 contracts.LABELS 完全一致（含 U+FFFD 替换字符），
--    模型输出的就是这个值，靠它反向匹配；code/name 只用于展示和 URL
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS attack_types (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  code        VARCHAR(32)  NOT NULL COMMENT '英文代号，接口与 URL 用',
  raw_label   VARCHAR(64)  NOT NULL COMMENT '与 contracts.LABELS 逐字节一致',
  name        VARCHAR(64)  NOT NULL COMMENT '展示名',
  family      VARCHAR(32)  NOT NULL COMMENT '粗粒度族名，对应 contracts.FAMILY',
  severity    VARCHAR(16)  NOT NULL COMMENT '低 / 中 / 高，对应 contracts.RISK',
  description VARCHAR(255) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_code (code),
  UNIQUE KEY uk_raw_label (raw_label),
  KEY idx_family (family)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='攻击类型字典';

INSERT INTO attack_types (code, raw_label, name, family, severity, description) VALUES
  ('dos_hulk', 'DoS Hulk', 'DoS Hulk', 'DoS', '高', 'HTTP 洪泛，大量请求耗尽服务端连接'),
  ('portscan', 'PortScan', 'PortScan', '扫描探测', '低', '端口扫描，探测开放服务'),
  ('ddos', 'DDoS', 'DDoS', 'DDoS', '高', '分布式拒绝服务'),
  ('dos_goldeneye', 'DoS GoldenEye', 'DoS GoldenEye', 'DoS', '高', 'HTTP KeepAlive 慢速洪泛'),
  ('ftp_patator', 'FTP-Patator', 'FTP-Patator', '暴力破解', '中', 'FTP 口令暴力破解'),
  ('ssh_patator', 'SSH-Patator', 'SSH-Patator', '暴力破解', '中', 'SSH 口令暴力破解'),
  ('dos_slowloris', 'DoS slowloris', 'DoS slowloris', 'DoS', '高', '慢速 HTTP 请求占满连接池'),
  ('dos_slowhttptest', 'DoS Slowhttptest', 'DoS Slowhttptest', 'DoS', '高', '慢速 HTTP 测试工具'),
  ('bot', 'Bot', 'Bot', '僵尸网络', '高', '受控主机回连 C&C'),
  ('web_brute_force', 'Web Attack � Brute Force', 'Web Attack - Brute Force', 'Web攻击', '中', 'Web 登录暴力破解'),
  ('web_xss', 'Web Attack � XSS', 'Web Attack - XSS', 'Web攻击', '中', '跨站脚本'),
  ('infiltration', 'Infiltration', 'Infiltration', '渗透', '高', '内网渗透'),
  ('web_sql_injection', 'Web Attack � Sql Injection', 'Web Attack - Sql Injection', 'Web攻击', '中', 'SQL 注入'),
  ('heartbleed', 'Heartbleed', 'Heartbleed', '漏洞利用', '高', 'OpenSSL 心脏滴血漏洞')
ON DUPLICATE KEY UPDATE
  name        = VALUES(name),
  family      = VALUES(family),
  severity    = VALUES(severity),
  description = VALUES(description);

-- ------------------------------------------------------------
-- 3. flow_records 检测记录
--    79 列原始特征不适合拆成 79 个字段，用 JSON 存
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS flow_records (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  src_ip        VARCHAR(45)   NULL COMMENT '来源 IP，演示数据可能为空',
  dst_ip        VARCHAR(45)   NULL,
  features      JSON          NOT NULL COMMENT '68 维入模特征',
  predict_label VARCHAR(64)   NOT NULL COMMENT 'contracts.LABELS 之一',
  family        VARCHAR(32)   NOT NULL COMMENT '中文族名',
  confidence    DECIMAL(6,5)  NOT NULL COMMENT '0.00000 - 1.00000',
  is_attack     TINYINT(1)    NOT NULL DEFAULT 0,
  create_time   DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_create_time (create_time),
  KEY idx_label (predict_label),
  KEY idx_is_attack (is_attack)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='检测记录';

-- ------------------------------------------------------------
-- 4. alerts 告警
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  flow_id     BIGINT UNSIGNED NULL,
  attack_type VARCHAR(64) NOT NULL COMMENT '攻击类型名称',
  severity    VARCHAR(16) NOT NULL COMMENT '低 / 中 / 高',
  status      VARCHAR(16) NOT NULL DEFAULT '未处理' COMMENT '未处理 / 已处理 / 忽略',
  created_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  handle_time DATETIME    NULL,
  PRIMARY KEY (id),
  KEY idx_status (status),
  KEY idx_severity (severity),
  KEY idx_created_at (created_at),
  CONSTRAINT fk_alert_flow FOREIGN KEY (flow_id) REFERENCES flow_records (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='告警信息';

-- ------------------------------------------------------------
-- 5. model_info 模型版本与指标
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS model_info (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name        VARCHAR(64)  NOT NULL COMMENT '算法名，如 LightGBM',
  version     VARCHAR(32)  NOT NULL COMMENT '版本名，对应文件名 stem',
  accuracy    DECIMAL(6,5) NULL,
  f1_macro    DECIMAL(6,5) NULL,
  path        VARCHAR(255) NOT NULL COMMENT 'models/ 下的相对路径',
  is_active   TINYINT(1)   NOT NULL DEFAULT 1,
  create_time DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_version (version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='模型版本与指标';

-- ------------------------------------------------------------
-- 6. detection_stats 每日统计
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detection_stats (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  stat_date    DATE      NOT NULL,
  total_flows  INT UNSIGNED NOT NULL DEFAULT 0,
  attack_flows INT UNSIGNED NOT NULL DEFAULT 0,
  false_alarms INT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_stat_date (stat_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='每日检测统计';

-- ------------------------------------------------------------
-- 7. operation_logs 操作日志（F6 系统管理）
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS operation_logs (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id     INT UNSIGNED  NULL COMMENT '为空表示系统自动操作',
  username    VARCHAR(64)   NOT NULL DEFAULT 'anonymous',
  action      VARCHAR(32)   NOT NULL COMMENT 'login/logout/register/handle_alert',
  target_type VARCHAR(32)   NULL,
  target_id   INT UNSIGNED  NULL,
  detail      VARCHAR(255)  NULL,
  create_time DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_action (action),
  KEY idx_user (username),
  KEY idx_create_time (create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='系统操作日志';
