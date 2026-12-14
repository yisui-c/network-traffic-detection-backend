# -*- coding: utf-8 -*-
"""运行时配置。

优先级：环境变量 > deploy/.env > 内置默认值。
不引入 python-dotenv，避免为一个几十行的解析加依赖（requirements 是共享文件，
加依赖要走 PR）。
"""
from __future__ import annotations

import os
from pathlib import Path

from src.common.contracts import PROJECT_ROOT

ENV_FILE: Path = PROJECT_ROOT / "deploy" / ".env"


def _load_env_file(path: Path = ENV_FILE) -> None:
    """极简 .env 解析：只处理 KEY=VALUE 与 # 注释，已存在的环境变量不覆盖。"""
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())


_load_env_file()

# --- 数据库 ---
DATABASE_URL: str = os.environ.get(
    "DATABASE_URL",
    "mysql+pymysql://ntad:ntad123456@127.0.0.1:3306/ntad?charset=utf8mb4",
)

# --- JWT ---
JWT_SECRET: str = os.environ.get("JWT_SECRET", "dev-secret-change-me-before-submit")
JWT_ALGORITHM: str = "HS256"
JWT_EXPIRE_MINUTES: int = int(os.environ.get("JWT_EXPIRE_MINUTES", "720"))

# --- 服务 ---
API_PREFIX: str = "/api"
WEB_DIR: Path = PROJECT_ROOT / "src" / "web"
