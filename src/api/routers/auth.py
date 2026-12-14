# -*- coding: utf-8 -*-
"""认证：登录发 JWT，受保护接口用 Bearer Token 校验。

取舍说明：本项目按「简化 JWT + 角色字段」实现——登录、签发、校验都做了，
但不做接口级 RBAC 权限矩阵（报告里的 JWT + RBAC 落在这里的 user.role 上，
由前端按角色隐藏入口）。这样答辩能演示完整登录流程，代码量控制在百行内。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session

from src.api.audit import write_log
from src.api.config import JWT_ALGORITHM, JWT_EXPIRE_MINUTES, JWT_SECRET
from src.api.db import get_db
from src.api.errors import (
    AUTH_ADMIN_REQUIRED,
    AUTH_BAD_CREDENTIALS,
    AUTH_TOKEN_INVALID,
    AUTH_USER_EXISTS,
    E_VALIDATION,
    ApiError,
)
from src.api.models import User
from src.api.schemas import LoginIn, RegisterIn, TokenOut, UserOut

router = APIRouter(prefix="/auth", tags=["认证"])

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer = HTTPBearer(auto_error=False)


def create_token(user: User) -> tuple[str, int]:
    """签发 JWT，有效期秒数一并返回给前端。"""
    expires_in = JWT_EXPIRE_MINUTES * 60
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM), expires_in


def get_current_user(
    cred: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    """依赖：解析 Bearer Token 并取出用户。无 token 或无效一律 401。"""
    if cred is None:
        raise ApiError(
            status.HTTP_401_UNAUTHORIZED,
            AUTH_TOKEN_INVALID,
            "缺少 Bearer Token",
        )
    try:
        payload = jwt.decode(cred.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = int(payload.get("sub", 0))
    except (JWTError, ValueError) as exc:
        raise ApiError(
            status.HTTP_401_UNAUTHORIZED,
            AUTH_TOKEN_INVALID,
            "Token 无效或已过期",
        ) from exc

    user = db.get(User, user_id)
    if user is None:
        raise ApiError(status.HTTP_401_UNAUTHORIZED, AUTH_TOKEN_INVALID, "用户不存在")
    return user


@router.post("/login", response_model=TokenOut, summary="用户登录")
def login(body: LoginIn, db: Session = Depends(get_db)) -> TokenOut:
    user = db.execute(select(User).where(User.username == body.username)).scalar_one_or_none()

    # 用户不存在与密码错误返回同一句话，避免被用来枚举账号
    if user is None or not pwd_context.verify(body.password, user.password_hash):
        raise ApiError(status.HTTP_401_UNAUTHORIZED, AUTH_BAD_CREDENTIALS, "用户名或密码错误")

    token, expires_in = create_token(user)
    write_log(db, action="login", user=user, target_type="user", target_id=user.id)
    db.commit()
    return TokenOut(
        access_token=token,
        expires_in=expires_in,
        user=UserOut.model_validate(user),
    )


def require_admin(user: User = Depends(get_current_user)) -> User:
    """管理员限定：角色不是 admin 一律 403。"""
    if user.role != "admin":
        raise ApiError(status.HTTP_403_FORBIDDEN, AUTH_ADMIN_REQUIRED, "需要管理员权限")
    return user


def optional_user(
    cred: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User | None:
    """可选鉴权：带了 token 就解析出用户，没带返回 None。

    用于「演示模式」——未登录时业务接口仍可读写（答辩现场不必先登录），
    但一旦带了 token，就按该用户的角色校验权限。
    """
    if cred is None:
        return None
    try:
        payload = jwt.decode(cred.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = int(payload.get("sub", 0))
    except (JWTError, ValueError):
        return None
    return db.get(User, user_id)


@router.post("/register", response_model=UserOut, status_code=201, summary="注册账号")
def register(body: RegisterIn, db: Session = Depends(get_db)) -> UserOut:
    """只创建 viewer 角色。管理员由 init.sql 预置，避免注册接口成为提权入口。"""
    exists = db.execute(
        select(User).where(User.username == body.username)
    ).scalar_one_or_none()
    if exists is not None:
        raise ApiError(status.HTTP_409_CONFLICT, AUTH_USER_EXISTS, "用户名已被占用")

    user = User(
        username=body.username,
        password_hash=pwd_context.hash(body.password),
        role="viewer",
    )
    db.add(user)
    db.flush()
    write_log(db, action="register", user=user, target_type="user", target_id=user.id)
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.get("/me", response_model=UserOut, summary="当前登录用户")
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user)
