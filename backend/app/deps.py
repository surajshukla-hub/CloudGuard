"""Request dependencies: dashboard sessions, CSRF, roles and agent authentication."""

import hmac
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Server, User, UserSession
from app.security import api_key_matches, parse_api_key_prefix, sha256_hex

SESSION_COOKIE = "cg_session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def utcnow() -> datetime:
    return datetime.now(UTC)


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


def get_session(request: Request, db: Session = Depends(get_db)) -> UserSession:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise _unauthorized()
    sess = db.get(UserSession, sha256_hex(token))
    if sess is None or sess.expires_at <= utcnow() or not sess.user.is_active:
        raise _unauthorized("Session expired")
    # Synchroniser-token CSRF protection for every state-changing request.
    if request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(sent, sess.csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF check failed")
    return sess


def current_user(sess: UserSession = Depends(get_session)) -> User:
    return sess.user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required"
        )
    return user


def authenticate_agent(
    authorization: str | None = Header(default=None), db: Session = Depends(get_db)
) -> Server:
    """Resolve the agent's server from its bearer key. The key alone decides identity."""
    if not authorization or not authorization.startswith("Bearer "):
        raise _unauthorized("Missing agent credential")
    key = authorization[7:].strip()
    prefix = parse_api_key_prefix(key)
    if prefix is None:
        raise _unauthorized("Invalid agent credential")
    server = db.scalar(select(Server).where(Server.api_key_prefix == prefix))
    if server is None or not api_key_matches(key, server.api_key_hash):
        raise _unauthorized("Invalid agent credential")
    if server.revoked_at is not None:
        raise _unauthorized("Agent credential revoked")
    return server
