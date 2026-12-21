from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import get_db
from app.deps import SESSION_COOKIE, get_session, utcnow
from app.models import User, UserSession
from app.modules.auth.ratelimit import LoginThrottle
from app.security import new_csrf_token, new_session_token, sha256_hex, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

_settings = get_settings()
throttle = LoginThrottle(_settings.login_max_failures, _settings.login_lockout_seconds)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    role: str


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/login", response_model=SessionOut)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    key = f"{_client_ip(request)}|{body.username.lower()}"
    if throttle.is_blocked(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again later.",
        )
    user = db.scalar(select(User).where(User.username == body.username))
    ok = verify_password(user.password_hash if user else None, body.password)
    if not ok or user is None or not user.is_active:
        throttle.record_failure(key)
        # Usernames are not written to the audit log for failed logins (data minimisation).
        audit.record(db, "auth.login_failed", actor_label="anonymous")
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    throttle.reset(key)
    token = new_session_token()
    now = utcnow()
    sess = UserSession(
        token_hash=sha256_hex(token),
        user_id=user.id,
        csrf_token=new_csrf_token(),
        created_at=now,
        expires_at=now + timedelta(hours=_settings.session_ttl_hours),
    )
    user.last_login_at = now
    db.add(sess)
    # Opportunistic cleanup of this user's expired sessions.
    db.execute(
        delete(UserSession).where(UserSession.user_id == user.id, UserSession.expires_at < now)
    )
    audit.record(db, "auth.login", actor=user)
    db.commit()

    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=_settings.session_ttl_hours * 3600,
        httponly=True,
        secure=_settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    return SessionOut(
        user=UserOut(id=user.id, username=user.username, role=user.role), csrf_token=sess.csrf_token
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    response: Response, sess: UserSession = Depends(get_session), db: Session = Depends(get_db)
):
    db.execute(delete(UserSession).where(UserSession.token_hash == sess.token_hash))
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")


@router.get("/me", response_model=SessionOut)
def me(sess: UserSession = Depends(get_session)):
    u = sess.user
    return SessionOut(
        user=UserOut(id=u.id, username=u.username, role=u.role), csrf_token=sess.csrf_token
    )
