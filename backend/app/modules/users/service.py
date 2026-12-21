import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ROLES, User
from app.security import MIN_PASSWORD_LENGTH, hash_password

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")


class UserError(ValueError):
    pass


def validate_new_user(db: Session, username: str, password: str, role: str) -> None:
    if not USERNAME_RE.match(username):
        raise UserError("Username must be 3-64 characters: letters, digits, '.', '_' or '-'.")
    if role not in ROLES:
        raise UserError(f"Role must be one of: {', '.join(ROLES)}.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise UserError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if password.lower() == username.lower():
        raise UserError("Password must differ from the username.")
    if db.scalar(select(User.id).where(User.username == username)) is not None:
        raise UserError("Username already exists.")


def create_user(db: Session, username: str, password: str, role: str) -> User:
    validate_new_user(db, username, password, role)
    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    db.flush()
    return user
