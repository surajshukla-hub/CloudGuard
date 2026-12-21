from sqlalchemy.orm import Session

from app.models import AuditLog, User


def record(
    db: Session,
    action: str,
    *,
    actor: User | None = None,
    actor_label: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict | None = None,
) -> None:
    """Append an audit entry. Never pass secrets (keys, passwords, tokens) in details."""
    db.add(
        AuditLog(
            actor_user_id=actor.id if actor else None,
            actor_label=actor.username if actor else (actor_label or "system"),
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
        )
    )
