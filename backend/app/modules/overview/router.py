from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user, utcnow
from app.models import Alert, Server, User
from app.modules.servers.service import server_status

router = APIRouter(tags=["overview"])


class Overview(BaseModel):
    servers_total: int
    servers_by_status: dict[str, int]
    simulated_servers: int
    active_alerts: int
    active_alerts_by_severity: dict[str, int]


@router.get("/overview", response_model=Overview)
def overview(_: User = Depends(current_user), db: Session = Depends(get_db)):
    now = utcnow()
    servers = db.scalars(select(Server)).all()
    by_status = {"online": 0, "offline": 0, "pending": 0, "revoked": 0}
    for s in servers:
        by_status[server_status(s, now)] += 1
    sev_rows = db.execute(
        select(Alert.severity, func.count())
        .where(Alert.status != "resolved")
        .group_by(Alert.severity)
    ).all()
    by_sev = {sev: n for sev, n in sev_rows}
    return Overview(
        servers_total=len(servers),
        servers_by_status=by_status,
        simulated_servers=sum(1 for s in servers if s.is_simulated),
        active_alerts=sum(by_sev.values()),
        active_alerts_by_severity=by_sev,
    )
