"""Remove sessions and one-time links that have ended, in every company (finding #217).

The data model promises that sessions are removed once they end and that setup and reset
links are removed once used or expired (docs/architecture/data-model.md, retention).
Requests already clear a person's own ended rows (sign-in, sign-out, a new link), but
nothing cleared the rows of someone who never came back. This does, for everyone, and is
run nightly by app/jobs/remove_ended_sign_ins.py.

The rows hold only SHA-256 hashes of tokens that no longer work, so leaving them was not a
way in; removing them keeps Restricted data no longer than the classification allows
(docs/security/data-classification.md) and keeps the tables from growing without limit.

A row is removed only when it can never work again, by the same rules the requests use:
- a session past its 30 days (expires_at), or idle for an hour (last_seen_at), as in
  app/auth/sessions.py (step 6 of sign_in(), and load_session());
- a link that was used (used_at) or is past its 48 hours (expires_at), as in redeem() in
  app/auth/links.py.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from app.auth.models import OneTimeToken, UserSession
from app.auth.sessions import IDLE_TIMEOUT
from app.db.base import utcnow
from app.modules.org.models import Company
from app.tenancy.context import set_company


@dataclass(frozen=True)
class Removed:
    """How many rows one run removed, over every company."""

    sessions: int
    links: int


def remove_ended(engine: Engine, now: datetime | None = None) -> Removed:
    """Delete every company's ended sessions and finished links. Returns how many.

    The company filter refuses company tables in a session with no company, so each
    company's rows are deleted in that company's own session: the filter adds
    "company_id = <that company>" to each delete, as for every other query (the same way
    app/modules/security/repository.py removes old security events). Running it twice, or
    while people are signed in, is harmless: a row that still works is never matched.
    """
    now = now or utcnow()

    # 1. Which companies exist (a session with no company may read the companies table).
    with Session(engine) as platform:
        company_ids = list(platform.scalars(select(Company.id)))

    # 2. Each company's ended rows, in its own session and its own transaction.
    sessions = links = 0
    for company_id in company_ids:
        with Session(engine) as db:
            set_company(db, company_id)
            ended = db.execute(
                delete(UserSession).where(
                    (UserSession.expires_at <= now)
                    | (UserSession.last_seen_at <= now - IDLE_TIMEOUT)
                )
            )
            finished = db.execute(
                delete(OneTimeToken).where(
                    OneTimeToken.used_at.is_not(None) | (OneTimeToken.expires_at <= now)
                )
            )
            db.commit()
            sessions += ended.rowcount  # type: ignore[attr-defined]
            links += finished.rowcount  # type: ignore[attr-defined]
    return Removed(sessions=sessions, links=links)
