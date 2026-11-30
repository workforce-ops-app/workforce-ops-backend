"""The nightly removal of ended sessions and finished links (finding #217,
app/auth/cleanup.py, app/jobs/remove_ended_sign_ins.py).

What must hold:
- Ended rows go in EVERY company, not only for people who come back: sessions past their
  30 days or idle for an hour, links used or past their 48 hours.
- Nothing that still works is touched: a live session stays signed in (checked through
  the API, as the person would see it), and an unused link within its 48 hours stays.
- The edges follow the requests' own rules: a session idle exactly one hour has ended, one
  idle a moment less has not.

People (tests/shift_data.py): Northwind (company A) has ana and chef; Summit (company B)
has b_ana and b_chef.
"""

import uuid
from datetime import datetime, timedelta

from sqlalchemy import select

from app.auth.cleanup import remove_ended
from app.auth.models import OneTimeToken, UserSession
from app.auth.sessions import IDLE_TIMEOUT, MAX_LENGTH, new_token
from app.db.base import utcnow
from tests.shift_data import ShiftSetup, shifts

__all__ = ["shifts"]  # the fixture, imported so pytest finds it here


def _session(
    setup: ShiftSetup, company: uuid.UUID, person: str, signed_in: datetime, last_seen: datetime
) -> uuid.UUID:
    """A session row as sign-in writes it (30 days long), last used at last_seen."""
    with setup.db(company) as db:
        row = UserSession(
            user_id=setup.ids[person],
            token_hash=new_token()[1],
            expires_at=signed_in + MAX_LENGTH,
            last_seen_at=last_seen,
        )
        db.add(row)
        db.commit()
        return row.id


def _link(
    setup: ShiftSetup,
    company: uuid.UUID,
    person: str,
    admin: str,
    expires_at: datetime,
    used_at: datetime | None = None,
) -> uuid.UUID:
    """A setup link row as create_link() writes it."""
    with setup.db(company) as db:
        row = OneTimeToken(
            user_id=setup.ids[person],
            purpose="setup",
            token_hash=new_token()[1],
            created_by=setup.ids[admin],
            expires_at=expires_at,
            used_at=used_at,
        )
        db.add(row)
        db.commit()
        return row.id


def _left(setup: ShiftSetup, company: uuid.UUID, model: type) -> set[uuid.UUID]:
    with setup.db(company) as db:
        return set(db.scalars(select(model.id)))


def test_ended_sessions_go_in_every_company_and_live_ones_stay(shifts: ShiftSetup) -> None:
    now = utcnow()
    a, b = shifts.company_a, shifts.company_b
    ended = {
        # Past its 30 days, although used a minute ago.
        _session(
            shifts, a, "ana", now - MAX_LENGTH - timedelta(minutes=1), now - timedelta(minutes=1)
        ),
        # Idle exactly one hour: ended (the requests' rule is "idle for an hour or more").
        _session(shifts, a, "chef", now - timedelta(hours=2), now - IDLE_TIMEOUT),
        # Another company's, idle for a day: the person never came back.
        _session(shifts, b, "b_ana", now - timedelta(days=2), now - timedelta(days=1)),
    }
    almost_idle = now - IDLE_TIMEOUT + timedelta(seconds=5)
    live = {
        # Idle a moment less than an hour: still works.
        _session(shifts, a, "ana", now - timedelta(hours=2), almost_idle),
        _session(shifts, b, "b_chef", now - timedelta(days=29), now - timedelta(minutes=10)),
    }  # fmt: skip

    removed = remove_ended(shifts.engine, now)

    assert removed.sessions == len(ended)
    left = _left(shifts, a, UserSession) | _left(shifts, b, UserSession)
    assert ended.isdisjoint(left)
    assert live <= left


def test_finished_links_go_in_every_company_and_open_ones_stay(shifts: ShiftSetup) -> None:
    now = utcnow()
    a, b = shifts.company_a, shifts.company_b
    finished = {
        _link(shifts, a, "ana", "chef", now - timedelta(minutes=1)),  # expired unused
        _link(
            shifts, a, "chef", "chef", now + timedelta(hours=40), used_at=now - timedelta(hours=1)
        ),
        _link(shifts, b, "b_ana", "b_chef", now - timedelta(days=5)),  # another company's
    }
    still_open = {
        _link(shifts, b, "b_chef", "b_chef", now + timedelta(hours=47)),
    }  # fmt: skip

    removed = remove_ended(shifts.engine, now)

    assert removed.links == len(finished)
    left = _left(shifts, a, OneTimeToken) | _left(shifts, b, OneTimeToken)
    assert finished.isdisjoint(left)
    assert still_open <= left


def test_nobody_signed_in_is_signed_out(shifts: ShiftSetup) -> None:
    # Real sign-ins through the API, in both companies, then the job; both still work.
    ana, b_ana = shifts.browser("ana"), shifts.browser("b_ana")
    remove_ended(shifts.engine)
    assert ana.get("/api/sessions/current").status_code == 200
    assert b_ana.get("/api/sessions/current").status_code == 200


def test_running_twice_removes_nothing_more(shifts: ShiftSetup) -> None:
    now = utcnow()
    _session(shifts, shifts.company_a, "ana", now - timedelta(days=3), now - timedelta(days=2))
    assert remove_ended(shifts.engine, now).sessions == 1
    again = remove_ended(shifts.engine, now)
    assert (again.sessions, again.links) == (0, 0)
