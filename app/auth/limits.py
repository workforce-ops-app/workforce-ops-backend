"""Slowing down password guessing: lockouts and rate limits (authentication.md, "Lockouts
and rate limits"; decision 0027; threats S1 and D1).

Two separate defenses:

1. LOCKOUTS, per account, kept in the users table (failed_sign_ins, locked_until). Every
   wrong password for an existing account counts: at sign-in, at re-entry, and as the
   current password when changing it. The account is locked for a while at the 5th,
   10th, and every failure from the 15th on:

       failures   5      10      15, 16, 17, ...
       locked     15 min 30 min  1 hour each time (the maximum, never longer)

   A successful sign-in or re-entry resets the count, and so do 24 hours without a
   failure. While locked, sign-in is refused with the same answer as any other failure
   (a lock must not reveal that the account exists), and the password is not checked at
   all, so guesses made during a lock are not even tried. The 1 hour maximum means an
   attacker can delay a real person, but never lock them out for good (threat D1).

2. RATE LIMITS, per address and per session, kept in the API process's memory:

       sign-in attempts per address   20 per minute (company sign-up requests count too)
       requests per session           300 per minute
       requests per person            600 per minute, over all their sessions (#94)

   The per-person limit stops one account from multiplying the per-session one by
   signing in again: at most 10 sessions are open at once (MAX_SESSIONS in
   app/auth/sessions.py), so without it one account could send 3,000 a minute.

   Over the limit, the answer is 429 Too Many Requests with Retry-After (seconds until
   the limit's window ends). These do not depend on which account was tried, so a 429
   reveals nothing about accounts. Company sign-up (features/organization.md) hits the
   per-address limit above as well, so switching between the two forms gains nothing; its
   own limit of 5 per hour per address is a RateLimit with an hour window, and its
   platform limit is counted in the database by the sign-up itself, not here. The counts
   are for one API process, which is how the app runs; they reset when it restarts
   (several servers would need a shared store, 0012).

"24 hours without a failure" is read from users.updated_at: a failure writes the count,
so updated_at is the moment of the last failure, unless something else about the account
changed since, which only delays the reset (the cautious direction). That keeps this
slice free of a migration, as planned.
"""

import math
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from app.audit import Actor, record
from app.modules.org.models import User

# --- Lockouts ----------------------------------------------------------------------------

# The count resets after this long without a failure.
RESET_AFTER = timedelta(hours=24)
# The count is kept in a SMALLINT column (at most 32,767). Locks stop counting while they
# last, so reaching that would take years of failures, but the count stops here anyway:
# from the 15th on every failure locks for the maximum, so a higher count changes nothing
# (threat T6).
MAX_COUNTED = 1000
# The longest lock there is (decision 0025: companies may never go past it).
MAX_LOCK = timedelta(hours=1)


def lock_for(failures: int) -> timedelta | None:
    """How long the account is locked after this many failures in a row, if at all."""
    if failures >= 15:
        return MAX_LOCK
    if failures == 10:
        return timedelta(minutes=30)
    if failures == 5:
        return timedelta(minutes=15)
    return None


def is_locked(user: User, now: datetime) -> bool:
    """Whether the account is locked right now."""
    return user.locked_until is not None and user.locked_until > now


def register_failure(db: Session, user: User, now: datetime) -> None:
    """Count one wrong password for the account and lock it if the schedule says so.
    Audited as auth.locked when it locks. The caller commits (with its own audit entry)."""
    # 1. A day without failures starts the count again.
    count = user.failed_sign_ins or 0
    if count and user.updated_at is not None and now - user.updated_at >= RESET_AFTER:
        count = 0
    # 2. This failure, counted up to MAX_COUNTED.
    count = min(count + 1, MAX_COUNTED)
    user.failed_sign_ins = count
    # 3. Lock, if this is the 5th, the 10th, or the 15th or later.
    duration = lock_for(count)
    if duration is not None:
        user.locked_until = now + duration
        record(
            db,
            actor=Actor.system(),
            action="auth.locked",
            target_type="user",
            target_id=user.id,
            details={"failures": count, "minutes": int(duration.total_seconds() // 60)},
        )


def register_success(user: User) -> None:
    """The right password: the count starts again and any lock ends."""
    if user.failed_sign_ins or user.locked_until is not None:
        user.failed_sign_ins = 0
        user.locked_until = None


# --- Rate limits -------------------------------------------------------------------------


class TooManyRequests(HTTPException):
    """429 with Retry-After: the number of seconds until the limit's window ends."""

    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after  # kept, to pick the longest of several refusals
        super().__init__(
            status_code=429,
            detail="Too many requests. Wait a moment and try again.",
            headers={"Retry-After": str(retry_after)},
        )


@dataclass
class RateLimit:
    """At most `limit` hits per key in each window of `window` seconds (a fixed window:
    one minute unless set otherwise, such as an hour for company sign-up).

    Only the current window's counts are kept: when a new window starts, the old counts
    are dropped in one go, so memory holds at most one window of keys. A flood of new keys
    (every request from a new address) is still bounded: past `max_keys` in one window,
    new keys share one overflow count with the same limit, so memory stays small and the
    flood is slowed as a whole.

    A fixed window allows up to twice the limit across the moment one window turns into
    the next; for slowing guessing that is fine, and it needs no per-request history.
    """

    limit: int
    # The window's length in seconds; windows start at multiples of it.
    window: int = 60
    max_keys: int = 100_000
    # Where "now" comes from, in seconds: replaceable in tests.
    clock: object = field(default=time.time)
    # Which window the counts belong to (its number since the clock's start).
    _window_number: int = -1
    _counts: dict[object, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def hit(self, key: object) -> None:
        """Count one request for the key, or raise TooManyRequests (429) over the limit."""
        # One lock for the counts: requests run in several threads at once. The clock is
        # read inside it too: read outside, a thread delayed between reading the clock and
        # taking the lock could arrive after another thread had moved on to the next
        # window, and turn the window back, dropping that window's counts.
        with self._lock:
            now = self.clock()  # type: ignore[operator]
            number = math.floor(now / self.window)
            if number > self._window_number:
                # A new window starts every count again.
                self._window_number, self._counts = number, {}
            else:
                # The same window, or a clock that stepped back (the system time was
                # corrected): windows only ever move forward, so count in the current one.
                number = self._window_number
            if key not in self._counts and len(self._counts) >= self.max_keys:
                key = "overflow"
            count = self._counts.get(key, 0) + 1
            self._counts[key] = count
        if count > self.limit:
            # Seconds left in this window, at least 1 and at most the window's length (a
            # clock that stepped back could otherwise make it longer).
            left = math.ceil((number + 1) * self.window - now)
            raise TooManyRequests(min(self.window, max(1, left)))


def client_address(request: Request) -> str:
    """The address the request came from, for the per-address limit.

    uvicorn (the web server) has already set request.client from nginx's X-Forwarded-For
    header, but only for requests whose direct sender is listed in FORWARDED_ALLOW_IPS
    (docker-compose.yml: the shared network nginx is on), and it takes the right-most
    address it does not trust, the one nginx itself added. So a browser cannot pick its
    own address by sending the header: anything it adds stays on the left and is ignored.
    Requests that reach the API directly keep their real sender's address.
    """
    return request.client.host if request.client is not None else "unknown"


@dataclass
class Limits:
    """The API's rate limits, one set per app (create_app puts it in app.state.limits).
    Sign-in and company sign-up both hit sign_in_per_address for the request's address."""

    sign_in_per_address: RateLimit = field(default_factory=lambda: RateLimit(limit=20))
    # Company sign-up: 5 an hour per address (docs/features/organization.md, company
    # sign-up). The platform-wide limit is counted in the database (app/modules/sign_up).
    sign_up_per_address: RateLimit = field(default_factory=lambda: RateLimit(limit=5, window=3600))
    requests_per_session: RateLimit = field(default_factory=lambda: RateLimit(limit=300))
    # Every session of one person together (#94): twice one session's limit, so a person
    # with the app open on a phone and a laptop never notices it.
    requests_per_person: RateLimit = field(default_factory=lambda: RateLimit(limit=600))
