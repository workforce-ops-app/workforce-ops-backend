"""Moments in API answers are always sent as UTC with their zone ("...Z") (#219).

MySQL stores moments as UTC without a zone, so a moment read from the database is a
datetime with no tzinfo. Sent like that, it reaches JSON as "2026-12-12T04:00:00", which
a browser reads as its own local time: a reviewer in Denver then saw a Chicago shift seven
hours off (review of frontend #95). The schedule API already marked its moments as UTC
(`utc()` in app/modules/schedules/schemas.py); this type does the same for every answer,
so every module keeps the one contract.

Use UtcMoment for every datetime field of a response model. Request bodies use pydantic's
AwareDatetime instead, which refuses a moment without a zone rather than guessing.
tests/unit/test_utc_moments.py fails if a response model gains a plain datetime field.
"""

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator


def as_utc(moment: datetime) -> datetime:
    """A stored moment (no zone: it is UTC) marked as UTC; a moment with a zone, in UTC."""
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


# Pydantic writes a UTC datetime to JSON with "Z", as in "2026-12-12T04:00:00Z".
UtcMoment = Annotated[datetime, AfterValidator(as_utc)]
