"""Request and response shapes for reporting lines (data-model.md, reporting_lines)."""

import uuid

from pydantic import BaseModel

from app.core.moments import UtcMoment
from app.modules.org.schemas import Strict


class LineCreate(Strict):
    """The employee will report to the manager."""

    manager_id: uuid.UUID
    employee_id: uuid.UUID


class LineOut(BaseModel):
    id: uuid.UUID
    manager_id: uuid.UUID
    employee_id: uuid.UUID
    created_at: UtcMoment
    ended_at: UtcMoment | None  # null while the line is current


class LineList(BaseModel):
    items: list[LineOut]
