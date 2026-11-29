"""Every moment in an API answer is sent as UTC with its Z (#219, app/core/moments.py).

A moment without a zone is read by a browser as its own local time, so one plain datetime
field in a response model puts that answer's times hours off for anyone outside UTC
(review of frontend #95). This walks every schemas module, so a new response model with a
plain datetime fails here instead of in someone's browser.
"""

import importlib
import inspect
import pkgutil
import types
import typing
from datetime import UTC, datetime, timedelta, timezone

from pydantic import AwareDatetime, BaseModel

import app.modules
from app.core.moments import UtcMoment, as_utc


def _schema_models() -> list[type[BaseModel]]:
    """Every pydantic model defined in an app/modules/*/schemas.py."""
    found = []
    for module_info in pkgutil.iter_modules(app.modules.__path__):
        name = f"app.modules.{module_info.name}.schemas"
        try:
            module = importlib.import_module(name)
        except ModuleNotFoundError:
            continue  # a module without schemas
        found += [
            model
            for model in vars(module).values()
            if inspect.isclass(model) and issubclass(model, BaseModel) and model.__module__ == name
        ]
    return found


def _is_plain_datetime(annotation: object) -> bool:
    """datetime, or datetime | None, with nothing that says which zone it is in."""
    if annotation is datetime:
        return True
    if typing.get_origin(annotation) in (typing.Union, types.UnionType):
        return any(_is_plain_datetime(part) for part in typing.get_args(annotation))
    return False


def test_no_model_has_a_moment_without_a_zone() -> None:
    plain = []
    for model in _schema_models():
        for field_name, field in model.model_fields.items():
            if not _is_plain_datetime(field.annotation):
                continue
            # UtcMoment leaves datetime as the annotation and adds as_utc to the metadata.
            if any(getattr(item, "func", None) is as_utc for item in field.metadata):
                continue
            plain.append(f"{model.__module__}.{model.__name__}.{field_name}")
    assert plain == [], "use UtcMoment (answers) or AwareDatetime (request bodies)"


def test_the_walk_finds_the_models_it_must_check() -> None:
    # If the walk found nothing, the test above would pass for the wrong reason.
    names = {model.__name__ for model in _schema_models()}
    assert {"AffectedShift", "ShiftOut", "SessionInfo", "TimeOffDetail"} <= names


class _Answer(BaseModel):
    at: UtcMoment
    maybe: UtcMoment | None = None
    sent: AwareDatetime | None = None


def test_a_stored_moment_is_sent_as_utc_with_z() -> None:
    # As MySQL gives it back: UTC, no zone.
    answer = _Answer(at=datetime(2026, 12, 12, 4, 0), maybe=datetime(2026, 12, 12, 12, 0))
    assert answer.model_dump(mode="json") == {
        "at": "2026-12-12T04:00:00Z",
        "maybe": "2026-12-12T12:00:00Z",
        "sent": None,
    }


def test_a_moment_with_another_zone_is_turned_into_utc() -> None:
    chicago_evening = datetime(2026, 12, 11, 22, 0, tzinfo=timezone(timedelta(hours=-6)))
    assert _Answer(at=chicago_evening).at == datetime(2026, 12, 12, 4, 0, tzinfo=UTC)
    assert _Answer(at=chicago_evening).model_dump(mode="json")["at"] == "2026-12-12T04:00:00Z"
