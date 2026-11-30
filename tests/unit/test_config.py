"""Settings come from environment variables, and secrets have no defaults."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import get_settings


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Run in an empty folder so a developer's own .env cannot affect the result.
    monkeypatch.chdir(tmp_path)
    for name in (
        "APP_ENV",
        "LOG_LEVEL",
        "DATABASE_URL",
        "DATABASE_PASSWORD",
        "MIGRATIONS_DATABASE_URL",
        "MIGRATIONS_DATABASE_PASSWORD",
        "AUDIT_PREVIOUS_KEYS",
    ):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app:secret@db:3306/workforce_ops")

    settings = get_settings()

    assert settings.is_production
    assert settings.database_url.endswith("@db:3306/workforce_ops")
    assert settings.log_level == "INFO"  # the default


def test_missing_database_url_stops_startup() -> None:
    # The database URL holds a password, so it has no default: missing means fail loudly.
    with pytest.raises(ValidationError):
        get_settings()


# Characters that mean something in a URL: @ ends the user part, : separates the
# password, / starts the path, % starts an escape, # a fragment, and ? a query.
RESERVED_PASSWORD = "p@ss:w/rd%41#x?y"


def test_password_with_url_characters_is_kept_exactly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://workforce_app@db:3306/workforce_ops")
    monkeypatch.setenv("DATABASE_PASSWORD", RESERVED_PASSWORD)

    url = get_settings().sqlalchemy_url

    # Every part arrives intact: the password is not cut at @ or :, and the host, port,
    # and database are not taken from pieces of the password.
    assert url.password == RESERVED_PASSWORD
    assert url.username == "workforce_app"
    assert url.host == "db"
    assert url.port == 3306
    assert url.database == "workforce_ops"


def test_pasting_the_password_into_the_url_would_break() -> None:
    # The bug this design avoids, shown with SQLAlchemy's own URL parser.
    from sqlalchemy.engine import make_url

    def pasted(password: str) -> object:
        return make_url(f"mysql+pymysql://workforce_app:{password}@db:3306/workforce_ops")

    # "p@ss:word": the URL cannot even be read (the text after ":" is taken as a port), so
    # the API could not connect at all.
    with pytest.raises(ValueError):
        pasted("p@ss:word")

    # "pa%41ss": worse, it is read without error but silently changed, since %41 is taken
    # as an escape code for "A". The app would send the wrong password.
    assert pasted("pa%41ss").password == "paAss"  # type: ignore[attr-defined]


def test_a_password_inside_database_url_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    # Older .env files with the password in the URL keep working (URL-safe passwords only).
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app:secret@db:3306/workforce_ops")

    assert get_settings().sqlalchemy_url.password == "secret"


def test_the_password_never_shows_when_printed(monkeypatch: pytest.MonkeyPatch) -> None:
    # Settings and URLs end up in log lines and error messages; the password must not.
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://workforce_app@db:3306/workforce_ops")
    monkeypatch.setenv("DATABASE_PASSWORD", RESERVED_PASSWORD)

    settings = get_settings()

    assert RESERVED_PASSWORD not in repr(settings)
    assert RESERVED_PASSWORD not in str(settings.sqlalchemy_url)


def test_migrations_use_their_own_user_and_password(monkeypatch: pytest.MonkeyPatch) -> None:
    # Alembic connects as the migrations user (#43), with its own password, also kept
    # out of the URL; the app's user and password are untouched.
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://workforce_app@db:3306/workforce_ops")
    monkeypatch.setenv("DATABASE_PASSWORD", "the app's password")
    monkeypatch.setenv(
        "MIGRATIONS_DATABASE_URL", "mysql+pymysql://workforce_migrations@db:3306/workforce_ops"
    )
    monkeypatch.setenv("MIGRATIONS_DATABASE_PASSWORD", RESERVED_PASSWORD)

    settings = get_settings()

    assert settings.migrations_sqlalchemy_url.username == "workforce_migrations"
    assert settings.migrations_sqlalchemy_url.password == RESERVED_PASSWORD
    assert settings.sqlalchemy_url.username == "workforce_app"
    assert settings.sqlalchemy_url.password == "the app's password"
    assert RESERVED_PASSWORD not in repr(settings)


def test_migrations_without_their_own_url_use_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Only for a throwaway database where one user may do both. In the real setup the app
    # user cannot change the structure, so this way an upgrade fails loudly instead.
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app:secret@db:3306/workforce_ops")

    settings = get_settings()

    assert settings.migrations_sqlalchemy_url == settings.sqlalchemy_url


# AUDIT_PREVIOUS_KEYS (review of #218): Docker Compose always passes it on, as an empty
# value until the audit key is first rotated, so empty must mean "none" rather than stop
# the API; a value that is set must be a JSON object of key ID to key.


@pytest.mark.parametrize("value", ["", "   "])
def test_an_empty_previous_keys_value_means_none(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app@db:3306/workforce_ops")
    monkeypatch.setenv("AUDIT_PREVIOUS_KEYS", value)
    assert get_settings().audit_previous_keys == {}


def test_previous_keys_are_read_by_id_and_kept_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app@db:3306/workforce_ops")
    monkeypatch.setenv("AUDIT_PREVIOUS_KEYS", '{"prod-1": "the old key"}')
    keys = get_settings().audit_previous_keys
    assert keys["prod-1"].get_secret_value() == "the old key"
    assert "the old key" not in repr(keys)  # hidden when printed or logged


def test_previous_keys_that_are_not_json_stop_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app@db:3306/workforce_ops")
    monkeypatch.setenv("AUDIT_PREVIOUS_KEYS", "prod-1=the old key")
    with pytest.raises(ValidationError):
        get_settings()


def test_a_mistyped_previous_key_never_shows_in_the_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # The error is what the API prints when it refuses to start, into the container log.
    # Restricted data (data-classification.md) must never be there (review of #218).
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://app@db:3306/workforce_ops")
    monkeypatch.setenv("AUDIT_PREVIOUS_KEYS", '{"prod-1": "SUPERSECRETKEYVALUE123", oops}')
    with pytest.raises(ValidationError) as caught:
        get_settings()
    assert "SUPERSECRETKEYVALUE123" not in str(caught.value)
    assert "audit_previous_keys" in str(caught.value)  # still says which setting is wrong
