"""Settings, read only from environment variables (and a local .env file).

Every setting is listed in .env.example. Settings that hold secrets have no default here,
so a missing secret stops the app at startup instead of silently using a weak value.
"""

import json
from functools import lru_cache
from typing import Annotated, Any, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy.engine import URL, make_url

AppEnvironment = Literal["development", "test", "production"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        # A setting that fails its checks is reported by name only, never with its value:
        # the error is printed when the API refuses to start, and settings hold secrets
        # (a mistyped AUDIT_PREVIOUS_KEYS would otherwise put old audit keys in the
        # container log; data-classification.md, Restricted: never in any log).
        hide_input_in_errors=True,
    )

    app_env: AppEnvironment = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    # Where the database is, e.g. mysql+pymysql://workforce_app@localhost:3307/workforce_ops
    # (decision 0034: PyMySQL). Required: there is no safe default database.
    database_url: str
    # The database password, kept apart from the URL (see sqlalchemy_url below). SecretStr
    # hides it when the settings are printed or logged. Optional, so a password already
    # written inside DATABASE_URL keeps working.
    database_password: SecretStr | None = None
    # The migrations user (#43): the only one allowed to change the structure, used by
    # Alembic and never by the running API, e.g.
    # mysql+pymysql://workforce_migrations@localhost:3307/workforce_ops. Its password is
    # kept apart in the same way. Unset: Alembic uses DATABASE_URL, which only works where
    # one user may do both (a throwaway test database).
    migrations_database_url: str | None = None
    migrations_database_password: SecretStr | None = None
    # The password the demo seed script (scripts/seed_demo.py) gives every demo account,
    # so the demo can sign in. Local and demo use only; never in production.
    demo_password: SecretStr | None = None
    # The secret key that signs every audit log entry (decision 0018, audit-log.md), and
    # its ID, which is stored with each entry so the key can be rotated later. Kept out of
    # the database and the repository: whoever has the key can forge a valid-looking log.
    # Optional here, so migrations and scripts run without it; writing an audit entry
    # without a key is refused (app/audit/record.py), and the action fails with it.
    audit_signing_key: SecretStr | None = Field(default=None, min_length=32)
    audit_key_id: str = Field(default="local-1", min_length=1, max_length=40)
    # Keys used before the current one, by their ID, as JSON in the environment, e.g.
    # AUDIT_PREVIOUS_KEYS={"local-1": "the old key"}. Never used to sign; only so that
    # verification (app/audit/verify.py) can still check entries signed before a key
    # change. Empty until the key is first rotated. Docker Compose passes it on always, as
    # an empty value when .env does not set it (review of #218), so an empty value means
    # "no previous keys" (_previous_keys below) instead of a JSON error at start-up.
    audit_previous_keys: Annotated[dict[str, SecretStr], NoDecode] = Field(default_factory=dict)
    # The secret key that turns a session into its CSRF token (app/auth/csrf.py). Separate
    # from the audit key, so leaking one does not weaken the other. The API refuses to
    # start without it (app/main.py): every change to data depends on it.
    csrf_key: SecretStr | None = Field(default=None, min_length=32)
    # The application's own address as browsers see it, e.g. https://workforce.example or
    # http://localhost:8080 (decision 0003: pages and API at one address). Requests that
    # change something must come from it (the Origin check). Unset: the address the
    # request itself was sent to, which is right when nothing in front rewrites it.
    app_origin: str | None = None

    @field_validator("audit_previous_keys", mode="before")
    @classmethod
    def _previous_keys(cls, value: Any) -> Any:
        """AUDIT_PREVIOUS_KEYS as JSON text from the environment: empty or blank means
        none; anything else must be a JSON object of key ID to key (checked by the type).
        NoDecode above leaves the text as it is, so an empty value reaches this step."""
        if isinstance(value, str):
            if not value.strip():
                return {}
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                # Our own message, not the JSON error's: that one quotes the text around
                # the mistake, which here is a secret key.
                raise ValueError(
                    'AUDIT_PREVIOUS_KEYS must be a JSON object, e.g. {"local-1": "..."}'
                ) from None
        return value

    @property
    def sqlalchemy_url(self) -> URL:
        """The database address as SQLAlchemy's URL object, with the password filled in.

        A password pasted into URL text breaks when it contains characters that mean
        something in a URL: "p@ss:word" would be read as user "p", host "ss", and so on.
        Setting it as a separate part of the URL object needs no escaping at all.
        """
        # Read the address (driver, user, host, port, database) from the text.
        url = make_url(self.database_url)

        # Put the password in as its own part, if one was given separately. It wins over
        # a password inside DATABASE_URL.
        if self.database_password is not None:
            url = url.set(password=self.database_password.get_secret_value())

        return url

    @property
    def migrations_sqlalchemy_url(self) -> URL:
        """The migrations user's address, built the same way; DATABASE_URL when unset."""
        if self.migrations_database_url is None:
            return self.sqlalchemy_url
        url = make_url(self.migrations_database_url)
        if self.migrations_database_password is not None:
            url = url.set(password=self.migrations_database_password.get_secret_value())
        return url

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"


@lru_cache
def get_settings() -> Settings:
    """The settings, read once and then reused."""
    return Settings()  # values come from the environment and .env
