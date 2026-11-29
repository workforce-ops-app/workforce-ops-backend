"""Request and response shapes for signing in and out (authentication.md, decision 0026)."""

import uuid

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.core.moments import UtcMoment


class SignInRequest(BaseModel):
    """POST /api/sessions. The limits only stop oversized requests; the real checks are the
    password rules (when a password is set) and the sign-in itself."""

    email: str = Field(max_length=254)
    # SecretStr: never shown in a repr, an error, or a log line, and marks the field as a
    # credential for the detection walk test (docs/features/detection.md, rule 4).
    password: SecretStr = Field(max_length=1024)


class SessionUser(BaseModel):
    id: uuid.UUID
    display_name: str
    email: str
    # The person's home department; the department week shows it by default.
    department_id: uuid.UUID


class SessionCompany(BaseModel):
    id: uuid.UUID
    name: str
    timezone: str


class SessionInfo(BaseModel):
    """The answer of POST /api/sessions and GET /api/sessions/current."""

    user: SessionUser
    company: SessionCompany
    # Every permission the person holds somewhere (from their roles), sorted. For the
    # interface's menu only; the API checks each request itself.
    permissions: list[str]
    # When the session ends at the latest (the 30-day maximum), in UTC.
    expires_at: UtcMoment
    # Sent back as X-CSRF-Token on every request that changes something (app/auth/csrf.py).
    csrf_token: str


class ReauthRequest(BaseModel):
    """POST /api/sessions/current/reauth: the password, entered again."""

    model_config = ConfigDict(extra="forbid")
    # SecretStr: never shown in a repr, an error, or a log line, and marks the field as a
    # credential for the detection walk test (docs/features/detection.md, rule 4).
    password: SecretStr = Field(max_length=1024)


class PasswordChange(BaseModel):
    """PUT /api/me/password: the current password and the new one. The limit only stops
    oversized requests; the password rules check the new one (app/auth/passwords.py)."""

    model_config = ConfigDict(extra="forbid")
    # SecretStr, as above: both are credentials.
    current_password: SecretStr = Field(max_length=1024)
    new_password: SecretStr = Field(max_length=1024)
