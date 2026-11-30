"""What an endpoint adds to require a signed-in person:

    def handler(current: SignedInPerson): ...

signed_in reads the session cookie, loads the session (app/auth/sessions.py), and sets
the person's company on the request's database session, so every query the endpoint makes
afterwards is limited to that company. Without a valid session the answer is 401.
"""

from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.auth.sessions import COOKIE_NAME, Current, load_session
from app.db.session import get_session
from app.modules.security.layer import Identity, note_identity

# The request's database session, as an endpoint parameter type.
Database = Annotated[Session, Depends(get_session)]


def signed_in(request: Request, db: Database) -> Current:
    """The signed-in person of this request, or 401 Unauthorized. Each session may make
    at most 300 requests a minute, and each person 600 over all their sessions; past
    either the answer is 429 (app/auth/limits.py), so a stolen or runaway session cannot
    flood the API, and signing in again does not raise the limit (#94)."""
    current = load_session(db, request.cookies.get(COOKIE_NAME))
    if current is None:
        raise HTTPException(status_code=401, detail="Sign in first.")
    # Detection may place this request's events in the session's company, and only
    # because this check passed (rule DE9, app/modules/security/layer.py). It comes before
    # the limit, so the events of a request answered 429 still belong to the company.
    note_identity(
        request.scope.setdefault("state", {}),
        Identity(current.session.id, current.company_id, current.user.id),
    )
    limits = request.app.state.limits
    limits.requests_per_session.hit(current.session.id)
    limits.requests_per_person.hit(current.user.id)
    return current


# The signed-in person, as an endpoint parameter type: 401 without a valid session.
SignedInPerson = Annotated[Current, Depends(signed_in)]
