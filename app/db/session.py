"""Database connections: one engine for the app, one session per request.

The engine keeps a pool of connections to MySQL (PyMySQL driver, decision 0034). A
session is one unit of work: queries and changes in it are committed together, or not
at all. Only repository.py files use sessions (decision 0004).
"""

from collections.abc import Iterator
from functools import lru_cache
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session

from app.core.config import get_settings

# The longest a read may run, in milliseconds (#94; threat D2). No screen needs more than a
# fraction of a second, so a read past this is a bug or an attack (a huge range, a query
# that cannot use its index), and MySQL stops it instead of letting it hold a connection
# and the server's time. MySQL applies max_execution_time to SELECT only, so a change in
# progress is never cut off halfway. The request then fails as an unexpected error (500,
# logged with its error_id), which is what it is.
QUERY_TIME_LIMIT_MS = 5000


def _limit_reads(connection: Any, _record: Any) -> None:
    """On each new MySQL connection: stop any SELECT after QUERY_TIME_LIMIT_MS."""
    with connection.cursor() as cursor:
        # A fixed whole number from this file, never input.
        cursor.execute(f"SET SESSION max_execution_time = {int(QUERY_TIME_LIMIT_MS)}")


@lru_cache
def get_engine(limit_reads: bool = True) -> Engine:
    """The engine, created on first use from DATABASE_URL and DATABASE_PASSWORD.

    Every read the API makes is limited to QUERY_TIME_LIMIT_MS. limit_reads=False is only
    for the nightly audit check (app/jobs/verify_audit_log.py), which reads a whole chain
    in one streamed SELECT and must finish however long the log has grown.

    Known limit: "Check now" (POST /api/audit/verify) reads its company's chain the same
    way but inside a request, so it has the 5 s limit. A company whose log takes longer to
    read gets an error (500) from it instead of a result; the nightly check still covers
    that chain in full. Fine at this project's sizes; a background check would remove it.
    SQLite (the tests) has no such setting, so the hook is only added for MySQL, and
    scripts/check_migrations.py (_query_time_limit_problems) tries it there.
    """
    # pool_pre_ping: check a pooled connection is still alive before using it, so a
    # MySQL restart does not turn into errors for the next requests.
    engine = create_engine(get_settings().sqlalchemy_url, pool_pre_ping=True)
    if limit_reads and engine.dialect.name == "mysql":
        event.listen(engine, "connect", _limit_reads)
    return engine


def get_session() -> Iterator[Session]:
    """A session for one request; FastAPI closes it when the request ends.

    Use it as a dependency:  def handler(session: Session = Depends(get_session)): ...
    """
    with Session(get_engine()) as session:
        yield session
