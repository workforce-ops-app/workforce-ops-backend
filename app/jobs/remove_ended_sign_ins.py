"""Remove ended sessions and finished setup or reset links, in every company (#217).

    python -m app.jobs.remove_ended_sign_ins

Run nightly. Until the application has its own background jobs, schedule it on the host:
a cron line, once a night, that changes into the backend folder (the one with
docker-compose.yml; cron starts in the home folder) and then runs

    docker compose exec -T api python -m app.jobs.remove_ended_sign_ins

A session goes once it is past its 30 days or idle for an hour; a link once it was used or
is past its 48 hours (app/auth/cleanup.py says why and how). Nobody is signed out: a row
that still works is never matched. Running it more often, or twice, is harmless.
tests/integration/test_compose.py runs it in the real image.
"""

import sys

from app.auth.cleanup import remove_ended
from app.db.session import get_engine


def main() -> int:
    removed = remove_ended(get_engine())
    print(f"removed {removed.sessions} ended sessions and {removed.links} finished links")
    return 0


if __name__ == "__main__":
    sys.exit(main())
