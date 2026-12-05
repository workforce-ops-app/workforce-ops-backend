# Contributor Documentation: Backend

**In short:** how to set up and work on the backend. The shared workflow (issues, branches, PRs, CI) is in the [contributor guide](https://github.com/workforce-ops-app/.github/tree/main/docs/contributing); this page covers what is specific to this repository.

## First-time setup

Needs Python 3.13 and pre-commit ([local setup](https://github.com/workforce-ops-app/.github/blob/main/docs/contributing/local-setup.md)). From this repository's folder:

```
py -3.13 -m venv .venv                 # macOS/Linux: python3.13 -m venv .venv
.venv\Scripts\activate                 # macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"      # the app plus the development tools
copy .env.example .env                 # macOS/Linux: cp .env.example .env
pre-commit install
```

- **The virtual environment** (`.venv`) keeps this project's packages separate from other projects and from the system Python. Activate it in each new terminal before working here; the prompt then starts with `(.venv)`.
- **`-e` (editable)** means code changes take effect without reinstalling.
- **Dependencies** are pinned to exact versions in `pyproject.toml`; Dependabot proposes updates. After pulling a change to `pyproject.toml`, run the install line again.
- **Settings** come from environment variables; `.env` holds them for local use and is never committed. Every setting is listed in `.env.example`.
- **The CSRF key:** set your own `CSRF_KEY` in `.env` (at least 32 characters, different from the audit key); the API does not start without it. Requests that change something must send an `Origin` header (browsers do this themselves; with `curl`, add `-H "Origin: http://localhost:8000"`) and, when signed in, the `X-CSRF-Token` from the sign-in answer.
- **The audit signing key:** set your own `AUDIT_SIGNING_KEY` in `.env` (at least 32 characters; `.env.example` shows how to generate one). Without it, any action that writes an audit entry fails ([audit log](../architecture/audit-log.md#the-signing-key)).


## Quick reference

| Task | Command |
|---|---|
| Run all CI checks locally | `python ../.github/scripts/ci_runner.py` |
| Run one check | `python ../.github/scripts/ci_runner.py --only lint` |
| Install git hooks | `pre-commit install` |
| Run the API locally | `uvicorn app.main:create_app --factory --reload`, then http://localhost:8000/api/health |
| Run the tests | `python -m pytest` |
| Run the tests with coverage (which lines of `app/` the tests run; missing line numbers listed per file) | `python -m pytest --cov --cov-report=term` |
| Format the code | `ruff format .` |
| Lint (including security rules) | `ruff check .` (add `--fix` for automatic fixes) |
| Type check | `mypy app` |
| Check dependencies for known vulnerabilities | `pip-audit --skip-editable` |
| Check the migrations (needs Docker running) | `python -m scripts.check_migrations` |
| Start the API and MySQL in Docker | `docker compose up -d --build` (see [running with Docker](#running-with-docker)) |
| Run the integration test (needs Docker running) | `python -m scripts.integration_test` |

## Database and migrations

How the database layer is built is in [layers and modules](../architecture/layers-and-modules.md#the-database-layer). The Alembic commands below use `MIGRATIONS_DATABASE_URL` and `MIGRATIONS_DATABASE_PASSWORD` from `.env` (the migrations user, see [database users](#database-users)) and need a running MySQL 8.4: start it with `docker compose up -d db` ([running with Docker](#running-with-docker)). Or run them in Docker, with nothing installed: `docker compose run --rm migrate` applies all migrations.

| Task | Command |
|---|---|
| Apply all migrations | `alembic upgrade head` |
| Undo the last migration | `alembic downgrade -1` |
| Show the current and latest migration | `alembic current` and `alembic heads` |
| Create a migration from changed models | `alembic revision --autogenerate -m "add notes table"` |
| Show the SQL without running it | `alembic upgrade head --sql` |

- **Read every generated migration** before committing it, and write types out (`sa.BINARY(16)`, not the app's `UUIDBinary`), so the migration does not depend on app code that may change later. Autogenerate compares the models with the database and can miss or misread changes (renamed columns look like a drop plus an add, which would lose data). Fill in `downgrade()` so it undoes `upgrade()` exactly.
- **A new table needs its rights:** add it to `APP_RIGHTS` in `app/db/grants.py` in the same pull request, with only what the app needs (an insert-only table gets `SELECT` and `INSERT`). `tests/unit/test_grants.py` fails until it is there, and an upgrade refuses to finish with a table that has no entry. Never grant rights by hand: the next upgrade takes away anything the list does not say.
- **One migration per pull request.** If another pull request's migration merges first, set your migration's `down_revision` to that one. The migration check fails when the history has two heads ([modularity](https://github.com/workforce-ops-app/.github/blob/main/docs/contributing/modularity.md)).
- **The migration check** (`python -m scripts.check_migrations`, also run by CI) confirms there is one head, then runs upgrade, downgrade, and upgrade again on a throwaway MySQL 8.4 container that it removes afterwards. Finally it compares the migrated tables with the models (as autogenerate would) and fails on any difference, so a hand-written or edited migration cannot drift from its models. Last, it tries the database's own rules on the migrated MySQL (a cross-company link, a mixed-case email, two addresses that differ only by an accent) and fails if MySQL lets one through: tests run on SQLite, which compares text differently, so these rules are proven on the real database. It also tries races that only MySQL's row locks can settle, through the app's own code: two reporting-line changes at once, two bookings of one person, archiving a department or team while another request changes it, two departments with one name, two accounts with one email, a deactivation while someone adds the person to a team, a move into a department while it is archived, six wrong passwords for one account at once, and one setup link used twice at once (or replaced while it is used). The container gets the same first-start script as Docker Compose, so it has the two [database users](#database-users): the migrations run as the migrations user, the races as the application user, and last it tries what the application user must never do (create, change, or drop a table; change or remove audit entries; change security events; read MySQL's own users; grant itself rights) and fails if MySQL allows one, or refuses for any reason other than a missing right. To use an existing empty database instead, set `MIGRATION_CHECK_DATABASE_URL`; with one user for everything, that last part is skipped.

**Queries go in `repository.py` only**, written with SQLAlchemy, never by building SQL strings:

```python
# app/modules/notes/repository.py
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.notes.models import Note


def get_note(session: Session, note_id: uuid.UUID) -> Note | None:
    return session.scalars(select(Note).where(Note.id == note_id)).one_or_none()


def add_note(session: Session, title: str) -> Note:
    note = Note(title=title)  # id, created_at, and updated_at fill themselves in
    session.add(note)
    session.flush()  # sends the INSERT now, inside the request's transaction
    return note
```

SQLAlchemy sends `note_id` and `title` as bound parameters (`WHERE notes.id = %(id_1)s`), like a PDO prepared statement in PHP, so a value can never change the query. Never build SQL text out of values (f-strings, `+`, `%`); if raw SQL is ever needed, use `text()` with named placeholders such as `:note_id`.

## Running with Docker

`docker-compose.yml` runs the API and MySQL 8.4 together ([0034](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0034-database-driver-ids-and-local-layout.md)). Needs Docker Desktop running, and `MYSQL_ROOT_PASSWORD`, `MYSQL_APP_PASSWORD`, `MYSQL_MIGRATIONS_PASSWORD`, `AUDIT_SIGNING_KEY`, and `CSRF_KEY` set in `.env` (Compose refuses to start without them, so there is never a blank database password, an unsigned audit log, or unprotected changes).

| Task | Command |
|---|---|
| Start everything (builds the API image) | `docker compose up -d --build` |
| Start only MySQL (to run the API with uvicorn instead) | `docker compose up -d db` |
| See whether both are healthy | `docker compose ps` |
| Follow the API's log lines | `docker compose logs -f api` |
| Apply the migrations (as the migrations user) | `docker compose run --rm migrate` |
| Stop (data is kept) | `docker compose down` |
| Reset the database (**deletes all local data**) | `docker compose down --volumes` |

- **Addresses:** the API is at http://localhost:8000/api/health and MySQL at `localhost:3307` (next to XAMPP's 3306). Both listen on `127.0.0.1` only, so other computers on your network cannot reach them.
- **Swagger:** in development, open `/api/docs` from `APP_ORIGIN` (normally http://localhost:8080/api/docs through the frontend; when running the API directly with `APP_ORIGIN` unset, http://localhost:8000/api/docs). Sign in through `POST /api/sessions`; Swagger keeps the returned CSRF token only in that page's memory and automatically includes it on same-origin POST, PUT, PATCH, and DELETE requests. A successful sign-out or any 401 response clears it. The helper does not bypass Origin, session, permission, or CSRF checks, and neither Swagger nor its helper is available in production.
- **Passwords:** MySQL creates the two [database users](#database-users) the first time it starts: `workforce_app` with `MYSQL_APP_PASSWORD` and `workforce_migrations` with `MYSQL_MIGRATIONS_PASSWORD`. `DATABASE_PASSWORD` and `MIGRATIONS_DATABASE_PASSWORD` in `.env` must be the same passwords (they are kept out of the URLs, so any characters work, including `@`, `:`, `/`, and `%`). Changing them later needs a database reset, because MySQL only reads them when the data volume is new. Everyone picks their own passwords (for example `python -c "import secrets; print(secrets.token_hex(16))"`); they are never shared or committed, and CI generates throwaway ones.
- **Networks:** MySQL is only on a private network with the API. The API also joins the shared `workforce-ops` network, where the frontend's nginx reaches it; nginx can never reach the database directly.
- **One API per shared network** (#213): nginx finds the API by the name `api`, so with two backend stacks on the same shared network (say a second one with its own database, for testing) nginx would send requests to each in turn, and links, sign-ins, and changes would fail at random (a link made through one is "not valid" for the other). So before uvicorn starts, the API looks up `api.<shared network>` (`app/core/shared_network.py`, run by the `Dockerfile` when Compose sets `SHARED_API_NAME` and `SHARED_NETWORK_NAME`) and exits with a message naming the other container if one already answers to it. The network is part of the name because the API is also `api` on its private database network, and Docker's DNS answers a plain `api` from that one, where the other stack's API is not. If the lookup fails or does not include the API itself, it is tried again for about 10 seconds, then the API refuses to start rather than start unchecked. A different cause with the same symptom ("This link does not work"): a stack published on a port other than 8080, where nginx's redirects sent the browser to `localhost:8080`, the other stack (frontend #121). To run a second stack, give it a network of its own: set `SHARED_NETWORK`, `SHARED_SUBNET`, and `SHARED_CONTAINER_RANGE` (as the integration test does), and start a frontend on that network too. The frontend checks the same from its side (frontend #119).
- **The migrate tool** (`docker compose run --rm migrate`) is the API's image in its own short-lived container, with the migrations user's password. The running API never gets that password.
- **The shared network's addresses** are fixed (`172.30.250.0/24`, containers in its upper half), so the API can trust nginx's `X-Forwarded-For` for the sign-in limit and nobody else's ([lockouts and rate limits](../architecture/authentication.md#lockouts-and-rate-limits)). If that range is taken on your computer, set `SHARED_SUBNET` and `SHARED_CONTAINER_RANGE` in `.env`. A `workforce-ops` network created before this setting must be recreated once: `docker compose down` in both repositories, then `docker network rm workforce-ops`, then start again.
- **The image** runs as an ordinary user (not root), and `.env` is never copied into it (`.dockerignore`); settings arrive as environment variables when the container starts.
- **The integration test** (`python -m scripts.integration_test`, also run by CI) starts a separate copy with throwaway passwords and free ports, so it never touches your own running copy or its data, then removes it.

### After pulling changes

Each contributor has their own database; GitHub carries its **structure**, never its **data**.

- **Structure** travels as migrations in `migrations/versions/`. After `git pull`, apply any you do not have yet with `docker compose run --rm --build migrate` (`--build` so the image has the new migrations; add `--build` to `docker compose up` too, so the API has the new code). Alembic records the last migration it applied in the `alembic_version` table, so only new ones run, whoever pulls first.
- **Data** stays on each computer and is never committed. To see the same data as everyone else, start from an empty database and load the demo data:

  ```
  docker compose down --volumes                      # deletes your local data
  docker compose up -d --build
  docker compose run --rm migrate
  python -m scripts.seed_demo                        # the two demo companies
  ```

### Database users

The database has two users (T2, #43), so a break-in through the API cannot change the structure or the audit log ([audit log: protection in the database](../architecture/audit-log.md#protection-in-the-database)):

| User | Used by | May |
|---|---|---|
| `workforce_app` (`DATABASE_URL`) | the API, the seed script, the clean-up job | read and write data, table by table as `app/db/grants.py` lists: no structure changes; only add and read audit entries; add, read, and remove (never change) security events |
| `workforce_migrations` (`MIGRATIONS_DATABASE_URL`) | Alembic only (`alembic upgrade head`, `docker compose run --rm migrate`) | everything on this one database, including handing out rights there |

- `docker/mysql/init/01-users.sh` creates both the first time MySQL starts. The application user starts with no rights; every upgrade gives it exactly what `app/db/grants.py` lists and takes away anything else.
- **Rights per table, not one grant for the whole database:** MySQL cannot take a right away from one table once it was granted for the whole database, and the audit tables must not allow `UPDATE` or `DELETE`.
- **Coming from an older setup** (one `workforce_app` user that could do everything): add `MIGRATIONS_DATABASE_URL`, `MIGRATIONS_DATABASE_PASSWORD`, and `MYSQL_MIGRATIONS_PASSWORD` to `.env` (see `.env.example`), then reset the database once, since MySQL only creates users on an empty volume. Your local data is lost; the demo data comes back with the seed script:

  ```
  docker compose down --volumes                      # deletes your local data
  docker compose up -d --build
  docker compose run --rm migrate
  python -m scripts.seed_demo
  ```

## Demo data

`python -m scripts.seed_demo` fills the database with the two demo companies, Northwind Cafe (America/Chicago, `@example.com`) and Summit Outfitters (America/Denver, `@example.org`), each with the same departments, teams, and kinds of people ([organization: demo data](../features/organization.md#demo-data)). Run it from your `.venv` with MySQL running and the migrations applied:

```
docker compose up -d db
alembic upgrade head
python -m scripts.seed_demo
```

- **Same result on every run:** a run only adds what is missing. A company that already exists keeps its structure, people, and roles; it only gains what an earlier run could not add yet: passwords for accounts without one (when `DEMO_PASSWORD` is set) and its shifts (once everyone they need has a password). Running the script again after that changes nothing. To start over, reset the database (`docker compose down --volumes`), then run the three commands again.
- **All or nothing per step:** each company is seeded in three steps, each saved in its own transaction:
  1. the company's structure: departments, teams, people, roles, and role assignments;
  2. the demo password for accounts that have none;
  3. all of its shifts, with their audit entries.

  If a step stops part way (an error, a lost connection), nothing of that step is kept, and the steps before it stay as they were. So a failed first step leaves no trace of the company, and the next run builds it from the start; a refused shift keeps none of the shifts, but the company and its passwords stay, and the next run tries the shifts again. The steps are separate on purpose: the structure can be seeded without `DEMO_PASSWORD`, and the passwords and shifts added on a later run.
- **Refuses to run when `APP_ENV=production`.**
- **Built alike on purpose:** the same department and team names in both companies, so a leak from one company into the other is obvious in tests and demos.
- **Demo password:** set `DEMO_PASSWORD` in `.env` (at least 15 characters, not a common password; a few words with spaces work) and every demo account without a password gets it, checked against the password rules and hashed like any other. A weak one is refused before anything changes, and a company that has raised its minimum length (`auth.password_min_length`) refuses a shorter one before any of its accounts get it. Without it, the accounts have no password. Each company gets the four starting roles, and every person their roles: Employee of their home department for everyone, plus Owner or Administrator for the whole company, or Manager of their home department (the Weekend Crew lead: Manager of that one team). Each company also gets about two months of shifts (60 days), created through the schedules service by the managers who plan them, so they pass the same checks as on the website, from the day you run the script, in its own time zone ([organization: demo data](../features/organization.md#demo-data)); a shift that has already ended that day is skipped, as the application would refuse it. They need `DEMO_PASSWORD`: like the application, the script only gives shifts to people who have set up their account, so without it the summary says `shifts wait for passwords`. They are added once: a company that already has shifts is left alone, and a database seeded before shifts existed, or without `DEMO_PASSWORD`, gets them on the next run with it. For fresh weeks later on (the dates are fixed when the shifts are added), or when the script says a company was seeded before someone joined the demo data, reset the database and seed again. If it prints `demo shift refused: ...`, a demo shift breaks an application rule: the message names the shift and the reason, and none of that company's shifts were kept. **Before a demo, seed a few days ahead** (for example the weekend before): on the day, the start of the week then shows shifts that were planned ahead and have since happened, and they can be used to show that an ended shift cannot be changed (409). Seeded on the day itself, the days before it have no shifts.
- **Demo time off:** each company also gets six time-off requests, one in every state, from 1 to 11 days after the run ([time off: demo data](../features/time-off.md#demo-data)). They come right after the shifts and wait for them (`time off waits for shifts`), and are added once; a database seeded before they existed gets them on the next run. The one asked for tomorrow is never reviewed, so it shows as waiting on the day you seed and as declined as not reviewed from the next day: one more reason to seed a few days ahead. If it prints `demo data refused: ... time off for ...`, the application refused a step of the plan in `DEMO_TIME_OFF`: the message names the person, the step, and the reason.
- **Demo announcements:** each company also gets four announcements (company, Kitchen, and Weekend Crew audiences; one edited, one archived; one with bold text and an `<img>` tag shown as plain text), some already read ([announcements: demo data](../features/announcements.md#demo-data)). They need no `DEMO_PASSWORD` and are added once; a database seeded before they existed gets them on the next run. If it prints `demo data refused: ... announcement ...`, the application refused a step of the plan in `DEMO_ANNOUNCEMENTS`: the message names the announcement and the step.
- **Demo security events:** each company also gets security events over the 30 days before the run, and the platform a few events of people not signed in, so the security page has something to show ([organization: demo data](../features/organization.md#demo-data)). They are added once; a database seeded before they existed gets them on the next run. If it prints `demo data refused: the detector does not flag ...`, a demo attack value no longer matches any pattern (the patterns were tuned): change the value in `DEMO_ATTACKS`.
- **Needs `AUDIT_SIGNING_KEY`:** creating roles, assignments, and shifts writes audit entries.
- It runs on your computer, not in the API container (the image does not include `scripts/`).

## Conventions specific to this repository

- New features go in `app/modules/<feature>/` with `router.py`, `schemas.py`, `service.py`, `repository.py`, `models.py`, and `permissions.py`.
- Only `repository.py` talks to the database, and every query is tenant-scoped and parameterized.
- Every service entry point calls `authorize()` with a permission and a target.
- One Alembic migration per PR.
- Security regression tests go in `tests/security/`.
