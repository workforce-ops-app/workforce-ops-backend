"""Organization data over HTTP (docs/features/organization.md). HTTP only: the rules and
the permission checks are in service.py.

Course topic: REST. Each URL names a thing (a collection, or one item in it), the HTTP
method says what to do with it, and the status code says how it went:

    GET    /api/departments[?cursor=]                         200  list (paged)
    GET    /api/departments/mine                              200  yours, with your permissions
    POST   /api/departments  {name, timezone?}                201  create
    PATCH  /api/departments/{id}  {name?, timezone?}          200  rename, change zone
    POST   /api/departments/{id}/archive                      200  archive
    GET    /api/teams[?department_id=][&cursor=]             200  list (paged)
    POST   /api/teams  {department_id, name}                  201  create
    PATCH  /api/teams/{id}  {name}                            200  rename
    POST   /api/teams/{id}/archive                            200  archive
    POST   /api/teams/{id}/members  {user_id}                 201  add someone
    DELETE /api/teams/{id}/members/{user_id}                  204  take someone off
    GET    /api/users[?department_id=][&cursor=]             200  list (paged)
    GET    /api/users/{id}                                    200  one person
    POST   /api/users  {display_name, email, department_id,  201  create an account
                        manager_id?}
    PATCH  /api/users/{id}  {display_name?, email?,           200  change details
                             department_id?}
    POST   /api/users/{id}/deactivate                         200  deactivate
    POST   /api/users/{id}/reactivate                         200  back to invited
    POST   /api/users/{id}/unlock                             200  clear a lockout
    DELETE /api/users/{id}/sessions                           204  sign them out everywhere

Archiving and deactivating are POSTs to an action rather than DELETE, because nothing is
deleted: the record stays for history (decision 0020). Signing someone out is a DELETE: it
does delete their sessions.

Errors: 401 not signed in, 403 not allowed, 404 not found (or another company's), 409 not
allowed in the current state, 422 invalid input. Every change also needs the CSRF token.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Response
from sqlalchemy import select

from app.auth.dependencies import Database, SignedInPerson
from app.authz.check import department_permissions
from app.modules.org import people, service
from app.modules.org.models import Department, Team, User
from app.modules.org.schemas import (
    DeactivatedOut,
    DepartmentCreate,
    DepartmentDetail,
    DepartmentOut,
    DepartmentPage,
    DepartmentUpdate,
    MemberAdd,
    MemberOut,
    MyDepartment,
    MyDepartments,
    TeamCreate,
    TeamOut,
    TeamPage,
    TeamUpdate,
    UserCreate,
    UserOut,
    UserPage,
    UserUpdate,
)

departments = APIRouter(prefix="/api/departments", tags=["departments"])
teams = APIRouter(prefix="/api/teams", tags=["teams"])
users = APIRouter(prefix="/api/users", tags=["users"])


def _department(item: Department) -> DepartmentDetail:
    """A department in the answer shape for the people who manage it."""
    return DepartmentDetail(
        id=item.id, name=item.name, timezone=item.timezone, archived=item.archived_at is not None
    )


def _team(item: Team) -> TeamOut:
    """A team in the agreed answer shape."""
    return TeamOut(
        id=item.id,
        department_id=item.department_id,
        name=item.name,
        archived=item.archived_at is not None,
    )


# --- Departments -----------------------------------------------------------------------


@departments.get("")
def list_departments(
    _current_person: SignedInPerson,
    db: Database,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> DepartmentPage:
    """Return active departments for the signed-in person's company."""

    rows, next_cursor = service.list_departments(db, cursor=cursor, limit=limit)
    items = [
        DepartmentOut(id=department.id, name=department.name, timezone=department.timezone)
        for department in rows
    ]
    return DepartmentPage(items=items, next_cursor=next_cursor)


@departments.get("/mine")
def my_departments(current: SignedInPerson, db: Database) -> MyDepartments:
    """The departments where the signed-in person holds a role, each with the permissions
    they hold there (department_permissions in app/authz/check.py), in name order.

    For the department picker and its screens (found in review): a person sees only the
    departments they are part of, and the tools follow their roles in each one. This only
    shapes the screens; every request is still checked by authorize().
    """
    # Step 1: where the person's roles apply, and what they grant there.
    held = department_permissions(db, current.user)
    if not held:
        return MyDepartments(items=[])
    # Step 2: those departments, in name order (the company filter keeps them to this
    # company; department_permissions already left out archived ones).
    rows = db.scalars(
        select(Department).where(Department.id.in_(held)).order_by(Department.name, Department.id)
    )
    return MyDepartments(
        items=[
            MyDepartment(
                id=department.id,
                name=department.name,
                timezone=department.timezone,
                permissions=sorted(held[department.id]),
            )
            for department in rows
        ]
    )


@departments.post("", status_code=201)
def create_department(
    body: DepartmentCreate, current: SignedInPerson, db: Database
) -> DepartmentDetail:
    return _department(service.create_department(db, current.user, body))


@departments.patch("/{department_id}")
def update_department(
    department_id: uuid.UUID, body: DepartmentUpdate, current: SignedInPerson, db: Database
) -> DepartmentDetail:
    return _department(service.update_department(db, current.user, department_id, body))


@departments.post("/{department_id}/archive")
def archive_department(
    department_id: uuid.UUID, current: SignedInPerson, db: Database
) -> DepartmentDetail:
    return _department(service.archive_department(db, current.user, department_id))


# --- Teams -----------------------------------------------------------------------------


@teams.get("")
def list_teams(
    _current_person: SignedInPerson,
    db: Database,
    department_id: uuid.UUID | None = None,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> TeamPage:
    """Active teams of the signed-in person's company, optionally of one department."""
    rows, next_cursor = service.list_teams(
        db, department_id=department_id, cursor=cursor, limit=limit
    )
    return TeamPage(items=[_team(row) for row in rows], next_cursor=next_cursor)


@teams.post("", status_code=201)
def create_team(body: TeamCreate, current: SignedInPerson, db: Database) -> TeamOut:
    return _team(service.create_team(db, current.user, body))


@teams.patch("/{team_id}")
def rename_team(
    team_id: uuid.UUID, body: TeamUpdate, current: SignedInPerson, db: Database
) -> TeamOut:
    return _team(service.rename_team(db, current.user, team_id, body.name))


@teams.post("/{team_id}/archive")
def archive_team(team_id: uuid.UUID, current: SignedInPerson, db: Database) -> TeamOut:
    return _team(service.archive_team(db, current.user, team_id))


@teams.post("/{team_id}/members", status_code=201)
def add_member(
    team_id: uuid.UUID, body: MemberAdd, current: SignedInPerson, db: Database
) -> MemberOut:
    row = service.add_member(db, current.user, team_id, body.user_id)
    return MemberOut(team_id=row.team_id, user_id=row.user_id)


@teams.delete("/{team_id}/members/{user_id}", status_code=204)
def remove_member(
    team_id: uuid.UUID, user_id: uuid.UUID, current: SignedInPerson, db: Database
) -> Response:
    service.remove_member(db, current.user, team_id, user_id)
    return Response(status_code=204)


# --- People ----------------------------------------------------------------------------


def _person(item: User, team_ids: list[uuid.UUID], above: people.Above) -> UserOut:
    """A person in the agreed answer shape (never the password hash or lockout counter)."""
    return UserOut(
        id=item.id,
        display_name=item.display_name,
        email=item.email,
        department_id=item.department_id,
        team_ids=team_ids,
        status=people.status(item),
        locked=people.is_locked(item),
        you_are_above=above(item.id),
    )


def _one_person(db: Database, viewer: User, item: User) -> UserOut:
    """A single person in the answer shape, with their teams."""
    return _person(item, people.teams_of(db, [item])[item.id], people.above_test(db, viewer))


@users.get("")
def list_people(
    current: SignedInPerson,
    db: Database,
    department_id: uuid.UUID | None = None,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> UserPage:
    """The people the signed-in person may see (user.view, limited to its scope),
    optionally only those whose home department is department_id."""
    rows, next_cursor = people.list_people(
        db, current.user, department_id=department_id, cursor=cursor, limit=limit
    )
    teams_by_person = people.teams_of(db, rows)
    # Worked out once for the whole page, not once per person.
    above = people.above_test(db, current.user)
    return UserPage(
        items=[_person(row, teams_by_person[row.id], above) for row in rows],
        next_cursor=next_cursor,
    )


@users.get("/{user_id}")
def view_person(user_id: uuid.UUID, current: SignedInPerson, db: Database) -> UserOut:
    return _one_person(db, current.user, people.view_person(db, current.user, user_id))


@users.post("", status_code=201)
def create_person(body: UserCreate, current: SignedInPerson, db: Database) -> UserOut:
    return _one_person(db, current.user, people.create_person(db, current.user, body))


@users.patch("/{user_id}")
def change_person(
    user_id: uuid.UUID, body: UserUpdate, current: SignedInPerson, db: Database
) -> UserOut:
    return _one_person(db, current.user, people.change_person(db, current.user, user_id, body))


@users.post("/{user_id}/deactivate")
def deactivate(user_id: uuid.UUID, current: SignedInPerson, db: Database) -> DeactivatedOut:
    done = people.deactivate(db, current.user, user_id, session=current.session)
    shown = _one_person(db, current.user, done.person)
    return DeactivatedOut(**shown.model_dump(), upcoming_shift_ids=done.upcoming_shift_ids)


@users.post("/{user_id}/reactivate")
def reactivate(user_id: uuid.UUID, current: SignedInPerson, db: Database) -> UserOut:
    return _one_person(db, current.user, people.reactivate(db, current.user, user_id))


@users.post("/{user_id}/unlock")
def unlock(user_id: uuid.UUID, current: SignedInPerson, db: Database) -> UserOut:
    return _one_person(db, current.user, people.unlock(db, current.user, user_id))


@users.delete("/{user_id}/sessions", status_code=204)
def sign_out_everywhere(user_id: uuid.UUID, current: SignedInPerson, db: Database) -> Response:
    people.sign_out_everywhere(db, current.user, user_id)
    return Response(status_code=204)


# The app includes the one `router` of each module (app/main.py), so all three collections
# go into it. This comes last: include_router copies the routes defined above at this moment.
router = APIRouter()
router.include_router(departments)
router.include_router(teams)
router.include_router(users)
