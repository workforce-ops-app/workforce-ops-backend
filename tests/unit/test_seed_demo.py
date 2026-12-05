"""The demo seed script (scripts/seed_demo.py): two alike companies with two weeks of
shifts, same result every run.

Runs on SQLite in memory with the org and shift tables, the way the script runs on MySQL.
"""

import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from argon2 import PasswordHasher
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.orm import Session

from app.approvals.models import ApprovalDecision, ApprovalRequest
from app.audit import Actor
from app.audit.models import AuditChainHead, AuditEvent
from app.auth import passwords
from app.auth.passwords import PasswordRejected, verify_password
from app.authz.check import Forbidden, authorize
from app.authz.models import Permission, ReportingLine, Role, RoleAssignment, RolePermission
from app.core.config import get_settings
from app.db.base import Base
from app.detection.patterns import KINDS
from app.modules.announcements import repository as announcement_repository
from app.modules.announcements.models import Announcement, AnnouncementRead
from app.modules.org.models import Company, CompanyLock, Department, Team, TeamMember, User
from app.modules.schedules import service as shift_service
from app.modules.schedules.models import Shift
from app.modules.security.models import PlatformSecurityEvent, SecurityEvent
from app.modules.time_off.models import CoverageOffer, TimeOffRequest
from app.settings.models import CompanySetting, DepartmentSetting
from app.settings.service import PASSWORD_MIN_LENGTH, change_setting
from app.tenancy.context import set_company
from scripts import seed_demo
from tests.audit_data import TEST_KEY, use_key

# The tables the seed fills: the company's structure and people, its roles, its shifts, its
# security events, and the audit log their creation is written to.
ORG_TABLES = [
    model.__table__
    for model in (
        Company,
        CompanyLock,  # every new company gets its lock row in the same save (#198)
        Department,
        Team,
        User,
        TeamMember,
        Permission,
        Role,
        RolePermission,
        RoleAssignment,
        ReportingLine,
        AuditChainHead,
        AuditEvent,
        Shift,
        CompanySetting,
        SecurityEvent,
        PlatformSecurityEvent,
        Announcement,
        AnnouncementRead,
        ApprovalRequest,
        ApprovalDecision,
        TimeOffRequest,
        CoverageOffer,  # deciding time off ends any coworkers' offers (coverage.md)
        DepartmentSetting,  # asking with offers reads the department's minimum
    )
]

# The moment the tests seed at: Monday, October 5, 2026, before any shift starts in either
# company (1:00 in Chicago, midnight in Denver), so every shift of the two weeks is ahead.
NOW = datetime(2026, 10, 5, 6, 0, tzinfo=UTC)
# Fourteen days from a Monday: the weekly pattern twice.
# NOW is a Monday: the week pattern repeats for DEMO_DAYS days from it (#235: about two
# months, so the last week is partial).
SHIFTS_PER_COMPANY = sum(
    1
    for day in range(seed_demo.DEMO_DAYS)
    for item in seed_demo.WEEK_PATTERN
    if item.weekday == day % 7
)
OPEN_PER_COMPANY = sum(
    1
    for day in range(seed_demo.DEMO_DAYS)
    for item in seed_demo.WEEK_PATTERN
    if item.weekday == day % 7 and item.worker is None
)
# Parts of the summary line the script prints for each company.
ADDED = f"{SHIFTS_PER_COMPANY} shifts added"
NO_PASSWORD = "no DEMO_PASSWORD, so no one can sign in"
WAITING = "shifts wait for passwords"
# The demo security events (DT6): one per pattern the detector finds in each spread-out
# attack, the burst's rows up to the rate cap, and the burst's one summary row.
EVENTS_PER_COMPANY = (
    sum(len(seed_demo.inspect([(a.field, a.value)])) for a in seed_demo.DEMO_ATTACKS)
    + seed_demo.PER_MINUTE
    + 1
)
EVENTS = f"{EVENTS_PER_COMPANY} security events added"
NO_EVENTS = "0 security events added"
# The demo announcements (AN3), added once per company.
NEWS = f"{len(seed_demo.DEMO_ANNOUNCEMENTS)} announcements added"
NO_NEWS = "0 announcements added"
# The demo time-off requests (SD2), added once the company has its shifts.
TIME_OFF = f"{len(seed_demo.DEMO_TIME_OFF) + len(seed_demo.DEMO_COVERAGE)} time-off requests added"
TIME_OFF_WAITS = "time off waits for shifts"
# The platform's line: its events of people not signed in, plus one drop count.
PLATFORM_EVENTS = (
    sum(len(seed_demo.inspect([(a[3], a[4])])) for a in seed_demo.PLATFORM_ATTACKS) + 1
)
PLATFORM = f"Platform: {PLATFORM_EVENTS} security events added"
PLATFORM_NOTHING = "Platform: 0 security events added"

DEMO_PASSWORD = "a calm river bends at dusk"
# People in each demo company.
PEOPLE = 10
# The reporting lines each company gets (Z2).
LINES = len(seed_demo.REPORTING_LINES)
# The end of a company's line when a rerun has nothing left to add.
NOTHING_NEW = (
    "0 reporting lines added; demo password set for 0 accounts; 0 shifts added; "
    "0 time-off requests added; 0 announcements added; 0 security events added"
)
# Every account given the demo password.
ALL_PASSWORDS = f"demo password set for {PEOPLE} accounts"


def stored(moment: datetime) -> datetime:
    """A moment as the database stores it: UTC without a zone."""
    return moment.astimezone(UTC).replace(tzinfo=None)


@pytest.fixture(autouse=True)
def service_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The schedules service checks "has this shift already ended?" against the real
    clock. The tests seed at a fixed moment (NOW), so the service's clock is set to it too;
    a test that seeds at another moment sets both."""
    monkeypatch.setattr(shift_service, "utcnow", lambda: stored(NOW))


@pytest.fixture(autouse=True)
def quick_hashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cheap Argon2 settings for these tests, so hashing 18 accounts takes no time. The
    real settings are tested in tests/unit/test_passwords.py."""
    monkeypatch.setattr(
        passwords, "_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    )


@pytest.fixture(autouse=True)
def audit_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """A test signing key: creating roles writes audit entries. Settings are read again
    after each test, without this test's environment."""
    use_key(monkeypatch, tmp_path, TEST_KEY)
    yield
    get_settings.cache_clear()


@pytest.fixture
def engine() -> Iterator[Engine]:
    """An empty in-memory database with the org tables."""
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine, tables=ORG_TABLES)
    yield engine
    engine.dispose()


def company_ids(engine: Engine) -> dict[str, uuid.UUID]:
    """Every company's ID by name, read by platform code (no company on the session)."""
    with Session(engine) as platform:
        return {c.name: c.id for c in platform.scalars(select(Company))}


def count(engine: Engine, company_id: uuid.UUID, model: type) -> int:
    """How many rows of a company-owned table belong to one company.

    Counts a model column (company_id), so the company filter applies; a count that only
    names the model in select_from would be refused by the filter as unsafe.
    """
    with Session(engine) as session:
        set_company(session, company_id)
        return session.scalar(select(func.count(model.company_id))) or 0  # type: ignore[attr-defined]


def test_it_creates_two_alike_companies(engine: Engine) -> None:
    lines = seed_demo.seed(engine, now=NOW)

    assert lines == [
        f"Northwind Cafe: created; {LINES} reporting lines added; {NO_PASSWORD}; {WAITING}; "
        f"{TIME_OFF_WAITS}; {NEWS}; {EVENTS}",
        f"Summit Outfitters: created; {LINES} reporting lines added; {NO_PASSWORD}; {WAITING}; "
        f"{TIME_OFF_WAITS}; {NEWS}; {EVENTS}",
        PLATFORM,
    ]
    ids = company_ids(engine)
    assert set(ids) == {"Northwind Cafe", "Summit Outfitters"}

    # Built alike on purpose: the same numbers of everything in both companies.
    for company_id in ids.values():
        assert count(engine, company_id, Department) == 3
        assert count(engine, company_id, Team) == 4
        assert count(engine, company_id, User) == PEOPLE
        assert count(engine, company_id, TeamMember) == PEOPLE

    # And the same department names, so a leak between the two is obvious.
    names = []
    for company_id in ids.values():
        with Session(engine) as session:
            set_company(session, company_id)
            names.append(sorted(session.scalars(select(Department.name))))
    assert names[0] == names[1] == ["Front of House", "Kitchen", "Office"]


def test_running_it_twice_changes_nothing(engine: Engine) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, NOW)
    lines = seed_demo.seed(engine, DEMO_PASSWORD, NOW)

    assert lines == [
        f"Northwind Cafe: already there; {NOTHING_NEW}",
        f"Summit Outfitters: already there; {NOTHING_NEW}",
        PLATFORM_NOTHING,
    ]
    assert len(company_ids(engine)) == 2
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, User) == PEOPLE
        assert count(engine, company_id, Shift) == SHIFTS_PER_COMPANY


def test_a_failure_part_way_leaves_nothing_behind_and_a_rerun_completes(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fail while creating the people: after the company row and the departments exist,
    # before the company is finished.
    def broken_email(person: seed_demo.Person, domain: str) -> str:
        raise RuntimeError("simulated failure part way through")

    real_email_for = seed_demo.email_for
    monkeypatch.setattr(seed_demo, "email_for", broken_email)
    with pytest.raises(RuntimeError, match="simulated"):
        seed_demo.seed(engine, now=NOW)

    # Nothing was saved, not even the company row: otherwise the next run would find the
    # name, report "already there", and never finish the company.
    assert company_ids(engine) == {}

    # Once the cause is gone, the next run creates both companies completely.
    # (Only this one patch is undone: the signing key from the fixture stays set.)
    monkeypatch.setattr(seed_demo, "email_for", real_email_for)
    lines = seed_demo.seed(engine, now=NOW)
    assert [line.split(";")[0] for line in lines] == [
        "Northwind Cafe: created",
        "Summit Outfitters: created",
        PLATFORM,
    ]
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, Department) == 3
        assert count(engine, company_id, User) == PEOPLE


def test_emails_use_the_reserved_domains(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    ids = company_ids(engine)

    with Session(engine) as session:
        set_company(session, ids["Northwind Cafe"])
        northwind = session.scalars(select(User)).all()
    with Session(engine) as session:
        set_company(session, ids["Summit Outfitters"])
        summit = session.scalars(select(User)).all()

    assert all(u.email.endswith("@example.com") for u in northwind)
    assert all(u.email.endswith("@example.org") for u in summit)
    assert "ana.diaz@example.com" in {u.email for u in northwind}
    # Without DEMO_PASSWORD nobody has a password, so nobody can sign in.
    assert all(u.password_hash is None for u in [*northwind, *summit])


def all_users(engine: Engine) -> list[User]:
    """Every demo account, read company by company."""
    users: list[User] = []
    for company_id in company_ids(engine).values():
        with Session(engine) as session:
            set_company(session, company_id)
            users.extend(session.scalars(select(User)))
    return users


def test_a_demo_password_is_hashed_for_every_account(engine: Engine) -> None:
    lines = seed_demo.seed(engine, DEMO_PASSWORD, NOW)

    assert lines == [
        f"Northwind Cafe: created; {LINES} reporting lines added; {ALL_PASSWORDS}; {ADDED}; "
        f"{TIME_OFF}; {NEWS}; {EVENTS}",
        f"Summit Outfitters: created; {LINES} reporting lines added; {ALL_PASSWORDS}; {ADDED}; "
        f"{TIME_OFF}; {NEWS}; {EVENTS}",
        PLATFORM,
    ]
    users = all_users(engine)
    # Stored as hashes that verify, each with its own salt, never as the password itself.
    assert all(u.password_hash and verify_password(u.password_hash, DEMO_PASSWORD) for u in users)
    assert len({u.password_hash for u in users}) == len(users)
    assert all(u.password_changed_at is not None for u in users)


def test_a_rerun_only_fills_in_missing_passwords(engine: Engine) -> None:
    # Seeded before passwords existed, then again with DEMO_PASSWORD: the accounts get it.
    seed_demo.seed(engine, now=NOW)
    lines = seed_demo.seed(engine, DEMO_PASSWORD, NOW)
    hashes = {u.id: u.password_hash for u in all_users(engine)}

    assert lines[0] == (
        "Northwind Cafe: already there; 0 reporting lines added; "
        f"demo password set for {PEOPLE} accounts; {ADDED}; {TIME_OFF}; {NO_NEWS}; {NO_EVENTS}"
    )
    # A third run changes nothing: everyone already has a password, and the shifts exist.
    assert seed_demo.seed(engine, DEMO_PASSWORD, NOW)[0] == (
        f"Northwind Cafe: already there; {NOTHING_NEW}"
    )
    assert {u.id: u.password_hash for u in all_users(engine)} == hashes


@pytest.mark.parametrize("weak", ["too short", "000000000000000", "Northwind Cafe all day long"])
def test_a_weak_demo_password_changes_nothing(engine: Engine, weak: str) -> None:
    # Checked against the rules for every demo person before anything is created.
    with pytest.raises(PasswordRejected):
        seed_demo.seed(engine, weak)
    assert company_ids(engine) == {}


def test_a_company_with_a_longer_minimum_refuses_a_shorter_demo_password(
    engine: Engine,
) -> None:
    # Northwind Cafe is seeded without passwords, then raises its minimum past the length
    # of the demo password (26 characters).
    seed_demo.seed(engine, now=NOW)
    northwind = company_ids(engine)["Northwind Cafe"]
    with Session(engine) as session:
        set_company(session, northwind)
        change_setting(session, PASSWORD_MIN_LENGTH, 30, actor=Actor.system())
        session.commit()

    # Its own minimum applies, as for any password set there: refused, and none kept.
    with pytest.raises(seed_demo.SeedRefused, match="Northwind Cafe.*at least 30"):
        seed_demo.seed(engine, DEMO_PASSWORD, NOW)
    assert not any(u.password_hash for u in all_users(engine))


def test_the_people_cover_the_cases_later_slices_need() -> None:
    for plan in seed_demo.DEMO_COMPANIES:
        roles = [person.role for person in plan.people]
        teams = [person.teams for person in plan.people]

        # Every starting role (assigned in Z1).
        assert set(roles) == {"owner", "administrator", "manager", "employee"}
        # Someone on two teams, and someone on none.
        assert any(len(t) == 2 for t in teams)
        assert any(len(t) == 0 for t in teams)
        # A manager of a whole department, and a manager of one team only.
        managers = [person for person in plan.people if person.role == "manager"]
        assert any(person.manages is None for person in managers)
        assert any(person.manages is not None for person in managers)


def test_the_crew_lead_manages_only_their_team(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for plan in seed_demo.DEMO_COMPANIES:
        lead_name = plan.people[seed_demo.CREW_LEAD].name
        with Session(engine) as session:
            set_company(session, company_ids(engine)[plan.name])
            lead = session.scalars(select(User).where(User.display_name == lead_name)).one()
            crew = session.scalars(select(Team).where(Team.name == "Weekend Crew")).one()
            manager = session.scalars(select(Role).where(Role.built_in == "manager")).one()
            managing = [
                (a.scope_type, a.team_id, a.department_id)
                for a in session.scalars(
                    select(RoleAssignment).where(
                        RoleAssignment.user_id == lead.id, RoleAssignment.role_id == manager.id
                    )
                )
            ]
        # Manager of the Weekend Crew, and not of the Kitchen as a whole.
        assert managing == [("team", crew.id, None)]


def test_main_refuses_to_run_in_production(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "sqlite://")
    get_settings.cache_clear()
    try:
        assert seed_demo.main() == 1
    finally:
        get_settings.cache_clear()
    assert "refusing" in capsys.readouterr().out


def test_main_seeds_the_configured_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Run in an empty folder, so a developer's own .env cannot change the settings.
    monkeypatch.chdir(tmp_path)
    # A database file with the tables in place, as migrations would leave it (forward
    # slashes: SQLite URLs do not accept Windows backslashes).
    url = f"sqlite:///{(tmp_path / 'demo.db').as_posix()}"
    setup = create_engine(url)
    Base.metadata.create_all(setup, tables=ORG_TABLES)
    setup.dispose()

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.delenv("DATABASE_PASSWORD", raising=False)
    get_settings.cache_clear()
    try:
        assert seed_demo.main() == 0
    finally:
        get_settings.cache_clear()
    assert "Northwind Cafe: created" in capsys.readouterr().out


def test_main_reports_a_refused_demo_shift(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*args: object, **kwargs: object) -> int:
        raise seed_demo.SeedRefused("Northwind Cafe: Kitchen 2026-10-05 07:00-15:00: 409")

    monkeypatch.chdir(tmp_path)
    url = f"sqlite:///{(tmp_path / 'demo.db').as_posix()}"
    setup = create_engine(url)
    Base.metadata.create_all(setup, tables=ORG_TABLES)
    setup.dispose()
    monkeypatch.setattr(seed_demo, "seed_shifts", refuse)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.delenv("DATABASE_PASSWORD", raising=False)
    get_settings.cache_clear()
    try:
        assert seed_demo.main() == 1
    finally:
        get_settings.cache_clear()
    assert "demo data refused: Northwind Cafe: Kitchen" in capsys.readouterr().out


def test_main_refuses_a_weak_demo_password(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", "sqlite://")
    monkeypatch.setenv("DEMO_PASSWORD", "too short")
    get_settings.cache_clear()
    try:
        assert seed_demo.main() == 1
    finally:
        get_settings.cache_clear()
    assert "refusing DEMO_PASSWORD" in capsys.readouterr().out


# Shifts (SD1)


def shifts_of(engine: Engine, company_id: uuid.UUID) -> list[Shift]:
    """A company's shifts, in time order, read in a session working for that company."""
    with Session(engine) as session:
        set_company(session, company_id)
        return list(session.scalars(select(Shift).order_by(Shift.starts_at)))


def test_each_company_gets_two_alike_weeks_of_shifts(engine: Engine) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, NOW)

    summaries = []
    for _name, company_id in sorted(company_ids(engine).items()):
        shifts = shifts_of(engine, company_id)
        with Session(engine) as session:
            set_company(session, company_id)
            departments = {d.id: d.name for d in session.scalars(select(Department))}
        summaries.append(
            (
                len(shifts),
                sum(s.status == "open" for s in shifts),
                sorted({departments[s.department_id] for s in shifts}),
            )
        )
        # From today, in the company's own time zone (stored moments are UTC without a
        # zone), for DEMO_DAYS days.
        zone = ZoneInfo(shifts[0].timezone)
        first_local = shifts[0].starts_at.replace(tzinfo=UTC).astimezone(zone)
        last_local = shifts[-1].starts_at.replace(tzinfo=UTC).astimezone(zone)
        assert first_local.date() == NOW.astimezone(zone).date() == date(2026, 10, 5)
        assert last_local.date() == date(2026, 10, 5) + timedelta(days=seed_demo.DEMO_DAYS - 1)

    # Built alike: the same number of shifts and open shifts, in the same two departments.
    assert summaries[0] == summaries[1]
    assert summaries[0] == (SHIFTS_PER_COMPANY, OPEN_PER_COMPANY, ["Front of House", "Kitchen"])


def test_shifts_start_at_local_times_in_each_company_zone(engine: Engine) -> None:
    # A Monday in October (daylight-saving time in both zones).
    for plan in seed_demo.DEMO_COMPANIES:
        seed_demo.seed_company(engine, plan)
        seed_demo.set_demo_passwords(engine, plan, DEMO_PASSWORD)
        seed_demo.seed_shifts(engine, plan, NOW)
    ids = company_ids(engine)

    northwind = shifts_of(engine, ids["Northwind Cafe"])[0]
    summit = shifts_of(engine, ids["Summit Outfitters"])[0]
    # 7:00 in Chicago (UTC-5) and 7:00 in Denver (UTC-6), stored in UTC.
    assert northwind.starts_at == datetime(2026, 10, 5, 12, 0)
    assert northwind.timezone == "America/Chicago"
    assert summit.starts_at == datetime(2026, 10, 5, 13, 0)
    assert summit.timezone == "America/Denver"


def test_local_times_follow_daylight_saving() -> None:
    # Clocks in Chicago fall back on November 1, 2026: 7:00 is 12:00 UTC before, 13:00 after.
    assert seed_demo.local_to_utc(date(2026, 10, 30), "07:00", "America/Chicago") == datetime(
        2026, 10, 30, 12, 0
    )
    assert seed_demo.local_to_utc(date(2026, 11, 2), "07:00", "America/Chicago") == datetime(
        2026, 11, 2, 13, 0
    )


def test_shifts_that_already_ended_are_never_created(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Seeded on Wednesday, October 7 at 16:00 in Chicago: Wednesday's 7:00 to 15:00 shift
    # is over, so it is skipped, as the API would refuse it. The 15:00 shift has started
    # but not ended, so it is kept.
    wednesday_afternoon = datetime(2026, 10, 7, 21, 0, tzinfo=UTC)
    monkeypatch.setattr(shift_service, "utcnow", lambda: stored(wednesday_afternoon))
    plan = seed_demo.DEMO_COMPANIES[0]
    seed_demo.seed_company(engine, plan)
    seed_demo.set_demo_passwords(engine, plan, DEMO_PASSWORD)

    added = seed_demo.seed_shifts(engine, plan, wednesday_afternoon)

    shifts = shifts_of(engine, company_ids(engine)[plan.name])
    # From a Wednesday (weekday 2) the DEMO_DAYS days hold a different mix of weekdays
    # than from a Monday, so count them from this start; then one is over.
    from_wednesday = sum(
        1
        for day in range(seed_demo.DEMO_DAYS)
        for item in seed_demo.WEEK_PATTERN
        if item.weekday == (day + 2) % 7
    )
    assert added == len(shifts) == from_wednesday - 1
    stored_now = wednesday_afternoon.replace(tzinfo=None)
    assert all(s.ends_at > stored_now for s in shifts)
    # The first one kept is Wednesday's 15:00 shift (20:00 UTC).
    assert shifts[0].starts_at == datetime(2026, 10, 7, 20, 0)


def test_demo_shifts_follow_the_rules_the_api_enforces(engine: Engine) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, NOW)

    for company_id in company_ids(engine).values():
        shifts = shifts_of(engine, company_id)
        with Session(engine) as session:
            set_company(session, company_id)
            users = {u.id: u for u in session.scalars(select(User))}
            homes = {u.id: u.department_id for u in users.values()}
            team_departments: dict[uuid.UUID, set[uuid.UUID]] = {}
            for member, department_id in session.execute(
                select(TeamMember.user_id, Team.department_id).join(
                    Team, Team.id == TeamMember.team_id
                )
            ):
                team_departments.setdefault(member, set()).add(department_id)

        for shift in shifts:
            # At most 12 hours, ending after it starts.
            assert timedelta(0) < shift.ends_at - shift.starts_at <= timedelta(hours=12)
            # Open shifts have nobody; scheduled ones have someone.
            assert (shift.status == "open") == (shift.employee_id is None)
            # Only someone whose home department it is, or who is on a team in it, who has
            # set up their account and is not deactivated.
            if shift.employee_id is not None:
                worker = users[shift.employee_id]
                assert worker.password_hash is not None
                assert worker.deactivated_at is None
                allowed = {homes[shift.employee_id], *team_departments.get(shift.employee_id, ())}
                assert shift.department_id in allowed

        # Nobody is booked on two shifts at the same time.
        by_person: dict[uuid.UUID, list[Shift]] = {}
        for shift in shifts:
            if shift.employee_id is not None:
                by_person.setdefault(shift.employee_id, []).append(shift)
        for own in by_person.values():
            for earlier, later in zip(own, own[1:], strict=False):
                assert earlier.ends_at <= later.starts_at


def test_notes_and_events_appear_in_the_first_week_only(engine: Engine) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, NOW)
    shifts = shifts_of(engine, company_ids(engine)["Northwind Cafe"])
    first_week_end = min(s.starts_at for s in shifts) + timedelta(days=7)

    with_text = [s for s in shifts if s.notes or s.event_name]
    assert len(with_text) == 2
    assert all(s.starts_at < first_week_end for s in with_text)


def test_every_demo_shift_is_in_the_audit_log_under_its_planner(engine: Engine) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, NOW)

    for plan in seed_demo.DEMO_COMPANIES:
        company_id = company_ids(engine)[plan.name]
        with Session(engine) as session:
            set_company(session, company_id)
            created = session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "shift.created", AuditEvent.company_id == company_id
                )
            ).all()
            names = {u.id: u.display_name for u in session.scalars(select(User))}
            departments = {d.id: d.name for d in session.scalars(select(Department))}
        shifts = {s.id: s for s in shifts_of(engine, company_id)}
        # Each company's entries are in that company's own chain, one per shift.
        assert {event.target_id for event in created} == set(shifts)

        # Created by a person, as on the website: the Weekend Crew lead for the crew's
        # Saturday Kitchen shifts, the department's manager for every other shift.
        lead = plan.people[seed_demo.CREW_LEAD].name
        for event in created:
            assert event.actor_type == "user"
            shift = shifts[event.target_id]
            local = shift.starts_at.replace(tzinfo=UTC).astimezone(ZoneInfo(shift.timezone))
            department = departments[shift.department_id]
            if department == "Kitchen" and local.weekday() == 5:
                expected = lead
            else:
                expected = plan.people[seed_demo.DEPARTMENT_MANAGER[department]].name
            assert names[event.actor_id] == expected  # type: ignore[index]


def test_a_shift_the_application_refuses_stops_the_seed_and_keeps_none(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The Weekend Crew lead tries to plan an open Kitchen shift. An open shift belongs to
    # its department alone, outside the lead's one team, so authorize() refuses it (403),
    # as it would on the website.
    open_by_lead = seed_demo.ShiftPlan(
        6, "Kitchen", "10:00", "18:00", None, "Prep line", planner=seed_demo.CREW_LEAD
    )
    monkeypatch.setattr(seed_demo, "WEEK_PATTERN", (*seed_demo.WEEK_PATTERN, open_by_lead))
    plan = seed_demo.DEMO_COMPANIES[0]
    seed_demo.seed_company(engine, plan)
    seed_demo.set_demo_passwords(engine, plan, DEMO_PASSWORD)

    with pytest.raises(seed_demo.SeedRefused) as refused:
        seed_demo.seed_shifts(engine, plan, NOW)

    # The message names the shift, its planner, and the reason.
    assert "Kitchen 2026-10-11 10:00-18:00, planned by Felix Grant: 403" in str(refused.value)
    # All or nothing: none of the shifts before it were kept, nor their audit entries.
    company_id = company_ids(engine)[plan.name]
    assert count(engine, company_id, Shift) == 0
    with Session(engine) as session:
        set_company(session, company_id)
        assert not session.scalars(
            select(AuditEvent).where(AuditEvent.action == "shift.created")
        ).first()


def test_a_company_seeded_before_shifts_gets_them_on_the_next_run(engine: Engine) -> None:
    # As if seeded by the script before SD1: companies and people, no shifts.
    for plan in seed_demo.DEMO_COMPANIES:
        seed_demo.seed_company(engine, plan)

    lines = seed_demo.seed(engine, DEMO_PASSWORD, NOW)

    assert lines[0] == (
        f"Northwind Cafe: already there; {LINES} reporting lines added; "
        f"demo password set for {PEOPLE} accounts; {ADDED}; {TIME_OFF}; {NEWS}; {EVENTS}"
    )
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, Shift) == SHIFTS_PER_COMPANY


def test_shifts_wait_until_everyone_on_them_has_a_password(engine: Engine) -> None:
    # The API never gives a shift to someone who has not set up their account (an invited
    # person, without a password), so the seed does not either.
    seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, Shift) == 0

    # Once DEMO_PASSWORD is set, the next run adds them.
    lines = seed_demo.seed(engine, DEMO_PASSWORD, NOW)
    assert all(f"; {ADDED};" in line for line in lines[:2])


@pytest.mark.parametrize("who", [seed_demo.KITCHEN_A, seed_demo.CREW_LEAD])
def test_a_deactivated_worker_or_planner_holds_back_the_shifts(engine: Engine, who: int) -> None:
    # A deactivated worker cannot be assigned, and a deactivated manager holds no
    # permissions: the shifts wait instead of failing part way.
    plan = seed_demo.DEMO_COMPANIES[0]
    seed_demo.seed_company(engine, plan)
    seed_demo.set_demo_passwords(engine, plan, DEMO_PASSWORD)
    with Session(engine) as session:
        set_company(session, company_ids(engine)[plan.name])
        name = plan.people[who].name
        user = session.scalars(select(User).where(User.display_name == name)).one()
        user.deactivated_at = datetime(2026, 1, 1)
        session.commit()

    assert seed_demo.seed_shifts(engine, plan, NOW) is None


def test_a_company_from_an_older_seed_is_told_to_reset(engine: Engine) -> None:
    # Seeded before the Weekend Crew lead joined the demo data: the script never changes an
    # existing company, so instead of failing part way it says how to rebuild.
    plan = seed_demo.DEMO_COMPANIES[0]
    older = seed_demo.CompanyPlan(
        plan.name, plan.timezone, plan.email_domain, plan.people[: seed_demo.CREW_LEAD]
    )
    seed_demo.seed_company(engine, older)
    seed_demo.set_demo_passwords(engine, older, DEMO_PASSWORD)

    with pytest.raises(seed_demo.SeedRefused, match="before Felix Grant joined.*reset"):
        seed_demo.seed_shifts(engine, plan, NOW)
    assert count(engine, company_ids(engine)[plan.name], Shift) == 0


# --- Reporting lines (Z2) ------------------------------------------------------------------


def chain_facts(engine: Engine, company: str) -> tuple[dict[str, set[str]], dict[str, User]]:
    """Each person's direct managers by name, and the people by name, in one company."""
    with Session(engine) as session:
        set_company(session, company_ids(engine)[company])
        people = {u.display_name: u for u in session.scalars(select(User))}
        names = {u.id: u.display_name for u in people.values()}
        managers: dict[str, set[str]] = {name: set() for name in people}
        for line in session.scalars(select(ReportingLine)):
            managers[names[line.employee_id]].add(names[line.manager_id])
        for person in people.values():
            session.expunge(person)
        return managers, people


def test_the_reporting_lines_cover_every_case_the_rules_need(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    managers, _ = chain_facts(engine, "Northwind Cafe")
    # Several levels: Cara -> Felix (crew lead) -> Ana (Kitchen) -> Marcus -> Olivia.
    assert managers["Cara Lund"] == {"Felix Grant"}
    assert managers["Felix Grant"] == {"Ana Diaz"}
    assert managers["Ana Diaz"] == {"Marcus Lee"}
    assert managers["Marcus Lee"] == {"Olivia Hart"}
    # Two managers.
    assert managers["Ben Okafor"] == {"Ana Diaz", "Felix Grant"}
    # An administrator over another administrator.
    assert managers["Sofia Reyes"] == {"Marcus Lee"}
    # Nobody above: the owner, and Ella, whom only the owner manages.
    assert managers["Olivia Hart"] == set()
    assert managers["Ella Novak"] == set()


def test_both_companies_get_the_same_shape_of_chain(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for plan in seed_demo.DEMO_COMPANIES:
        managers, _ = chain_facts(engine, plan.name)
        people = plan.people
        for manager, employee in seed_demo.REPORTING_LINES:
            assert people[manager].name in managers[people[employee].name]
        assert sum(len(m) for m in managers.values()) == LINES


def test_the_seeded_chain_decides_who_may_act_on_whom(engine: Engine) -> None:
    # The demo data through authorize() (app/authz/check.py), as the application uses it.
    seed_demo.seed(engine, now=NOW)
    with Session(engine) as session:
        set_company(session, company_ids(engine)["Northwind Cafe"])
        people = {u.display_name: u for u in session.scalars(select(User))}
        # Ana manages the Kitchen and is above Ben: she may review his time off.
        authorize(session, people["Ana Diaz"], "time_off.review", people["Ben Okafor"])
        # Priya manages Front of House, but nobody reports to her except Diego: not Ella.
        with pytest.raises(Forbidden):
            authorize(session, people["Priya Shah"], "time_off.review", people["Ella Novak"])
        # Sofia is an administrator, but below Marcus: she may not manage his account.
        with pytest.raises(Forbidden):
            authorize(session, people["Sofia Reyes"], "user.manage", people["Marcus Lee"])
        # Marcus is above Cara through two managers.
        authorize(session, people["Marcus Lee"], "user.manage", people["Cara Lund"])


def test_each_reporting_line_is_audited(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    company_id = company_ids(engine)["Northwind Cafe"]
    with Session(engine) as session:
        set_company(session, company_id)
        # The audit log is not filtered by company (audit-log.md), so ask for this
        # company's entries by name.
        added = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "reporting_line.added", AuditEvent.company_id == company_id
            )
        ).all()
        assert len(added) == LINES
        assert all(entry.actor_type == "system" for entry in added)


def test_a_company_seeded_before_the_second_administrator_must_be_reset(engine: Engine) -> None:
    # As if seeded by an older script: the company exists without Sofia Reyes.
    plan = seed_demo.DEMO_COMPANIES[0]
    older = seed_demo.CompanyPlan(
        plan.name, plan.timezone, plan.email_domain, plan.people[: seed_demo.SECOND_ADMINISTRATOR]
    )
    seed_demo.seed_company(engine, older)
    with pytest.raises(seed_demo.SeedRefused) as refused:
        seed_demo.seed_reporting_lines(engine, plan)
    assert "seeded before Sofia Reyes joined the demo data" in str(refused.value)
    # Nothing was kept.
    assert count(engine, company_ids(engine)[plan.name], ReportingLine) == 0


# --- Demo security events (DT6) --------------------------------------------------------


def events_of(engine: Engine, company_id: uuid.UUID) -> list[SecurityEvent]:
    """A company's security events, in its own session."""
    with Session(engine) as session:
        set_company(session, company_id)
        rows = list(session.scalars(select(SecurityEvent)))
        session.expunge_all()
        return rows


def test_each_company_gets_every_attack_type_from_several_people(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        rows = events_of(engine, company_id)
        assert len(rows) == EVENTS_PER_COMPANY
        kinds = {row.kind for row in rows}
        assert kinds == {f"detection.{kind}" for kind in KINDS} | {"detection.summary"}
        assert len({row.user_id for row in rows}) >= 4
        # Every detection row carries the pattern the real detector found.
        assert all(row.pattern_id for row in rows if row.kind != "detection.summary")


def test_the_two_summary_windows_show_different_counts(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    now = NOW.replace(tzinfo=None)
    for company_id in company_ids(engine).values():
        rows = events_of(engine, company_id)
        week = [r for r in rows if r.occurred_at >= now - timedelta(days=7)]
        month = [r for r in rows if r.occurred_at >= now - timedelta(days=30)]
        assert len(month) == len(rows)  # everything is within the last 30 days
        assert 0 < len(week) < len(month)
        assert all(r.occurred_at <= now for r in rows)  # nothing in the future


def test_the_burst_is_cut_short_by_the_rate_cap(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        rows = events_of(engine, company_id)
        summaries = [r for r in rows if r.kind == "detection.summary"]
        # One summary row standing for the burst's events past the cap, from the burst's
        # sender, dated at the end of the burst's minute.
        assert [s.count for s in summaries] == [seed_demo.BURST_SIZE - seed_demo.PER_MINUTE]
        burst_rows = [r for r in rows if r.user_id == summaries[0].user_id and r.count == 1]
        assert len([r for r in burst_rows if r.excerpt == seed_demo.BURST.value]) == (
            seed_demo.PER_MINUTE
        )


def test_an_excerpt_shows_text_that_would_run_if_shown_unsafely(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        excerpts = {row.excerpt for row in events_of(engine, company_id)}
        assert "<img src=x onerror=alert(1)>" in excerpts


def test_no_demo_event_crosses_companies(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    ids = company_ids(engine)
    for name, company_id in ids.items():
        with Session(engine) as session:
            set_company(session, company_id)
            own_people = set(session.scalars(select(User.id)))
        rows = events_of(engine, company_id)
        assert rows and {row.company_id for row in rows} == {company_id}, name
        assert {row.user_id for row in rows} <= own_people, name


def test_people_not_signed_in_and_dropped_copies_go_to_the_platform(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    with Session(engine) as platform:
        rows = list(platform.scalars(select(PlatformSecurityEvent)))
    assert len(rows) == PLATFORM_EVENTS
    dropped = [r for r in rows if r.kind == "detection.dropped"]
    assert [r.count for r in dropped] == [seed_demo.DEMO_DROPPED[1]]
    assert any(r.kind.startswith("detection.") and r.pattern_id for r in rows)


def test_security_events_are_added_once(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    lines = seed_demo.seed(engine, now=NOW)
    assert lines[0].endswith(NO_EVENTS) and lines[-1] == PLATFORM_NOTHING
    for company_id in company_ids(engine).values():
        assert len(events_of(engine, company_id)) == EVENTS_PER_COMPANY


def test_a_demo_value_the_detector_does_not_flag_stops_the_seed(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    harmless = seed_demo.DemoAttack(
        seed_demo.KITCHEN_A, 1, 9, "POST", "/api/shifts", "body.notes", "Bring the menus"
    )
    monkeypatch.setattr(seed_demo, "DEMO_ATTACKS", (harmless,))
    with pytest.raises(seed_demo.SeedRefused, match="does not flag"):
        seed_demo.seed(engine, now=NOW)


# --- Demo announcements (AN3) ---------------------------------------------------------


def announcements_of(engine: Engine, company_id: uuid.UUID) -> dict[str, Announcement]:
    """A company's announcements by title, in its own session."""
    with Session(engine) as session:
        set_company(session, company_id)
        rows = {a.title: a for a in session.scalars(select(Announcement))}
        session.expunge_all()
        return rows


def test_each_company_gets_every_kind_of_announcement(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for plan in seed_demo.DEMO_COMPANIES:
        company_id = company_ids(engine)[plan.name]
        rows = announcements_of(engine, company_id)
        assert set(rows) == {a.title for a in seed_demo.DEMO_ANNOUNCEMENTS}
        with Session(engine) as session:
            set_company(session, company_id)
            names = {u.id: u.display_name for u in session.scalars(select(User))}
            departments = {d.id: d.name for d in session.scalars(select(Department))}
            teams = {t.id: t.name for t in session.scalars(select(Team))}

        for item in seed_demo.DEMO_ANNOUNCEMENTS:
            row = rows[item.title]
            # Posted by the person in the plan, to the audience in the plan.
            assert names[row.author_id] == plan.people[item.author].name
            audience = {
                "company": "company",
                "department": departments.get(row.department_id),  # type: ignore[arg-type]
                "team": teams.get(row.team_id),  # type: ignore[arg-type]
            }[row.audience_type]
            assert audience == item.audience
            # Corrected and archived only where the plan says so.
            assert (row.edited_at is not None) == (item.corrected_body is not None)
            assert row.body == (item.corrected_body or item.body)
            assert (row.archived_at is not None) == item.archived

        # Every kind of audience, one edited, one archived.
        assert {r.audience_type for r in rows.values()} == {"company", "department", "team"}
        assert sum(r.edited_at is not None for r in rows.values()) == 1
        assert sum(r.archived_at is not None for r in rows.values()) == 1


def test_a_body_keeps_bold_and_unsafe_looking_text_exactly_as_typed(engine: Engine) -> None:
    # Stored as typed, never cleaned up or turned into HTML (T5): the screens show the tag
    # as text, so the demo can point at it.
    seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        bodies = [a.body for a in announcements_of(engine, company_id).values()]
        unsafe = [b for b in bodies if "<img src=x onerror=alert(1)>" in b]
        assert len(unsafe) == 1 and "**the date and its allergens**" in unsafe[0]


def test_the_read_counts_differ(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        rows = announcements_of(engine, company_id)
        with Session(engine) as session:
            set_company(session, company_id)
            counts = announcement_repository.counts(session, [r.id for r in rows.values()])
        by_title = {title: counts[row.id] for title, row in rows.items()}
        # (read, in the audience): everyone for the company, the Kitchen's 4, the crew's 3.
        assert by_title == {
            "Holiday hours": (3, PEOPLE),
            "Welcome to the new schedule": (6, PEOPLE),
            "New allergen labels": (2, 4),
            "Sunday brunch rush": (1, 3),
        }


def test_each_announcement_step_is_audited_under_the_person_who_took_it(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    for plan in seed_demo.DEMO_COMPANIES:
        company_id = company_ids(engine)[plan.name]
        rows = {a.id: a for a in announcements_of(engine, company_id).values()}
        with Session(engine) as session:
            set_company(session, company_id)
            names = {u.id: u.display_name for u in session.scalars(select(User))}
            events = session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action.like("announcement.%"),
                    AuditEvent.company_id == company_id,
                )
            ).all()
        steps = sorted(
            (e.action, rows[e.target_id].title, names[e.actor_id])  # type: ignore[index]
            for e in events
        )
        owner = plan.people[seed_demo.OWNER].name
        lead = plan.people[seed_demo.CREW_LEAD].name
        kitchen = plan.people[seed_demo.KITCHEN_MANAGER].name
        # One entry per post, correction, and archive; read marks are not audited.
        assert steps == sorted(
            [
                ("announcement.posted", "Holiday hours", owner),
                ("announcement.posted", "Welcome to the new schedule", owner),
                ("announcement.posted", "New allergen labels", kitchen),
                ("announcement.posted", "Sunday brunch rush", lead),
                ("announcement.edited", "Sunday brunch rush", lead),
                ("announcement.archived", "Holiday hours", owner),
            ]
        )


def test_announcements_are_added_once(engine: Engine) -> None:
    seed_demo.seed(engine, now=NOW)
    lines = seed_demo.seed(engine, now=NOW)
    assert all(f"; {NO_NEWS};" in line for line in lines[:2])
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, Announcement) == len(seed_demo.DEMO_ANNOUNCEMENTS)
        assert count(engine, company_id, AnnouncementRead) == sum(
            len(a.readers) for a in seed_demo.DEMO_ANNOUNCEMENTS
        )


@pytest.mark.parametrize(
    ("refused", "message"),
    [
        # The Front of House manager may not post to the Kitchen (E11).
        (
            seed_demo.AnnouncementPlan(seed_demo.FRONT_MANAGER, "Kitchen", "Mine", "Text"),
            "posting: 403",
        ),
        # A Front of House employee is not in the Kitchen's audience (I9).
        (
            seed_demo.AnnouncementPlan(
                seed_demo.KITCHEN_MANAGER, "Kitchen", "Mine", "Text", readers=(seed_demo.FRONT_A,)
            ),
            "a read mark: 404",
        ),
    ],
)
def test_a_step_the_application_refuses_stops_the_seed_and_keeps_no_announcement(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    refused: seed_demo.AnnouncementPlan,
    message: str,
) -> None:
    # A valid one first, so the test shows the earlier announcement is not kept either.
    plan = (seed_demo.DEMO_ANNOUNCEMENTS[1], refused)
    monkeypatch.setattr(seed_demo, "DEMO_ANNOUNCEMENTS", plan)
    with pytest.raises(seed_demo.SeedRefused, match=f"announcement 'Mine'.*{message}"):
        seed_demo.seed(engine, now=NOW)
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, Announcement) == 0
        assert count(engine, company_id, AnnouncementRead) == 0


# --- Demo time off (SD2) -----------------------------------------------------------------


@pytest.fixture
def real_clock(monkeypatch: pytest.MonkeyPatch) -> datetime:
    """Seed at the real moment: the time-off service counts days from the real today (it
    refuses days that have started), so the shifts must be from today too for approving a
    request to open some. The schedules service's clock goes back to the real one."""
    monkeypatch.setattr(shift_service, "utcnow", lambda: datetime.now(UTC).replace(tzinfo=None))
    return datetime.now(UTC)


def requests_of(engine: Engine, company_id: uuid.UUID) -> dict[str, list[TimeOffRequest]]:
    """A company's time-off requests by the employee's name, soonest first."""
    with Session(engine) as session:
        set_company(session, company_id)
        names = {u.id: u.display_name for u in session.scalars(select(User))}
        found: dict[str, list[TimeOffRequest]] = {}
        for row in session.scalars(select(TimeOffRequest).order_by(TimeOffRequest.first_day)):
            found.setdefault(names[row.employee_id], []).append(row)
        session.expunge_all()
        return found


def test_each_company_gets_a_time_off_request_in_every_state(
    engine: Engine, real_clock: datetime
) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    for plan in seed_demo.DEMO_COMPANIES:
        found = requests_of(engine, company_ids(engine)[plan.name])
        name = [person.name for person in plan.people].__getitem__
        statuses = {who: [r.status for r in rows] for who, rows in found.items()}
        assert statuses == {
            # Denied (day 4), then waiting (day 10).
            name(seed_demo.FRONT_A): ["denied", "pending"],
            # Moved up: the crew lead denied, the Kitchen manager approved. Then the two
            # asked with offers (DEMO_COVERAGE): still collecting (day 40), and already sent
            # up (day 47).
            name(seed_demo.KITCHEN_A): ["escalated", "collecting", "pending"],
            # Approved (day 8), then waiting on Valentine's Day.
            name(seed_demo.KITCHEN_B): ["approved", "pending"],
            # Tomorrow's, not reviewed yet, then the cancelled one (day 5).
            name(seed_demo.FRONT_B): ["pending", "cancelled"],
        }


def test_approving_the_demo_request_opens_the_shifts_on_its_days(
    engine: Engine, real_clock: datetime
) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    for plan in seed_demo.DEMO_COMPANIES:
        company_id = company_ids(engine)[plan.name]
        cara = plan.people[seed_demo.KITCHEN_B].name
        approved = next(r for r in requests_of(engine, company_id)[cara] if r.status == "approved")
        with Session(engine) as session:
            set_company(session, company_id)
            cara_id = session.scalars(select(User.id).where(User.display_name == cara)).one()
            opened = session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "shift.opened", AuditEvent.company_id == company_id
                )
            ).all()
        # Cara works four days a week, so her three days off hold at least one shift; each
        # is now open, with its own audit entry, and none of hers is left on those days.
        assert opened
        shifts = {s.id: s for s in shifts_of(engine, company_id)}
        for event in opened:
            assert shifts[event.target_id].employee_id is None
        days = {approved.first_day + timedelta(days=n) for n in range(3)}
        zone = ZoneInfo(plan.timezone)
        for shift in shifts.values():
            local = shift.starts_at.replace(tzinfo=UTC).astimezone(zone).date()
            assert not (shift.employee_id == cara_id and local in days)


def test_tomorrows_request_is_declined_as_not_reviewed_once_its_day_begins(
    engine: Engine, real_clock: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.approvals import service as approval_service
    from app.modules.time_off import service as time_off_service

    seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    plan = seed_demo.DEMO_COMPANIES[0]
    company_id = company_ids(engine)[plan.name]
    ella = plan.people[seed_demo.FRONT_B].name
    tomorrow = requests_of(engine, company_id)[ella][0]
    assert tomorrow.status == "pending"

    # Two days later, someone looks: nobody reviewed it before its first day began.
    later = datetime.now(UTC).replace(tzinfo=None) + timedelta(days=2)
    monkeypatch.setattr(approval_service, "utcnow", lambda: later)
    with Session(engine) as session:
        set_company(session, company_id)
        row = session.get(TimeOffRequest, tomorrow.id)
        assert row is not None
        time_off_service.refresh(session, [row])
        approval = session.get(ApprovalRequest, row.approval_request_id)
        assert row.status == "denied"
        assert approval is not None and approval.not_reviewed


def test_each_time_off_step_is_audited_under_the_person_who_took_it(
    engine: Engine, real_clock: datetime
) -> None:
    seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    plan = seed_demo.DEMO_COMPANIES[0]
    company_id = company_ids(engine)[plan.name]
    with Session(engine) as session:
        set_company(session, company_id)
        names = {u.id: u.display_name for u in session.scalars(select(User))}
        events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action.in_(
                    ("time_off.requested", "time_off.approved", "time_off.cancelled")
                ),
                AuditEvent.company_id == company_id,
            )
        ).all()
    steps: dict[str, list[str]] = {}
    for event in events:
        assert event.actor_id is not None
        steps.setdefault(event.action, []).append(names[event.actor_id])

    def person(index: int) -> str:
        return plan.people[index].name

    # Asked by each employee, approved by the crew lead, cancelled by Ella herself.
    assert sorted(steps["time_off.requested"]) == sorted(
        person(item.employee) for item in (*seed_demo.DEMO_TIME_OFF, *seed_demo.DEMO_COVERAGE)
    )
    assert steps["time_off.approved"] == [person(seed_demo.CREW_LEAD)]
    assert steps["time_off.cancelled"] == [person(seed_demo.FRONT_B)]


def test_time_off_waits_for_the_shifts_and_is_added_once(
    engine: Engine, real_clock: datetime
) -> None:
    # Without passwords there are no shifts yet, so no time off either.
    lines = seed_demo.seed(engine, now=real_clock)
    assert all(f"; {TIME_OFF_WAITS};" in line for line in lines[:2])
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, TimeOffRequest) == 0
    # With them, the shifts come and the time off with them; a third run adds nothing.
    lines = seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    assert all(f"; {TIME_OFF};" in line for line in lines[:2])
    lines = seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    assert all("; 0 time-off requests added;" in line for line in lines[:2])
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, TimeOffRequest) == len(seed_demo.DEMO_TIME_OFF) + len(
            seed_demo.DEMO_COVERAGE
        )


def test_a_time_off_step_the_application_refuses_stops_the_seed_and_keeps_none(
    engine: Engine, real_clock: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The Front of House manager is not one of Cara's reviewers (she reports to the crew
    # lead), so the application refuses the decision (403).
    wrong = seed_demo.TimeOffPlan(
        seed_demo.KITCHEN_B,
        starts_in=3,
        days=1,
        steps=((seed_demo.FRONT_MANAGER, "approve", None),),
    )
    monkeypatch.setattr(seed_demo, "DEMO_TIME_OFF", (seed_demo.DEMO_TIME_OFF[0], wrong))
    with pytest.raises(seed_demo.SeedRefused, match=r"time off for .*, approve by "):
        seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    for company_id in company_ids(engine).values():
        assert count(engine, company_id, TimeOffRequest) == 0


def test_the_coverage_demo_has_offers_from_kitchen_coworkers_only(
    engine: Engine, real_clock: datetime
) -> None:
    """DEMO_COVERAGE (#235): Ben's collecting request has Cara's swap, the Kitchen manager's
    cover, and the crew lead's decline; his other went up with Cara's swap. Every offer is
    by a Kitchen coworker, through the offers service, and nothing on the schedule moved
    (choosing happens at approval). Cara gives shifts at least swap_from days out, so a
    manager can still approve the swap weeks later."""
    seed_demo.seed(engine, DEMO_PASSWORD, real_clock)
    for plan in seed_demo.DEMO_COMPANIES:
        company_id = company_ids(engine)[plan.name]
        found = requests_of(engine, company_id)
        cara = plan.people[seed_demo.KITCHEN_B].name
        ben = plan.people[seed_demo.KITCHEN_A].name
        collecting = next(r for r in found[ben] if r.status == "collecting")
        sent_up = next(r for r in found[ben] if r.sent_up_at is not None)
        assert sent_up.status == "pending"
        with Session(engine) as session:
            set_company(session, company_id)
            names = {u.id: u.display_name for u in session.scalars(select(User))}
            homes = {u.id: u.department_id for u in session.scalars(select(User))}
            kitchen = session.scalars(
                select(Department.id).where(Department.name == "Kitchen")
            ).one()
            offers = list(session.scalars(select(CoverageOffer)))
            starts = {s.id: s.starts_at for s in session.scalars(select(Shift))}
            moved = session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "shift.assigned", AuditEvent.company_id == company_id
                )
            ).all()
        answers = {
            (names[o.offered_by], o.answer)
            for o in offers
            if o.time_off_request_id == collecting.id
        }
        assert answers == {
            (cara, "swap"),
            (plan.people[seed_demo.KITCHEN_MANAGER].name, "cover"),
            (plan.people[seed_demo.CREW_LEAD].name, "decline"),
        }
        assert {
            (names[o.offered_by], o.answer) for o in offers if o.time_off_request_id == sent_up.id
        } == {(cara, "swap")}
        # Every swap gives one of Cara's shifts at least four weeks out.
        earliest = datetime.now(UTC).replace(tzinfo=None) + timedelta(days=27)
        swaps = [o for o in offers if o.answer == "swap"]
        assert len(swaps) == 2
        # Two different shifts: approving one swap leaves the other valid.
        assert len({o.swap_shift_id for o in swaps}) == 2
        assert all(starts[o.swap_shift_id] >= earliest for o in swaps)
        assert all(homes[o.offered_by] == kitchen for o in offers)
        assert all(o.status == "offered" for o in offers)
        assert not [e for e in moved if (e.details or {}).get("offer_id")]


def test_a_fixed_day_is_the_next_one_at_least_a_week_away() -> None:
    # #235: Valentine's Day, this year while it is a week or more away, else next year.
    assert seed_demo.first_day_of(0, (2, 14), date(2026, 12, 4)) == date(2027, 2, 14)
    assert seed_demo.first_day_of(0, (2, 14), date(2027, 1, 10)) == date(2027, 2, 14)
    assert seed_demo.first_day_of(0, (2, 14), date(2027, 2, 10)) == date(2028, 2, 14)
    assert seed_demo.first_day_of(5, None, date(2026, 12, 4)) == date(2026, 12, 9)
