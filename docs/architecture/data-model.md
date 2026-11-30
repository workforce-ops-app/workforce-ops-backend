# Data model

**In short:** the tables every feature builds on: companies and their structure, people, roles and where they apply, who reports to whom, sessions, shifts, company settings, and the audit log. Every company-owned row carries its company, records are deactivated or archived rather than deleted, IDs are UUIDv7, and exact moments are stored in UTC.

Decisions behind this page: [0016 tenancy](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0016-tenant-isolation.md) · [0017 scoped roles](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0017-scoped-role-assignments.md) · [0018 audit](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0018-audit-log-chains.md) · [0019 IDs](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0019-uuidv7-ids.md) · [0020 deletion](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0020-status-over-deletion.md) · [0021 time](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0021-time-handling.md) · [0022 SQLAlchemy](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0022-sqlalchemy-and-alembic.md)

> **Status:** partly built. `companies`, `departments`, `teams`, `users`, and `team_members` exist (`app/modules/org/models.py`, migration `0002`), and so do the audit log (`0003`), sessions (`0004`), permissions, roles, and role assignments (`0005`), shifts (`0006`), `reporting_lines` (`app/authz/models.py`, migration `0007`), and `one_time_tokens` (`app/auth/models.py`, migration `0010`), and migration `0013` creates the platform audit chain's empty head (company sign-up locks it), and `announcements` and `announcement_reads` exist (`app/modules/announcements/models.py`, migration `0014`); the other tables are created when the features that need them are built. Feature tables (time off, coverage and swaps, tasks, announcements, notifications) are documented on their feature pages.

**How to read this page:** the [diagram](#overview-diagram) is a summary. The [entities](#entities) and [relationships](#relationships) sections are the detailed, authoritative version. A change to a table updates all three (see [adding a table](#adding-a-table)).

## Overview diagram

```mermaid
erDiagram
    companies ||--o{ departments : has
    companies ||--o{ users : employs
    companies ||--o{ roles : defines
    departments ||--o{ teams : contains
    departments ||--o{ users : "home department"
    teams ||--o{ team_members : has
    users ||--o{ team_members : "belongs to"
    roles ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : "granted by"
    users ||--o{ role_assignments : holds
    roles ||--o{ role_assignments : "assigned as"
    users ||--o{ reporting_lines : "is reported to (manager_id)"
    users ||--o{ reporting_lines : "reports through (employee_id)"
    users ||--o{ approval_requests : "requests"
    approval_requests ||--o{ approval_decisions : "decided by"
    users ||--o{ approval_decisions : "approves or denies"
    users ||--o{ sessions : "signs in with"
    users ||--o{ one_time_tokens : "set up or reset with"
    departments ||--o{ shifts : "scheduled in"
    users |o--o{ shifts : "works (none while open)"
    companies ||--o{ company_settings : configures
    companies |o--|| audit_chain_heads : "has one chain head"
    audit_chain_heads ||--o{ audit_events : "orders and seals"
    companies |o--o{ audit_events : records

    companies {
        uuid id PK
        string name
        string timezone
        datetime archived_at
    }
    departments {
        uuid id PK
        uuid company_id FK
        string name
        string timezone
        datetime archived_at
    }
    teams {
        uuid id PK
        uuid company_id FK
        uuid department_id FK
        string name
        datetime archived_at
    }
    users {
        uuid id PK
        uuid company_id FK
        uuid department_id FK
        string email
        string password_hash
        string display_name
        datetime password_changed_at
        int failed_sign_ins
        datetime locked_until
        datetime deactivated_at
    }
    team_members {
        uuid company_id FK
        uuid team_id FK
        uuid user_id FK
    }
    roles {
        uuid id PK
        uuid company_id FK
        string name
        string built_in
        datetime archived_at
    }
    permissions {
        string code PK
        string module
        string description
    }
    role_permissions {
        uuid company_id FK
        uuid role_id FK
        string permission_code FK
    }
    role_assignments {
        uuid id PK
        uuid company_id FK
        uuid user_id FK
        uuid role_id FK
        string scope_type
        uuid department_id FK
        uuid team_id FK
        uuid employee_id FK
    }
    reporting_lines {
        uuid id PK
        uuid company_id FK
        uuid manager_id FK
        uuid employee_id FK
        datetime ended_at
        bool current_line
    }
    approval_requests {
        uuid id PK
        uuid company_id FK
        string kind
        uuid requested_by FK
        uuid subject_user_id FK
        json payload
        string status
        int required_approvals
        datetime review_by
        boolean not_reviewed
    }
    approval_decisions {
        uuid company_id FK
        uuid request_id FK
        string approver_type
        uuid approver_id FK
        string decision
        datetime decided_at
    }
    sessions {
        uuid id PK
        uuid company_id FK
        uuid user_id FK
        binary token_hash
        datetime expires_at
        datetime last_seen_at
        datetime reauth_at
    }
    one_time_tokens {
        uuid id PK
        uuid company_id FK
        uuid user_id FK
        string purpose
        binary token_hash
        datetime expires_at
        datetime used_at
    }
    shifts {
        uuid id PK
        uuid company_id FK
        uuid department_id FK
        uuid employee_id FK
        datetime starts_at
        datetime ends_at
        string timezone
        string status
        string details
        text notes
        string event_name
        text event_description
    }
    company_settings {
        uuid company_id FK
        string module
        string setting_key
        json value
    }
    audit_chain_heads {
        uuid chain_id PK
        uuid company_id FK
        bigint last_seq
        binary last_signature
    }
    audit_events {
        uuid id PK
        uuid chain_id FK
        uuid company_id FK
        bigint seq
        string actor_type
        uuid actor_id
        string action
        datetime occurred_at
        binary signature
    }
```

---

## Entities

Every table also has `created_at` and `updated_at` (`DATETIME(6)`, UTC); they are not repeated below. "Company-aware foreign key" means the reference includes `company_id`, so it can only point at a row of the same company ([tenancy](tenancy.md)).

### companies

**What it is:** one customer organization (a *tenant*). Everything else belongs to exactly one company.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key, UUIDv7 |
| `name` | `VARCHAR(200)` | required |
| `timezone` | `VARCHAR(64)` | required; IANA zone name, e.g. `America/Chicago` |
| `archived_at` | `DATETIME(6)` | null = active |

Not itself company-owned, but protected by the company filter (`CompanyRecord`): a session working for a company sees and changes only its own row. Only platform code (a session with no company: company sign-up and the seed script) creates or archives companies ([organization](../features/organization.md#company-sign-up)).

### company_locks

**What it is:** the company's lock, one row per company (#198). `lock_reporting_lines()` in `app/authz/chain.py` locks it with `SELECT ... FOR UPDATE`, so changes to reporting lines, roles, owners, and the approvals and time-off decisions that depend on who is above whom take turns within a company.

| Column | Type | Rules |
|---|---|---|
| `company_id` | `BINARY(16)` | primary key; foreign key to `companies.id` |

**Why not the company's own row:** every audit entry, and most other rows, refer to `companies.id` by a foreign key, and MySQL takes a shared lock on the referred row for each such insert. With the lock on the companies row, a request that held a person's row and was writing its audit entry waited for the company's lock, while the holder of the company's lock waited for that person: a deadlock, which MySQL ends with error 1213 (a 500). Nothing refers to a `company_locks` row, so ordinary writes never wait for it. `scripts/check_migrations.py` runs both pairs that used to deadlock (deactivating someone while they are made an owner, and giving someone a shift while their time off is decided) in several rounds.

Created with its company, in the same save (`_add_company_lock` in `app/modules/org/models.py`); migration `0015` added one for every company that existed. Never changed or removed. The application user has SELECT, INSERT, and UPDATE on it (UPDATE because MySQL allows `FOR UPDATE` only with it).

### departments

**What it is:** a part of a company, such as Kitchen or Front of House. Every employee has one home department.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required; references `companies` |
| `name` | `VARCHAR(120)` | required; unique within the company |
| `timezone` | `VARCHAR(64)` | optional; overrides the company's zone for this department |
| `archived_at` | `DATETIME(6)` | null = active |

### teams

**What it is:** a smaller group inside one department, such as the Weekend Crew. People can be on several teams.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `department_id` | `BINARY(16)` | required; company-aware foreign key to `departments` |
| `name` | `VARCHAR(120)` | required; unique within the department |
| `archived_at` | `DATETIME(6)` | null = active |

### users

**What it is:** a person who can sign in: an employee, manager, administrator, or owner of one company. Platform staff are stored separately.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `department_id` | `BINARY(16)` | required; company-aware foreign key to `departments` (home department) |
| `email` | `VARCHAR(254)` | required; stored in lowercase (`CHECK`); **unique across the whole platform**, so sign-in needs only an email and a password; compared exactly in MySQL (`utf8mb4_bin`), since the default comparison ignores case and accents |
| `password_hash` | `VARCHAR(255)` | Argon2id ([0027](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0027-authentication-and-sessions.md)); null until the person sets a password with their setup link; a company's first owner chooses one at sign-up, so it is never null for them |
| `display_name` | `VARCHAR(120)` | required |
| `password_changed_at` | `DATETIME(6)` | when the password was last set |
| `failed_sign_ins` | `SMALLINT` | wrong passwords since the last success; reset after a success or 24 hours without failures |
| `locked_until` | `DATETIME(6)` | null = not locked; set by the lockout schedule ([authentication](authentication.md#lockouts-and-rate-limits)) |
| `deactivated_at` | `DATETIME(6)` | null = active; deactivated users cannot sign in |

One email address belongs to at most one account on the platform. A person who works for two companies has two accounts with two different email addresses ([0016](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0016-tenant-isolation.md)). When an administrator adds an address that is already taken, the answer does not say where it is used.

### team_members

**What it is:** who is on which team.

| Column | Type | Rules |
|---|---|---|
| `company_id` | `BINARY(16)` | required |
| `team_id` | `BINARY(16)` | company-aware foreign key to `teams` |
| `user_id` | `BINARY(16)` | company-aware foreign key to `users` |

Primary key: `(team_id, user_id)`. Being on a team does not change a person's home department.

### roles

**What it is:** a named set of permissions a company defines, such as Manager or Scheduler.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `name` | `VARCHAR(80)` | required; unique within the company |
| `built_in` | `VARCHAR(16)` | `owner`, `administrator`, `manager`, or `employee` for the starting roles; null for roles a company adds; unique per company when set |
| `archived_at` | `DATETIME(6)` | null = active; archived roles grant nothing |

A new company starts with the roles Owner, Administrator, Manager, and Employee ([0024](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0024-authorization-model.md)). `built_in` lets the code find them even after a company renames them. The Owner role is locked: its permissions cannot be edited and it cannot be archived. Roles have no rank; who may manage whom follows [reporting lines](#reporting_lines). What each starting role grants is on the [authorization](authorization.md) page.

### permissions

**What it is:** the list of every action the application can check, such as `schedule.edit`. It is the same for all companies and is maintained by the code: each module declares its own.

| Column | Type | Rules |
|---|---|---|
| `code` | `VARCHAR(100)` | primary key; `resource.action`, lowercase, `_self` suffix for self-service, e.g. `schedule.view_self` ([0024](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0024-authorization-model.md)) |
| `module` | `VARCHAR(50)` | the module that declares it |
| `description` | `VARCHAR(255)` | plain-language meaning |

Global, not company-owned. Companies cannot add permissions; they only choose which ones each role grants.

### role_permissions

**What it is:** which permissions each role grants.

| Column | Type | Rules |
|---|---|---|
| `company_id` | `BINARY(16)` | required |
| `role_id` | `BINARY(16)` | company-aware foreign key to `roles` |
| `permission_code` | `VARCHAR(100)` | foreign key to `permissions` |

Primary key: `(role_id, permission_code)`.

### role_assignments

**What it is:** gives a person a role **and says where it applies**: the whole company, one department, one team, or one employee ([0017](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0017-scoped-role-assignments.md)).

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `user_id` | `BINARY(16)` | company-aware foreign key to `users` (who holds the role) |
| `role_id` | `BINARY(16)` | company-aware foreign key to `roles` |
| `scope_type` | `VARCHAR(12)` | one of `company`, `department`, `team`, `employee` |
| `department_id` | `BINARY(16)` | set only when `scope_type = department` |
| `team_id` | `BINARY(16)` | set only when `scope_type = team` |
| `employee_id` | `BINARY(16)` | set only when `scope_type = employee`; company-aware foreign key to `users` |

A `CHECK` constraint ensures exactly the column matching `scope_type` is filled in, and none for `company`. The service rejects duplicate assignments.

### reporting_lines

**What it is:** who reports to whom. One row means "this employee reports to this manager". A person can report to several managers, and a manager can have many reports, so this is a separate table rather than a column on `users`.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `manager_id` | `BINARY(16)` | required; company-aware foreign key to `users` (the person reported to) |
| `employee_id` | `BINARY(16)` | required; company-aware foreign key to `users` (the person reporting) |
| `ended_at` | `DATETIME(6)` | null = current; ending a line keeps it as history |
| `current_line` | `BOOLEAN` | generated by MySQL from `ended_at`: 1 while current, null once ended; never written by the application |

A `CHECK (manager_id <> employee_id)` constraint stops anyone reporting to themselves, and a unique key on (`company_id`, `manager_id`, `employee_id`, `current_line`) stops a second current line for the same pair. A unique key allows any number of nulls, so ended lines (history) never block adding the same line again. The service also:

- rejects a second current line for the same manager and employee;
- rejects a line that would create a loop (A reports to B, who reports, directly or indirectly, to A);
- rejects changes to a person's own reporting lines;
- writes every added or ended line to the audit log.

Built (slice Z2): the table, the constraints, and adding a line with the first two rules and the audit entry (`add_reporting_line()` in `app/authz/chain.py`). Ending a line, and the rule against changing your own lines, come with the endpoints in Z5.

**Two changes at the same moment.** Two requests could each pass the checks and together add a duplicate or a loop ("A reports to B" and "B reports to A" each look fine alone). So every change first takes the company's lock (`lock_reporting_lines()`, a `SELECT ... FOR UPDATE` on the company's row in [company_locks](#company_locks)), and changes in one company take turns; other companies are not blocked. The checks then use locking reads, because under MySQL's default isolation (REPEATABLE READ) an ordinary read sees the database as it was at the transaction's first read, which can be before the other request committed. Ending a line (Z5) must take the same lock. `scripts/check_migrations.py` tries these races on a fresh MySQL 8.4 in CI, since the tests run on SQLite, which has no row locks.

Loops and "not your own lines" cannot be checked by a single-row constraint, so they are enforced in the service and covered by security tests. What reporting lines allow (being above someone decides *whom* you may act on; permissions decide *what*), and who may add or end them (someone above both people, with `reporting_line.manage`), are set out in [0024](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0024-authorization-model.md).

### approval_requests

**What it is:** something waiting for approval from people above the requester: giving someone a role at the granter's own level, adding or removing an owner, changing your own name or email ([0032](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0032-delegation-limits.md)), and later time-off and coverage reviews ([0029](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0029-request-approval-routing.md)).

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `kind` | `VARCHAR(24)` | `role_assignment`, `owner_add`, `owner_remove`, `account_change`; later features add their own (`time_off`; `department_setting` for a department's stricter setting, [coverage](../features/coverage.md)) |
| `requested_by` | `BINARY(16)` | company-aware foreign key to `users` |
| `subject_user_id` | `BINARY(16)` | company-aware foreign key to `users`: the person the request is about |
| `payload` | `JSON` | what will happen on approval, e.g. the role and scope; validated against the kind |
| `status` | `VARCHAR(12)` | `pending`, `approved`, `denied`, or `cancelled` |
| `required_approvals` | `SMALLINT` | how many approvals it needs (1 for a same-level grant; the number of owners who must agree for owner changes) |
| `review_by` | `DATETIME(6)` | the review deadline: 7 days after creation for role grants, owner changes, and account changes; features set their own (time off: the start of the first day; coverage: the shift's start) |
| `not_reviewed` | `BOOLEAN` | true when the request was declined because nobody decided by `review_by`; recorded as "not reviewed" in the audit log |
| `decided_at` | `DATETIME(6)` | null while pending |

A pending request grants nothing: a role assignment is created only when the request is approved. Who may decide is checked again at the moment of each decision.

### approval_decisions

**What it is:** one person's approval or denial of a request.

| Column | Type | Rules |
|---|---|---|
| `company_id` | `BINARY(16)` | required |
| `request_id` | `BINARY(16)` | company-aware foreign key to `approval_requests` |
| `approver_type` | `VARCHAR(16)` | `user`, or `platform_user` when platform staff decide (a sole owner's account change) |
| `approver_id` | `BINARY(16)` | who decided; a company-aware foreign key to `users` when `approver_type = user` (platform staff are stored separately) |
| `decision` | `VARCHAR(8)` | `approve` or `deny` |
| `decided_at` | `DATETIME(6)` | required |

Primary key: `(request_id, approver_id)`, so each person decides once. `approver_id` has no foreign key, since a platform user is not in `users`; for `approver_type = user` the service only records the signed-in person of the request's company. Built in migration `0011` (`app/approvals/models.py`), with a `CHECK` that `decided_at` is set exactly when a request is no longer pending. A request is approved when it has `required_approvals` approvals and is denied by any denial, unless a feature defines its own rule (time off escalates disagreements, [0029](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0029-request-approval-routing.md)).

### sessions

**What it is:** a signed-in browser. Deleting the row signs that browser out.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `user_id` | `BINARY(16)` | company-aware foreign key to `users` |
| `token_hash` | `BINARY(32)` | hash of the session token; the token itself is never stored |
| `expires_at` | `DATETIME(6)` | required; the maximum session length, counted from sign-in |
| `last_seen_at` | `DATETIME(6)` | last activity, for the idle timeout; updated at most once a minute |
| `reauth_at` | `DATETIME(6)` | when the password was last re-entered in this session, for sensitive actions |

Sessions end after 1 hour without activity or 30 days after sign-in, whichever comes first (companies may shorten both). Expired rows are deleted. The cookie, the CSRF token (derived from the session, so it needs no column), and password re-entry are described on the [authentication](authentication.md) page.

### one_time_tokens

**What it is:** a one-time setup or reset link. An administrator creates one for a new employee or for someone who forgot their password, and passes it on in person or by text.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `user_id` | `BINARY(16)` | company-aware foreign key to `users` (whose password it sets) |
| `purpose` | `VARCHAR(8)` | `setup` or `reset` |
| `token_hash` | `BINARY(32)` | SHA-256 of the token in the link; the token itself is never stored |
| `created_by` | `BINARY(16)` | company-aware foreign key to `users` (the administrator) |
| `expires_at` | `DATETIME(6)` | required; 48 hours after creation by default |
| `used_at` | `DATETIME(6)` | null = not used yet; a token works once |

Creating a new link cancels the person's earlier unused links by deleting them, together with any used or expired ones, so a person has at most one row. A unique key on `token_hash` (redeeming finds the link by it) and a `CHECK` on `purpose`.

### shifts

**What it is:** one scheduled block of work in a department, worked by one employee, or by nobody yet (an *open shift*, for example after the employee's time off was approved). Listed here because roles, tenancy, and the audit log refer to it; its full rules are on the schedules feature page.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `company_id` | `BINARY(16)` | required |
| `department_id` | `BINARY(16)` | required; company-aware foreign key to `departments` |
| `employee_id` | `BINARY(16)` | company-aware foreign key to `users`; null while the shift is open |
| `starts_at`, `ends_at` | `DATETIME(6)` | UTC; `CHECK (ends_at > starts_at)` |
| `timezone` | `VARCHAR(64)` | the workplace zone at creation, copied and never recalculated |
| `status` | `VARCHAR(12)` | `scheduled`, `open`, or `cancelled`; `CHECK`: an `open` shift has no `employee_id`, a `scheduled` one has one, and a `cancelled` shift keeps whatever it had |
| `details` | `VARCHAR(200)` | optional; what the shift is, e.g. "Register 2" |
| `notes` | `TEXT` | optional; instructions for whoever works it |
| `event_name` | `VARCHAR(120)` | optional; a special event during the shift, e.g. "Inventory night" |
| `event_description` | `TEXT` | optional |

Details, notes, and event text are written by users, so they are shown as plain text, never as HTML. Draft-and-publish schedules (next tier) will add a publication state on the schedules feature page.

### company_settings

**What it is:** a company's choices for configurable rules, such as how many hours before a shift a swap must be requested. Each module declares its settings, their types, and their defaults.

| Column | Type | Rules |
|---|---|---|
| `company_id` | `BINARY(16)` | required; references `companies` |
| `module` | `VARCHAR(50)` | the module that declares the setting |
| `setting_key` | `VARCHAR(80)` | setting name within the module |
| `value` | `JSON` | validated against the module's declared type |

Primary key: `(company_id, module, setting_key)`. A missing row means "use the default". Migration `0009` creates the table; existing companies need no rows, and neither do new ones: sign-up and the seed script create none, so every new company starts on the defaults.

**The registry** (`app/settings/registry.py`): each module declares its settings in `app/modules/<feature>/settings.py` as a list named `SETTINGS`, and the shared layers declare theirs in the registry itself, as permissions are declared. Each declaration has a type (whole numbers for now), a platform **default**, a platform **limit**, and which direction is **stricter**. A company may only choose a value from the default to the limit: stricter than the platform, never weaker (rule AZ10, threat E7). The value is checked against the declaration both when it is chosen and every time it is read, so a weaker value written straight into the table is ignored (the default applies, and the application log says so). Settings are read with `setting_value()` and changed with `change_setting()` (`app/settings/service.py`), only in a session for one company; each change is audited as `settings.changed`. Changing settings through the API is next tier; that endpoint will need `settings.manage` and the password re-entered ([0025](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0025-sensitive-actions-and-security-settings.md)).

| Setting | Declared in | Default | Companies may choose | Used by |
|---|---|---|---|---|
| `auth.password_min_length` | `app/settings/registry.py` | 15 | 15 to 64 (longer is stricter) | every password a person sets (`check_password(min_length=password_min_length(db))`): changing one's own password (`PUT /api/me/password`) and the demo seed |
| `time_off.required_approvals` | `app/modules/time_off/settings.py` | 1 | 1 to 5 (more is stricter) | time-off approval ([time off](../features/time-off.md)), when it is built |
| `time_off.offers_close_days` | `app/modules/time_off/settings.py` | 1 | 1 to 14 (more is stricter: reviewers get longer) | how many days before the first day a request asked with offers goes up by itself, and so how late one can be asked with offers ([coverage](../features/coverage.md)); a department may raise it (`department_settings`, [coverage](../features/coverage.md#backend)) |

"From the default to the limit" means a company that chose 20 may later go back to 16, but never below 15. Two changes of the same setting at the same moment take turns on an existing row; the very first change of a setting by two requests at once would make one of them fail on the primary key, which matters only once the settings endpoint exists.

### audit_chain_heads

**What it is:** a bookmark for each audit log, recording where it currently ends. There is one per company plus one for the platform. Adding an entry locks this row, so two entries can never take the same number ([audit log](audit-log.md)).

| Column | Type | Rules |
|---|---|---|
| `chain_id` | `BINARY(16)` | primary key; the company's ID, or the all-zero UUID for the platform chain |
| `company_id` | `BINARY(16)` | the owning company; null for the platform chain; unique |
| `last_seq` | `BIGINT` | number of the newest entry (0 before the first) |
| `last_signature` | `BINARY(32)` | signature of the newest entry (32 zero bytes before the first) |

The application's database user may only add, read, and update rows here (a chain's first entry adds its head), never delete them.

### audit_events

**What it is:** the audit log itself. One row per recorded action, only ever added, never changed or removed. Each entry is sealed together with the previous entry's seal, so tampering is detectable ([0018](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0018-audit-log-chains.md)).

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key |
| `chain_id` | `BINARY(16)` | required; foreign key to `audit_chain_heads` |
| `company_id` | `BINARY(16)` | the company; null for the platform chain |
| `seq` | `BIGINT` | 1, 2, 3… within the chain, no gaps; `(chain_id, seq)` is unique |
| `actor_type` | `VARCHAR(16)` | `user`, `platform_user`, or `system` |
| `actor_id` | `BINARY(16)` | who acted; null when `actor_type = system` |
| `action` | `VARCHAR(100)` | dotted name, e.g. `time_off.approved` |
| `target_type` | `VARCHAR(50)` | what kind of record was acted on |
| `target_id` | `BINARY(16)` | which record |
| `occurred_at` | `DATETIME(6)` | UTC |
| `details` | `JSON` | extra facts; never passwords, tokens, or secrets |
| `key_id` | `VARCHAR(40)` | which signing key sealed this entry |
| `prev_signature` | `BINARY(32)` | the previous entry's signature |
| `signature` | `BINARY(32)` | HMAC-SHA256 over this entry plus `prev_signature` |

The application's database user may only insert and read rows here.

---

## Relationships

| From | To | How many | Enforced by | Meaning |
|---|---|---|---|---|
| companies | departments | one to many | foreign key | A company is divided into departments |
| departments | teams | one to many | company-aware foreign key | Every team sits inside exactly one department |
| companies | users | one to many | foreign key | A person's account belongs to exactly one company |
| departments | users | one to many | company-aware foreign key | Every user has exactly one home department |
| teams ↔ users | via team_members | many to many | company-aware foreign keys | People can be on several teams; teams have many people |
| companies | roles | one to many | foreign key | Each company defines its own roles |
| roles ↔ permissions | via role_permissions | many to many | company-aware FK to roles; FK to permissions | A role grants a set of permissions |
| users | role_assignments | one to many | company-aware foreign key | A person can hold several roles |
| roles | role_assignments | one to many | company-aware foreign key | A role can be given to many people |
| role_assignments | departments / teams / users (scope) | many to one, only one of them | company-aware foreign keys + `CHECK` | Where the role applies: a department, a team, one employee, or (none set) the whole company |
| users ↔ users | via reporting_lines | many to many | company-aware foreign keys + `CHECK (manager_id <> employee_id)` + one current line per pair (unique key); loops rejected by the service, under a company lock | A person can report to several managers; a manager can have many reports |
| users | approval_requests | one to many | company-aware foreign keys (`requested_by`, `subject_user_id`) | A person asks for something, or is the one it is about |
| approval_requests | approval_decisions | one to many | company-aware foreign key + primary key `(request_id, approver_id)` | Each approver decides once |
| users | sessions | one to many | company-aware foreign key | A person can be signed in on several browsers |
| users | one_time_tokens | one to many | company-aware foreign key | A person may have a setup or reset link waiting; only the newest one works |
| departments | shifts | one to many | company-aware foreign key | A shift happens in one department |
| users | shifts | one to many (optional) | company-aware foreign key + `CHECK` on status | A shift is worked by one employee, or by nobody while it is open |
| companies | company_settings | one to many | foreign key | A company's configured rules |
| companies | audit_chain_heads | one to one | foreign key + unique `company_id` | Each company has exactly one audit log bookmark; the platform's bookmark has no company |
| audit_chain_heads | audit_events | one to many | foreign key + unique `(chain_id, seq)` | Every entry belongs to one log, in numbered order |
| companies | audit_events | one to many (optional) | foreign key | Lets the company filter show each company only its own entries |

---

## Conventions for every table

| Convention | Rule |
|---|---|
| **Primary keys** | `id BINARY(16)` holding a UUIDv7, generated in the application; exposed in the API as a hyphenated string |
| **Company ownership** | Company-owned tables have `company_id NOT NULL`, a unique key on `(company_id, id)`, and composite foreign keys `(company_id, <x>_id)` → `<x>(company_id, id)`. See [tenancy](tenancy.md) |
| **Global tables** | Only `permissions` (maintained by code), `companies`, and platform tables are not company-owned |
| **Timestamps** | `created_at` and `updated_at`, `DATETIME(6)` in UTC, on every table |
| **Deletion** | No hard deletes of business records. Users get `deactivated_at`; structure (companies, departments, teams, roles) gets `archived_at`; reporting lines get `ended_at`; workflow records get an explicit `status`. Default queries exclude inactive rows |
| **Moments vs dates** | Moments are UTC `DATETIME(6)`; calendar days (time off, holidays) are `DATE` in the workplace's zone |
| **Enumerations** | Stored as short strings with a `CHECK` constraint, mirrored by Python enums |
| **Names** | Tables plural `snake_case`; foreign keys `<singular>_id` |

## Time zones

- The **workplace zone** for a shift is the department's `timezone` if set, otherwise the company's.
- When a shift is created, that zone is copied into `shifts.timezone`, so later settings changes or daylight-saving rules never move existing shifts.
- Deadlines and cutoffs (for example "24 hours before the shift") are computed in UTC.

## Retention

| Data | Kept |
|---|---|
| Audit log | indefinitely |
| Security events | 1 year |
| Sessions | until they end (30 days, or 1 hour idle), then removed |
| One-time tokens (setup and reset links) | until used or expired (48 hours), then removed |

Security events are removed by the nightly `app/jobs/remove_old_security_events.py`. Sessions and links are removed as they end when that person acts again (sign-in, sign-out, a new link), and for everyone else by the nightly `app/jobs/remove_ended_sign_ins.py` (`app/auth/cleanup.py`, finding #217), in every company. Both run on the host as `docker compose exec -T api python -m app.jobs.<name>` until the application has its own background jobs.

The protection level of each kind of data, and the rules that come with it, are in the [data classification](../security/data-classification.md).

## Adding a table

1. Decide whether it is company-owned (almost always yes). If so, follow the company-ownership convention and register the model with the tenant filter (the coverage test fails otherwise).
2. Choose status fields rather than deletion.
3. Add the migration in the same PR as the feature: one migration per PR.
4. Document it on the feature's page with the same **entity** and **relationships** format used here. Core tables that other features depend on belong on this page instead.
5. **Keep the three views in sync:** a PR that adds or changes a table on this page updates its entity section, the relationships table, and the diagram together.
