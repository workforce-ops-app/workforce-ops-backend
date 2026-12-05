# Company structure, people, and access

- **Status:** tables built (`app/modules/org/models.py`, migration `0002`); demo companies, structure, people, and their roles seeded by `scripts/seed_demo.py`; this module's permissions declared (`app/modules/org/permissions.py`); departments, teams, and team members built (Z3 part 1, #54); people endpoints built (Z3 part 2, #54: `app/modules/org/people.py`); company sign-up built (SU1, #122: `app/modules/sign_up/`, migration `0013`); remaining endpoints planned (core tier)
- **Related:** workforce-ops-app/workforce-ops-backend#8; frontend page: administration screens (workforce-ops-app/workforce-ops-frontend#3); design: [data model](../architecture/data-model.md), [authorization](../architecture/authorization.md), [authentication](../architecture/authentication.md)

## In short
Administrators set up their company in the application: its departments and teams, the people who work there, what role each person has and where it applies, and who reports to whom. People are never deleted, only deactivated, so the history stays complete. A company signs up on a public page, which creates the company and its owner account. For testing and the demos, a seed script creates two made-up companies with everything already filled in.

## Who can use it

| Role | Can | Permission | Scope |
|---|---|---|---|
| Owner, Administrator | create, rename, and archive departments and teams; move people between them | `org.manage` | company |
| Owner, Administrator | create accounts, create setup and reset links, change a person's details, deactivate and reactivate, unlock, sign out | `user.manage` | people they are above |
| Owner, Administrator | create roles and change them when every holder is below them | `role.manage` | company, with [delegation limits](../architecture/authorization.md#delegation-limits) |
| Owner, Administrator | give and remove roles; a role at their own level needs approval from above | `role.assign` | people they are above |
| Owner, Administrator | add and end reporting lines | `reporting_line.manage` | pairs of people they are above |
| Owner | propose adding or removing an owner | `company.transfer_ownership` | company |
| Manager | see the people in their scope and the roles they hold | `user.view` | their assignment's scope |
| Everyone | see their own name, department, teams, roles, and managers | none | own account |
| Everyone | ask to change their own display name (core) or email (next tier); it takes effect once approved from above | `account.change_self` | own account |

These are the starting roles' defaults ([authorization](../architecture/authorization.md#starting-roles)); companies can change what their roles grant.

## How it works

```mermaid
flowchart LR
    S["Seed script creates<br/>the company and its owner"] --> D["Owner or administrator<br/>creates departments and teams"]
    D --> U["Creates accounts<br/>(name, email, home department)"]
    U --> L["Creates a setup link,<br/>passes it on"]
    L --> P["Person sets their password"]
    U --> R["Gives roles with a scope"]
    U --> RL["Adds reporting lines"]
```

1. The company and its first owner are created together, by the company's own [sign-up](#company-sign-up) (or, for the demo companies, by the seed script).
2. An administrator creates departments (for example Kitchen, Front of House) and teams inside them (Weekend Crew).
3. They create an account for each person: name, email, and **home department**. The account has no password yet.
4. They create a **setup link** and give it to the person, who opens it and chooses a password ([authentication](../architecture/authentication.md#setup-and-reset-links)).
5. They give the person roles with a scope. Everyone normally gets the Employee role for their home department; a manager gets the Manager role for the department or team they run.
6. They add **reporting lines**: who reports to whom. These decide who reviews whose requests and who can change whose access.

---
## Details

### States and rules

**Departments and teams**
- Names are unique within the company (departments) or within the department (teams), ignoring case, archived ones included, so an old name cannot be confused with a new one in history (409). Surrounding spaces are removed; a name is 1 to 120 characters.
- A department's time zone is an IANA name such as `America/Chicago`, or none (the company's applies). Changing it does not move existing shifts: each keeps the zone it was created with ([schedules](schedules.md#states-and-rules)).
- A team belongs to one department for good: renaming is the only change.
- Archiving instead of deleting ([0020](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0020-status-over-deletion.md)). An archived department or team cannot be changed, and nothing new goes into it: no teams, members, or shifts (409).
- A department cannot be archived while it is the home department of anyone not deactivated, has upcoming shifts, or still has active teams (409); move the people and shifts, and archive the teams, first. Its row is locked while this is checked, and creating a team locks it too, so neither can slip in between. Each check is a locking read, so it sees a person, shift, or team that another request committed while this one waited for the lock (under MySQL's REPEATABLE READ an ordinary read would not).
- Archiving a department or team ends its role assignments' effect (archived scopes cover nothing, `app/authz/check.py`): the assignments stay for history but grant nothing. A team keeps its member list for history.
- A deactivated person cannot be added to a team (409); nobody is on a team twice (409).
- Every change to a team (rename, archive, add or remove a member) locks the team's row first and reads it fresh, so a change that waited for an archive is refused (409) instead of changing an archived team.
- Two requests saving the same name or the same membership at the same moment: the database's unique key refuses the second, and the answer is 409, never 500, wherever the database refuses it (when the row is sent, with the audit entry, or at the commit).
- A person on an archived team is no longer eligible for that department's shifts through it ([schedules](schedules.md#states-and-rules)).
- Known limitation: creating a shift does not lock the department, so a shift created at the very moment the department is archived can still be saved. Both are rare administrator actions; the shift can be cancelled afterwards.

**People**

```mermaid
stateDiagram-v2
    [*] --> Invited: account created
    Invited --> Active: setup link used
    Active --> Deactivated: deactivate
    Invited --> Deactivated: deactivate
    Deactivated --> Invited: reactivate (new setup link)
```

- **Invited:** no password yet; cannot sign in.
- **Deactivated:** cannot sign in; all sessions end and unused links are cancelled ([authentication](../architecture/authentication.md#sessions)). Upcoming shifts stay assigned and are listed for the administrator to reassign. Their records, roles, and reporting lines stay for history.
- **Reactivating** puts the person back to *Invited*: they set a new password with a fresh setup link.
- Every person has exactly one **home department** and may be on several **teams**. Changing the home department changes which department-scoped roles cover them.
- **A new account names who the person reports to** (`manager_id`): the creator, or someone the creator is above. The reporting line is added in the same transaction as the account, so the creator is above the new person from the start and can go on to set up their account (AZ5). Only an Owner may leave it out, being above everyone anyway. This is the one reporting line someone may add while being part of it (an exception to AZ2): a brand-new account holds nothing, so it cannot be an escalation. Changing someone's managers afterwards is Z5 (#56).
- A person is created in, or moved to, an **active** department (409) that the creator's own `user.manage` covers (403), so nobody places a person where they could not act on them afterwards.
- **Email addresses** are unique across the platform and stored in lowercase. When an address is taken, the answer is 409 "This email can't be used." without saying where ([0016](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0016-tenant-isolation.md)): the same answer for an address in this company or another, because the database's unique key finds both alike, with no lookup across companies. Audit entries never contain an email, only the account's ID and which fields changed.
- Nobody deactivates, unlocks, or signs out themselves through these actions.
- **An owner cannot be deactivated** (409): owners leave through the owner change flow (#56), which needs the other owners' approval, and the last owner never leaves (AZ8, AZ15).
- **Deactivating** ends every session of the person at once and answers with their upcoming shifts (`upcoming_shift_ids`), which stay assigned for the administrator to reassign. Their unused links are cancelled once links exist (#57). Deactivating someone who holds an admin-level permission (through any of their roles, the company's own included) needs the password re-entered in the last 5 minutes: without it the answer is 403 `reauth-required` and nothing changes ([sensitive actions](../architecture/authorization.md#sensitive-actions)). Deactivating anyone else needs no re-entry.
- **Reactivating** clears the old password and any lockout; the person's home department must be active (409, move them first).
- **Unlocking** clears a lockout and the count of wrong passwords. It is audited only when it changed something.
- Changes to one account take turns: each locks the person's row (after the department they go into, when there is one) and then checks permission again on the fresh row, so a person moved out of the user's scope meanwhile is refused (403). Putting someone on a team locks them too, so nobody joins a team after being deactivated, and a person cannot be placed in a department at the moment it is archived. `scripts/check_migrations.py` tries these races on MySQL.

**Changing your own name or email** ([0032](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0032-delegation-limits.md))
- A person asks for the change; nothing changes until it is approved.
- **Who approves:** the nearest person above them who holds `user.manage` (usually an administrator), walking up the chain and ending at the Owner.
- **Owners:** with several owners, another owner approves. A sole owner's request goes to platform staff; until platform staff screens exist, the platform operators decide with a command-line tool, recorded in the platform audit chain.
- **Email (next tier):** the password must be re-entered when asking; the address must not be taken (checked when asked and again when approved, with the generic answer if taken); when the change takes effect, the person's other sessions end. A confirmation link to the new address can be added once email delivery exists.
- Requests not decided within 7 days expire.
- Administrators with `user.manage` who are above the person can still change the name or email directly.

**Roles, assignments, reporting lines, and owners** follow the [authorization](../architecture/authorization.md) page: rules AZ1 to AZ15, the delegation limits, and the approval requests for same-level grants and owner changes. Actions marked *sensitive* there need the password re-entered.

### Company sign-up

A company signs itself up on a public page: one form creates the company and its owner account, and the owner is signed in at once ([0038](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0038-final-demo-scope.md), which replaces "companies created by platform staff" in [0027](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0027-authentication-and-sessions.md)). It is open to anyone, so it is limited per address and for the whole platform, and it reveals as little as it can. The seed script still creates the demo companies.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as API
    participant DB as MySQL
    B->>A: POST /api/sign-up {company_name, timezone, display_name, email, password}
    A->>A: Origin check; rate limits per address and for the platform
    A->>A: check the fields and the password rules; hash the password
    A->>DB: one transaction: company, its starting roles, a first department, the owner, their roles, audit entries
    A-->>B: 201, session cookie and CSRF token (signed in as the owner)
```

**Fields**
- `company_name`: 1 to 200 characters, surrounding spaces removed. Not unique: two businesses may share a name, and a unique name would let anyone test which companies use the platform.
- `timezone`: an IANA name such as `America/Chicago` ([0021](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0021-time-handling.md)); the form suggests the browser's own.
- `display_name`: the owner's name, 1 to 120 characters.
- `email`: as for any account (one `@`, at most 254 characters, stored in lowercase, unique across the platform).
- `password`: the password rules of [authentication](../architecture/authentication.md#passwords): 15 to 128 characters, not on the blocklist, and not containing the company's name, the person's name, or their email. A new company has not chosen any settings yet, so the minimum is the platform default of 15 (the default of its `auth.password_min_length` setting, [company settings](../architecture/data-model.md#company_settings)).
- Any other field: 422, as for every request ([threat T2](../security/threat-model.md)).

**What the new company gets**, all in one transaction, so a failure leaves nothing behind:
1. The company row, inserted by the sign-up code in a database session with no company: the only place besides the seed script that creates companies ([tenancy](../architecture/tenancy.md)). Everything after this runs in a session for the new company, except the platform audit entry (below).
2. The four starting roles ([authorization](../architecture/authorization.md#starting-roles)).
3. One department, **General**, as everyone needs a home department. The owner renames it or adds others afterwards.
4. The owner's account with the hashed password: Owner for the whole company and Employee for General, as the seed script gives its owners. No reporting lines: the Owner is above everyone.
5. A new session for the owner, exactly as at sign-in (a new token, `__Host-session` cookie, `csrf_token` in the answer), so the next screen is the company's setup.

No company settings rows are created: a missing row means the platform default ([company settings](../architecture/data-model.md#company_settings)), so a new company starts on every default and the owner can make rules stricter later.

**One transaction across sessions.** The company row must be inserted by a session with no company, and everything inside the company by a session for it, so sign-up follows `seed_company()` in `scripts/seed_demo.py`: one connection opened with `engine.begin()`, and each session created on that connection. A session given a connection that is already in a transaction only flushes; it never commits or rolls back, so the whole block commits at its end or rolls back if anything inside raises. In order:
1. **Before the transaction:** check the fields and the password rules, and hash the password (the slow part, kept outside any lock), and apply the per-address limit.
2. **Platform session** (no company): lock the platform audit chain's head (`SELECT ... FOR UPDATE`, as `record()` does), count the companies created in the last hour, and refuse the sign-up (429) at 200; then insert the company and flush to get its ID. Sign-ups wait for one another here, one short transaction at a time, which is also what makes the platform limit exact (below).
3. **Company session** (`set_company` to the new ID): the starting roles, General, the owner, their role assignments, the session row, and the company chain's entries. A taken email fails here on the unique key, and the whole block rolls back.
4. **Platform session again**: `record()` adds `platform.company_signed_up`, last, so it is written only once everything else has been flushed. Its actor is `system` (the platform chain refuses a person as actor); the new owner is in the company chain's entries.
5. **Commit**, at the end of the block. Only then is the session cookie set and the answer sent, so a sign-up that rolled back never hands out a cookie.

Lock order: the platform chain's head first, then the new company's rows (which no other transaction can see yet), so sign-ups cannot deadlock with each other. The lock needs a row to hold, so migration `0013` creates the platform chain's head empty (entry 0, the all-zero signature: the head `record()` creates before a chain's first entry, which the audit check accepts as an empty chain). Without it, MySQL let first sign-ups sent together all pass the lock and then stopped all but one as deadlocks (found by the race check). Should the head ever be missing (a database built without migrations, as in the SQLite tests), a sign-up that loses the race to create it, by its primary key or as a deadlock, rolls back completely and is retried once.

**Rules**
- **Signed out only.** A request that carries a valid session is refused (409, sign out first), so a signed-in person cannot use sign-up to start a second company by accident.
- **CSRF:** like sign-in, sign-up starts a session rather than acting in one, so it needs the `Origin` check but no CSRF token ([authentication](../architecture/authentication.md#forged-requests-csrf)).
- **Taken email:** 409 "This email can't be used.", the same answer as everywhere else. The password is checked and hashed before the email is tried, so a taken email takes as long as a new one. This answer does say that the address has an account somewhere on the platform; without email delivery there is no way to avoid that, so the rate limits below are what keep anyone from testing addresses in bulk (threat I3, known limitations).
- **Rate limits:** at most **5 sign-ups per hour per address** and **200 new companies per hour for the whole platform**. A limited request answers 429 with `Retry-After`.
  - **Per address** (memory of the API process, like the sign-in limits; built with `app/auth/limits.py`, #50): every sign-up request counts, successful or not and whether its fields are valid or not, toward both the sign-up limit and the sign-in limit of 20 per minute per address, so switching between the two forms gains nothing. Both counters move even when one of them refuses the request; past both, `Retry-After` is the later of the two. Two kinds of request are refused before they are counted: one from another site's page (403, the Origin check) and one whose body is not JSON at all (422). Neither reaches the form, so neither tests an email or makes a session. Memory counters are per process: the limits hold because the API runs as **one process** (`uvicorn` without `--workers` in the `Dockerfile`, one container in Docker Compose). Running several would give each its own counters, so the limits per address would multiply by the number of processes (known limitations).
  - **Platform** (database, so it holds however many processes run): the companies created in the last hour, counted inside the sign-up transaction while it holds the platform audit chain's lock (step 2 above), so two sign-ups can never both take the 200th place. It counts companies, not requests: refused requests are already capped per address. The address is taken from nginx's header only when the request came through nginx (as DE8 in [detection](detection.md)).
- Sign-up never reads or changes another company's data, and it never checks an existing account's password, so it cannot be used to guess passwords.

**Endpoint:** `POST /api/sign-up` `{company_name, timezone, display_name, email, password}`, for anyone not signed in; answers 201 with the same body as `POST /api/sessions` (the owner, their company, their permissions, `expires_at`, `csrf_token`). The password field is a `SecretStr`, so it is never logged, echoed, or copied by detection ([detection](detection.md)).

**Audit events:** in the new company's chain, `company.created` (actor: the new owner; details: name and time zone), `department.created`, the role events of the starting roles, `user.created` (details: `{"via": "sign_up"}`), the owner's role assignments, and `auth.signed_in`. In the platform chain, `platform.company_signed_up` (details: the company's ID), so platform operators can count and review sign-ups without reading company data. A refused sign-up writes no audit entry (there is no company); it goes to the application log without the email, and counts toward the limits.

**Security tests:**
- The 6th sign-up in an hour from one address, and the 201st company on the platform, answer 429 and create nothing.
- Two sign-ups racing for the 200th place on MySQL: exactly one succeeds (a race check in `scripts/check_migrations.py`, like the other MySQL races).
- **Rollback:** a sign-up that fails after part of the setup (a fault injected after the owner is added, and one in the platform audit entry), and one with a taken email, leave nothing behind: no company, role, department, account, session, or audit entry in either chain, both chain heads unchanged, and no cookie in the answer.
- A taken email (in any company, any case) answers exactly like every other taken email, and creates nothing; a weak password is refused before the email is tried.
- Extra fields (`company_id`, `role`, `password_hash`) answer 422.
- A request with a valid session is refused, and a request from a foreign `Origin` is refused.
- The new owner sees only the new company: every cross-company test passes for a company made by sign-up.
- No answer, log line, or audit entry contains the password or its hash (AU10).

**Slices** (under tracker workforce-ops-app/.github#86; each is one pull request, no migration):

| ID | Repository | Slice | Depends on |
|---|---|---|---|
| SU1 | backend | `POST /api/sign-up` in one transaction as above, its limits, and the security tests above (workforce-ops-app/workforce-ops-backend#122) | this design; the rate limiter from #50 |
| SU2 | frontend | the sign-up page (workforce-ops-app/workforce-ops-frontend#67) | SU1 |

### Backend

**Endpoints** (all under `/api`, following [0026](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0026-api-conventions.md)):

| Method and path | Permission | Does |
|---|---|---|
| `POST /sign-up` | anyone not signed in (rate limited) | create a company and its owner account, and sign the owner in ([sign-up](#company-sign-up)) |
| `GET /departments?cursor=&limit=` | signed in | page through active departments by name (built early in #88); each with `id`, `name`, and `timezone` (null: the company's, #170) |
| `GET /departments/mine` | signed in | the active departments where you hold a role, by name, each with `id`, `name`, `timezone`, and `permissions` (the codes you hold there). Company-wide roles count in every department, a department role in that one, a team role in the team's department, and a one-person role in that person's home department (`department_permissions()` in `app/authz/check.py`, the same places as the role groups on the department view). For the department picker and the tools each screen offers there; the API still checks every request (found in review, 2026-11-20) |
| `GET /teams?department_id=&cursor=&limit=` | signed in | page through active teams by name, optionally of one department |
| `POST /departments`, `PATCH /departments/{id}`, `POST /departments/{id}/archive` | `org.manage` | create, rename or set the time zone, archive |
| `POST /teams`, `PATCH /teams/{id}`, `POST /teams/{id}/archive` | `org.manage` | create, rename, archive |
| `POST /teams/{id}/members` `{user_id}`, `DELETE /teams/{id}/members/{user_id}` | `org.manage` | add (201) or remove (204) a team member |
| `GET /users?department_id=&cursor=&limit=`, `GET /users/{id}` | `user.view` (scope filter); everyone may view their own account | page through people by name (deactivated and invited ones included), view one (built, Z3). `department_id` keeps only the people whose home department it is, for the department week's unscheduled people (#86): it only narrows the scope filter, never widens it; another company's department answers 404; a bookmark must be someone in that department |
| `POST /users` `{display_name, email, department_id, manager_id}` | `user.manage` | create an account with no password yet; `manager_id` is who they report to, required unless Owner (built, Z3) |
| `PATCH /users/{id}` | `user.manage`, above the person | change name, email, or home department (built, Z3) |
| `POST /users/{id}/deactivate`, `POST /users/{id}/reactivate` | `user.manage`, above the person | change account state; deactivation answers with `upcoming_shift_ids` (built, Z3) |
| `POST /users/{id}/unlock`, `DELETE /users/{id}/sessions` | `user.manage`, above the person | clear a lockout; sign the person out everywhere (204) (built, Z3; also on the authentication page) |
| `GET /roles` | `role.view` (company) | list roles and everything each grants |
| `POST /roles`, `PATCH /roles/{id}`, `POST /roles/{id}/archive` | `role.manage` (delegation limits) | create, change, archive |
| `GET /role-assignments?user_id=` | `user.view`, the person in scope | a person's roles and scopes |
| `POST /role-assignments` | `role.assign`, above the person | give a role; answers **201** when it takes effect, **202** with an approval request when it needs approval from above |
| `DELETE /role-assignments/{id}` | `role.assign`, above the person | remove a role |
| `GET /reporting-lines?user_id=` | `user.view` | a person's managers and reports |
| `POST /reporting-lines`, `POST /reporting-lines/{id}/end` | `reporting_line.manage`, above both people | add or end a line |
| `POST /owners`, `POST /owners/{user_id}/remove` | Owner | propose an owner change (an approval request) |
| `POST /me/account-changes` `{display_name}` or `{email}` | `account.change_self` (email: next tier, password re-entry) | ask to change your own name or email; answers 202 with an approval request |
| `GET /approval-requests` | signed in | requests you made and requests waiting for you |
| `POST /approval-requests/{id}/approve`, `.../deny`, `.../cancel` | the eligible approver, or the requester for cancel | decide or withdraw |

A person in an answer: `id`, `display_name`, `email`, `department_id`, `team_ids` (archived teams included), `status` (`invited`, `active`, or `deactivated`), `locked`, and `you_are_above`: whether the signed-in person is above them (the Owner is above everyone but themselves; anyone else above the people below them through reporting lines; worked out once per page of people). `you_are_above` is a hint for the interface, which shows action buttons only for people the user is above (#168); every action is still checked by the API. Never the password hash or the count of wrong passwords.

Setup and reset links are on the [authentication](../architecture/authentication.md#endpoints) page.

**Tables:** `companies`, `departments`, `teams`, `users`, `team_members`, `roles`, `role_permissions`, `role_assignments`, `reporting_lines`, `approval_requests`, `approval_decisions` ([data model](../architecture/data-model.md)).

**Scope resolver:** a person belongs to their home department, their teams, and themselves.

### Demo data

The seed script (`python -m scripts.seed_demo`) creates the demo data for local use, CI, and the demos. Running it again changes nothing; the only thing that differs between databases is the dates of the demo shifts, which are counted from the day the shifts are first added ([0031](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0031-demo-environment-and-data.md)):

- **Two companies**, for example *Northwind Cafe* (America/Chicago) and *Summit Outfitters* (America/Denver), built alike on purpose: same department names and similar people, so a leak between companies is obvious in tests and demos.
- In each company: two or three departments, a team or two in each, and people in every starting role. Each company gets the four starting roles; everyone holds Employee for their home department, owners and administrators their role for the whole company, and managers Manager for their home department, except the Weekend Crew lead (Felix Grant, Owen Park), who is Manager of that one team only (built, Z1).
- **Reporting lines** that exercise the rules (built, Z2), the same in both companies: a chain of several levels (Cara Lund reports to the Weekend Crew lead, who reports to the Kitchen manager, who reports to the administrator, who reports to the owner), someone with two managers (Ben Okafor: the Kitchen manager and the crew lead), an administrator over another administrator (Sofia Reyes and Theo Walsh, a second administrator in each company, report to the first), and someone with no manager (Ella Novak and Nora Quinn), whom only the Owner can manage. Each line is added through the same service the application uses, as the system, and audited as `reporting_line.added`. A database seeded before the second administrators joined the demo data cannot get its lines; the script says to reset it and seed again.
- **About two months of shifts** (built, SD1; 60 days since #235, so the coverage demo five to seven weeks out has shifts): from the day the script runs, in each company's time zone, for 60 days, so the demo always has a schedule ahead. The same weekly pattern in both companies: 21 shifts a week in Kitchen and Front of House, three of them open, one with a note and one with an event in the first week, nobody booked twice at the same time. Each shift is created the way a manager creates it on the website: through the schedules service (`create_shift`), as the manager who plans it, so it passes the same `authorize()` check and the same rules ([schedules: states and rules](schedules.md#states-and-rules)) and is written to the audit log as `shift.created` under that manager's name. The department managers plan their departments; the Weekend Crew lead plans the crew's Saturday Kitchen shifts (an open shift is outside one team's scope, so the Kitchen manager plans Sunday's). If the application refuses a demo shift, the script stops, names the shift and the reason, and keeps none of that company's shifts. A shift that has already ended when the script runs is skipped, and the shifts wait until `DEMO_PASSWORD` has given everyone they need a password, since shifts only go to people who have set up their account. A company that already has shifts gets no more; a company seeded before shifts existed, or before it had passwords, gets them on the next run. A company seeded before someone the shifts need joined the demo data (such as the Weekend Crew lead) is not changed; the script says to reset the database and seed again.
- **Security events** (built, DT6), so the security page has something to show in the demo before any real traffic exists ([detection](detection.md)): in each company, attacks of every type by five people over the last 30 days (so the 7 and 30 day counts differ), including `<img src=x onerror=alert(1)>`, which would run if the page showed it unsafely; and one burst of 25 from one person within a minute, which the rate cap writes as 20 rows and one `detection.summary` row of 5. Each value is run through the real detector, so its pattern and excerpt are exactly what the application would store, and the events go through the application's own writer with its clock set to the demo moments. Three events from people not signed in and one `detection.dropped` count go to `platform_security_events`, once. A company that already has security events gets no more.
- **Announcements** (built, AN3), so people see something to read the moment they sign in ([announcements: demo data](announcements.md#demo-data)): in each company, two company-wide ones from the owner (one of them later archived), one to the Kitchen from its manager (with `**bold**` and `<img src=x onerror=alert(1)>`, which the screens show as plain text), and one to the Weekend Crew from the crew lead (later corrected, so it shows "Edited"). Some people have read each one, so the read counts differ (3 and 6 of 10, 2 of 4, 1 of 3). Each step goes through the announcements service as the person who takes it, so it passes the same checks as on the website and is audited under their name; read marks are not audited, as in the application. They need no `DEMO_PASSWORD`. If the application refuses a step, the script stops, names the announcement and the step, and keeps none of that company's announcements. A company that already has announcements gets no more; one seeded before they existed gets them on the next run.
- **Time-off requests** (built, SD2), one in every state the screens show ([time off: demo data](time-off.md#demo-data)): waiting, moved up to a shared manager, approved (with the shifts on its days opened), declined with a comment, cancelled, and one asked for tomorrow that nobody reviews, so from tomorrow it reads as declined as not reviewed. Each step goes through the time-off service as the person who takes it, so only a current reviewer decides, and is audited under their name. The days count from the day the script runs, on the real clock (the application refuses days that have started). They wait for the shifts, since approving one opens shifts: the summary says `time off waits for shifts` until then. If the application refuses a step, the script stops, names the request and the step, and keeps none of that company's requests. A company that already has requests gets no more; one seeded before they existed gets them on the next run.
- Emails use the reserved `example.com` and `example.org` domains. Demo passwords come from an environment variable, never from the repository.
- The script refuses to run against a production database.

### Audit and security

**Audit events:** `department.created`, `department.updated`, `department.archived`, `team.created`, `team.updated`, `team.archived`, `team_member.added`, `team_member.removed`, `user.created`, `user.updated` (details: which fields), `user.deactivated`, `user.reactivated`, `user.change_requested` (details: which field); approved changes are recorded as `user.updated` with the approver; plus the role, reporting-line, ownership, and approval events on the [authorization](../architecture/authorization.md#audit-events) page.

**Threats** ([threat model](../security/threat-model.md)): I1 and T3 (other companies' people), I2 (people outside scope), I3 (email already taken), E1 to E6 and E9 (access changes).

**Security tests:**
- Every endpoint above, requested as a user of the other demo company, answers 404; a body that names another company's record (a team's department, a new member, a new account's department or manager) answers 422, like any unknown ID (built for departments, teams, and members: `tests/security/test_org_structure.py`; for people: `tests/security/test_people.py`).
- Only `org.manage` changes departments, teams, and members: managers and employees get 403 on every one, and a request without the CSRF token changes nothing.
- A role for an archived department or team grants nothing.
- A manager cannot list or view people outside their scope (403), nor page past them with a bookmark (built).
- `user.manage` without a place above the person is refused (403) on every account action, and a new account cannot be put under someone the creator is not above (built).
- Nobody moves a person, or creates one, in a department their own `user.manage` does not cover (built).
- Every escalation rule AZ1 to AZ15 has a test.
- Deactivation ends the person's sessions (built) and cancels their links (#57).
- Creating an account with an email used by the other company gives the generic answer, byte for byte the answer for an email used in this company (built).
- A person's own name change does not take effect before approval; the approver must hold `user.manage` and be above them; nobody approves their own change.
- (Next tier) An email change without a recent password re-entry is refused; an address taken between request and approval is refused at approval.

### Known limitations
- Companies sign up themselves (#122); there is no screen for platform staff accounts yet.
- Sign-up says when an email already has an account somewhere on the platform (409). Email confirmation would hide that, but email delivery is stretch; until then the per-address and platform limits keep anyone from testing addresses in bulk.
- No email confirmation, so anyone can sign up with an address they do not own. The real owner of that address then cannot sign up with it (409) until platform staff free it; there is no screen for that yet. Confirmation by email would prevent it, but email delivery is stretch (0038).
- The per-address limits are kept in the API process's memory, so they assume one API process. Running several processes or containers would need them in shared storage (for example a database table, as the platform limit already is).
- No check that a signing-up business is real: anyone can create a company. The platform limit caps how many, and `platform.company_signed_up` lets operators review them.
- No bulk import of people.
- Until reporting-line endpoints exist (Z5, #56), a person's managers are set only when their account is created (and by the seed script).
- New and reactivated accounts can sign in only once setup links exist (#57): until then they stay invited.
- Changing your own email arrives with the next tier; until then an administrator changes it.
- A sole owner's name change waits for the platform operators' command-line tool until platform staff screens exist.
