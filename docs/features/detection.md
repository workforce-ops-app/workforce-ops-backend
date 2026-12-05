# Detection and the security page

- **Status:** the detector (DT3, #129: `app/detection/`), the security event tables and their writer (DT2, #128: `app/modules/security/`), the `security.view` permission with the two read-only endpoints (DT5, #131: `app/modules/security/router.py`), demo security events in the seed script (DT6, #132: `scripts/seed_demo.py`), and the detection layer (DT4, #130: `app/modules/security/layer.py` and `worker.py`) are built; the page follows in the other slices
- **Related:** design workforce-ops-app/workforce-ops-backend#115, detection workforce-ops-app/workforce-ops-backend#116, security page workforce-ops-app/workforce-ops-frontend#61, tracker workforce-ops-app/.github#91; refused requests workforce-ops-app/workforce-ops-backend#92; method [decision 0030](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0030-security-study-method.md); results go to the [research repository](https://github.com/workforce-ops-app/workforce-ops-research)

## In short
The API looks at the text people send it and notes anything that looks like an attack, such as SQL injection or a script tag, using regular expressions. It **only records what it saw; it never blocks a request**, because the real protection is how the application is built (bound parameters, safe rendering, permission checks). Owners and administrators see their company's records on a **security page**. The same detector is measured offline on public attack collections and tricky harmless text, which answers research question RQ1: what kinds of attack can pattern matching detect reliably?

## Who can use it

| Role | Can | Permission | Scope |
|---|---|---|---|
| Owner, Administrator | see the security page: their company's security events and counts per type | `security.view` | company |
| Manager, Employee | nothing; they never see security events, including their own | | |
| Platform staff | events from people who were not signed in (stretch: a cross-company view) | | platform |

`security.view` is a company-kind permission, so it needs a company-wide role assignment. The Owner and Administrator starting roles grant it; Manager and Employee do not ([authorization](../architecture/authorization.md#starting-roles)). It is declared in `app/modules/security/permissions.py`.

Companies whose roles were created before `security.view` existed: the Owner sees the page at once (an Owner holds every registered permission), but their Administrator role does not grant it until an owner adds it through role management (Z4, #55), as for any permission a later module adds ([authorization](../architecture/authorization.md#permissions)). No data migration adds it: a role's grants change only through the audited role rules (AZ12). A local demo database gets it by being reset and seeded again.

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant D as Detection layer
    participant A as API endpoint
    participant W as Worker thread
    participant S as security_events
    C->>D: request
    D->>D: keep a copy of the text values (capped)
    D->>A: request, unchanged
    A-->>C: answer, unchanged
    D->>W: after the answer is sent: inspect the copy
    W->>W: normalize, match patterns
    W->>S: one row per match (rate capped)
```

1. A request arrives. The detection layer keeps a copy of the text the client sent: query string values, path values, and the strings inside a JSON body, each with the name of the field it came from (for example `body.note`). Passwords, tokens, and other secrets are **left out while the copy is made**, so they never reach the worker or the database ([what is collected](#what-is-collected-and-what-never-is)).
2. The request goes on to the endpoint **unchanged**. The answer goes back **unchanged**: a request that contains an attack string gets exactly the answer it would get without detection.
3. **After the answer is sent**, the copy goes into a queue with a fixed size, and a worker thread inspects it, so detection never makes a request slower for the person who sent it. If the queue is full, the copy is dropped and only counted (DE11).
4. Each value is **normalized** (decoded and simplified, see below) and checked against the patterns for each attack type.
5. Each match becomes one new row, with the attack type, the pattern that matched, the field, and a short excerpt. If the request carried a valid session, the row goes into the company's `security_events` and names the person. Otherwise it goes into `platform_security_events`, which has no company and no person (DE9).
6. Owners and administrators open the security page to see their company's events, newest first, with counts per type.

---
## Details

### Attack types

The types agreed at the design review (#17, topic 7), plus format strings from the course topics ([threat model](../security/threat-model.md), I7):

| Type | Code | Typical sign | Course topic |
|---|---|---|---|
| SQL injection | `sql_injection` | quote followed by SQL keywords, `UNION SELECT`, `OR 1=1`, comment markers, stacked queries | SQL injection |
| Cross-site scripting | `xss` | `<script`, event handler attributes (`onerror=`), `javascript:` URLs, `<svg`/`<img` with handlers | cross-site scripting |
| Path traversal | `path_traversal` | `../` and its encoded forms, absolute system paths such as `/etc/passwd` | secure coding |
| Command injection | `command_injection` | shell separators (`;`, `&&`, `\|`, backticks, `$(`) followed by a command name | code injection |
| Format string and template injection | `format_string` | `{0.__class__}`, `%n`, `%x` runs, `{{ ... }}`, `${...}` | format string vulnerabilities |

Each pattern has a stable ID (for example `SQLI-03`) so events, tests, and the study's results can refer to it. The patterns, each with a one-line description, are in `app/detection/patterns.py`. An ID is never reused: a pattern changed in a way that changes what it matches gets a new ID.

### Rules

| ID | Rule | Why |
|---|---|---|
| DE1 | Detection **never blocks, changes, or delays** a request or its answer | log only (0030); a false alarm must never stop real work |
| DE2 | Inspection runs **after the answer is sent**, in a worker thread | no added waiting time for the person who sent the request |
| DE3 | **Secrets never enter the copy:** no headers are collected (so no cookies, CSRF header, or `Authorization` header), credential routes are skipped entirely, and fields with secret-like names are left out at any depth; the filtering happens while the copy is made, in the request, before anything is queued ([what is collected](#what-is-collected-and-what-never-is)) | detection must not become a place where secrets are kept (threat I8) |
| DE4 | Each value is cut to its first **2,000 characters**, a request contributes at most **200 values** and at most **100,000 characters** in total; bodies are already size-limited (#94) | bounds the work and memory an attacker can cause (threat D4) |
| DE5 | Patterns must not backtrack badly: no nested repetition such as `(a+)+`; every pattern passes a timing test on crafted worst-case input before it merges | a slow pattern lets one request freeze a worker (ReDoS, threat D4) |
| DE6 | At most **20 events per minute** from one source (session, or address when not signed in). Beyond that, the worker only counts in memory; when the minute ends it **inserts** one summary row with the final count. Rows are never updated ([rate cap](#rate-cap-and-queue)) | an attacker must not be able to fill the table or bury real events (threat D5), and insert-only rows keep the table a plain record |
| DE7 | The stored excerpt is at most **200 characters** around the match, stored as plain text and always shown with `textContent` | the excerpt is attacker text; showing it must not run it (threat T7) |
| DE8 | The client address comes from nginx's header only when the request came through nginx, as for log lines (#92) | an attacker must not be able to blame another address (threat S6) |
| DE9 | An event belongs to a company **only when the request carried a valid session**, and the company is the session's, as for every other table. Nothing in the request itself (an email typed into the sign-in form, an ID in the URL) can place an event in a company. Events without a valid session, including every sign-in attempt, go to the separate `platform_security_events` table ([two tables](#data-two-tables)) | events must never cross companies, and an unknown sender cannot be placed in one; otherwise anyone could fill a company's security page just by trying its people's emails at sign-in |
| DE10 | The detector is a plain Python module with no FastAPI or database code | the study scores exactly the code that runs in the application |
| DE11 | The queue between requests and the worker holds at most **200 request copies**. When it is full, the new copy is dropped without waiting, and the drops are counted and written as one `detection.dropped` row per minute | a flood of requests must not use up memory or slow the API (threat D5); dropping is safe because detection is a record, not a protection |

### Normalization

Attackers disguise input, so each value is simplified before matching, in this order:

1. URL-decode, at most twice (catches `%2527`, a double-encoded quote), then decode the old `%uXXXX` form (`%u003c` is `<`), which standard URL decoding leaves as it is (added in tuning).
2. Decode HTML entities (`&lt;script&gt;`).
3. Unicode NFKC, which turns look-alike characters such as full-width `＜` into plain ones.
4. Lowercase.
5. Collapse runs of whitespace and remove SQL inline comments (`/**/`), which attackers use in place of spaces.

Each value is matched twice: in this normalized form, and in the same form **without step 1**. URL-decoding can destroy an attack as well as reveal one: in the printf attack `%08x`, `%08` reads as an encoded byte, so the decoded text no longer contains it. A pattern counts as matched if either form matches.

The normalized text is used only for matching. The stored excerpt is the original text, so the security page shows what was really sent. A match position in the normalized text does not line up with the original once anything was decoded, so positions are not copied across. The excerpt is the original value when it is 200 characters or fewer. For a longer value, the detector tries 200 character windows of the original, 50 characters apart, finds the first run of neighbouring windows that the pattern still matches on their own, and centres the excerpt on the stretch they all share, so the excerpt contains the matched part as it was sent. Only an attack spread over more than 200 characters of the original (heavy encoding) falls back to a window at the same relative position.

### What is collected, and what never is

The copy is made in the request, before anything is queued, by these rules in order (DE3). A value left out here never reaches the queue, the worker, the database, or the logs.

1. **Only three places are read:** query string values, path values, and strings in a JSON body. **No header is collected**, so cookies, the CSRF header, and the `Authorization` header can never be copied. The client address (DE8) and the request ID are stored as facts about the request, not inspected.
2. **Credential routes are skipped entirely:** sign-in, password change, password reset, and invitation acceptance, plus any later route that takes a credential, such as company sign-up (`POST /api/sign-up`, planned in SU1, #122, whose body carries the owner's password as a `SecretStr`; see [sign-up](organization.md#company-sign-up)). Each such route is marked in code (`detection_skip`), so the list cannot be forgotten in a separate file. Even the email field is skipped there, because it may hold a password typed into the wrong field (the same reason the sign-in log leaves the email out).
3. **Fields with secret-like names are left out at any depth.** The name is lowercased and stripped of `_` and `-`; if it contains `password`, `passwd`, `secret`, `token`, `csrf`, `apikey`, `authorization`, `cookie`, or `session`, the field is skipped, and so is everything inside it when it holds an object or a list. This applies to nested JSON objects, objects inside lists, query parameters, and path parameters (for example an invitation token in the URL).
4. **Credential fields are typed as secrets.** Every password or token in a request model uses pydantic's `SecretStr`. A test walks every route's request model and fails if a `SecretStr` field sits on a route that is not skipped and has a name that rule 3 does not catch. So a new credential field cannot slip into detection unnoticed.

A planned credential route needs nothing added here: it is marked `detection_skip` in the same change that adds it, and the `SecretStr` test below fails that change if the mark is missing.

Rules 2 and 3 overlap on purpose: either one alone keeps the known credential fields out, and together they also cover a field someone adds later.

How the layer applies these rules (`app/modules/security/layer.py`):
- **A route that takes a `SecretStr` is a credential route:** a second test, stricter than rule 4, fails if such a route is not marked `detection_skip`, even when rule 3 already catches the field by its name.
- **The route is found before the request goes on,** the same way the router finds it, so a request the CSRF check refuses still counts as a sign-in when it is one. A request for no known route (404) has no path values; its query string and body are still read.
- **Field names** are written `path.<name>`, `query.<name>`, and `body.<name>`, with `.` for nested objects and `[n]` for list items (for example `body.items[0].note`), cut to 100 characters. Only strings are collected, not numbers, booleans, or null, and nothing deeper than 32 levels.
- **The body is never read ahead of the endpoint.** The layer keeps a copy of the bytes as the endpoint reads them, only when the request says it is JSON, and only up to 1 MiB (a larger body is not inspected: half a document cannot be read). A body the application never reads, for example one the CSRF check refuses first, is not inspected.
- **The company comes from `signed_in()`** (`app/auth/dependencies.py`): it notes the checked session on the request, and only then can an event go to a company (DE9). A request carrying a valid cookie to a route that never checks the session, such as the health check, goes to `platform_security_events`, the cautious direction.
- **The client address** (DE8) is read by one function, `client_address()`, from the peer address uvicorn reports, which uvicorn takes from nginx's `X-Forwarded-For` only for a connection from an allowed proxy. The sign-up limit per address (SU1) is meant to use the same function, so detection and that limit always agree on the address.
- **The request ID** is made by the layer and kept in the request's state, so the log line for the same request (#92) can use the same one.
- **A failure in the layer** is logged without any of the request's values and never reaches the request (DE1). The copy is made after the answer has been sent; only if the application failed unexpectedly is it made before the 500 goes out, which costs a few microseconds.

The worker (`app/modules/security/worker.py`) runs in one thread started with the application. It takes one copy at a time, waking at least every 10 seconds. Events the writer could not save are written again with the next copy, at most 1,000 of them (the oldest beyond that are let go, and the loss is logged), so a long database outage cannot grow memory without bound. On a clean stop it handles what is still queued, tries the unsaved events once more (even when no copy is left to carry them), and writes every count it holds.

### Refused requests

Refused requests are security events too (#92), so an owner sees an ID probe or a forged request on the security page, and the detection study can count them. The request context (`app/core/request_context.py`, the outermost layer) writes one log line for every refusal and hands most of them to the worker as a copy with **no values** and the refusal attached. So the event goes through the same queue (DE11), rate cap (DE6), and company rule (DE9: a company row only with a checked session, otherwise a platform row) as every other event.

| `kind` | When |
|---|---|
| `authz.denied` | 403 from a permission check; `field` names the permission when `authorize()` refused |
| `tenancy.not_found` | 404 because `authorize()` found another company's target |
| `request.not_found` | any other 404 on a real route: a missing record, or another company's that the company filter hid (the same answer on purpose, so both are recorded) |
| `csrf.refused` | 403 from the CSRF check; no session was checked yet, so always a platform row |
| `auth.reauth_failed`, `auth.reauth_locked` | 403 because the password entered again was wrong, or too many were |

- **Not recorded:** `auth.reauth_required` (being asked for the password is the ordinary first step of every sensitive action; it is only logged), a path that matches no route, 401, and 422.
- **Nothing the client sent:** a refusal's row has no pattern and no excerpt, only what the server decided (kind, permission, method, route template, address, request ID). So it is recorded even for a credential route (a forged sign-in is login CSRF); rule DE3 keeps the route's values out, and there are none.
- **Two rows for one request** are possible: an attack string the detector matched and the refusal of the same request. Both carry the same `request_id`.

### Rate cap and queue

Rows are only ever inserted, never changed, so the rate cap (DE6) keeps its counts in the worker's memory and writes the result once:

1. The worker keeps a counter for each source and minute (`session or address`, `minute`). The minute is the one the worker handles the event in, by its own clock, not the one the event happened in: events wait in the queue, so some arrive after their minute has ended, and counting them by their own minute would let every late batch start a fresh counter and get 20 more rows. A late event therefore shares the current minute's cap; its row still stores when it really happened.
2. The first 20 events in a minute are written as normal rows.
3. After that, events are only counted. When the minute ends (checked each time the worker takes a copy, and at least every 10 seconds), the worker **inserts** one `detection.summary` row whose `count` is how many events were held back, then forgets the counter.
4. At most **10,000 sources** are tracked at once. Events from further sources in the same minute are only counted, in one shared overflow counter, so memory stays bounded even if every request comes from a new address. When the minute ends it is written as one `detection.summary` row in `platform_security_events` with no address, since it mixes sources and companies.
5. When the application stops, the worker writes the summaries it still holds before it exits.
6. A failed insert loses no counts. A counter is forgotten only once its summary row is saved (otherwise the next check tries again with the same count), and an event takes its place under the cap only once its row is saved. Each company's rows, and the platform's, are saved in a transaction of their own; the writer then raises an error naming exactly the events that were not saved, so the worker can write those again without using up the cap twice or duplicating rows that were saved.

The queue (DE11) is a `queue.Queue` with a size of 200, filled with `put_nowait`. So a full queue never makes a request wait: the copy is dropped and a drop counter goes up, written each minute as one `detection.dropped` row in `platform_security_events`. Together with DE4, the queue can hold at most about 20 million characters of copied text.

The application runs one server process, so these limits are for the whole API. If more processes are added, each has its own counters, queue, and cap, and the limits apply per process.

### Data: two tables

Events with a company and events without one are kept in **separate tables**, so the company filter protects the first exactly as it protects every other table, and the second can never be read through a company's session.

**`security_events`:** the company's events. `CompanyOwned` (`company_id` required and filled from the session by the tenancy layer, layer 1), with company-aware foreign keys (layer 2), and included in the cross-company test suite like every other company-owned table.

| Column | Type | Rules |
|---|---|---|
| `id` | `BINARY(16)` | primary key (UUIDv7) |
| `company_id` | `BINARY(16)` | required; the session's company (DE9) |
| `user_id` | `BINARY(16)` | required; the person whose session sent the request; company-aware foreign key to `users` |
| `kind` | `VARCHAR(50)` | `detection.<type>` (for example `detection.xss`), `detection.summary` (DE6), `audit.chain_broken` (an audit chain failed its check, [audit log](../architecture/audit-log.md#verification)), and the refused requests (#92, [below](#refused-requests)) |
| `pattern_id` | `VARCHAR(20)` | which pattern matched; null for non-detection kinds |
| `field` | `VARCHAR(100)` | where the value was, for example `query.search` or `body.note`; for a refusal, the permission `authorize()` refused (null for any other check) |
| `method`, `route` | `VARCHAR(10)`, `VARCHAR(200)` | the route template (`/api/shifts/{shift_id}`), not the raw path |
| `client_address` | `VARCHAR(45)` | IPv4 or IPv6 (DE8) |
| `request_id` | `VARCHAR(40)` | links to the application log line for the same request (#92) |
| `excerpt` | `VARCHAR(200)` | plain text (DE7) |
| `count` | `INT` | 1, or how many events a summary row stands for |
| `occurred_at` | `DATETIME(6)` | UTC |

**`platform_security_events`:** events from requests without a valid session, which belong to no company. The same columns **without `company_id` and `user_id`**, so a row cannot point at a company or a person even by mistake. Its kinds are the detection kinds, `detection.dropped` (DE11), `audit.chain_broken` (the nightly audit check found a broken chain; which one is only in the application log), and later `auth.lockout` (#92): a lockout happens before anyone is signed in, so it is a platform event too.
- It is **not** `CompanyOwned`, so the tenancy coverage test lists it as a stated exception, next to the audit tables, with the reason.
- Only the detection writer inserts into it, in a database session with no company. No endpoint reads it: the platform view is a stretch goal and gets its own permission and checks when it is designed.
- A company's session can never see these rows, because no company query touches this table, and the table has no company column a mistaken filter could match.

Both tables are kept for **1 year**, then removed by a nightly job (data model, retention): `python -m app.jobs.remove_old_security_events`, which deletes each company's old rows in that company's own session. Until the application has its own background jobs, it is scheduled on the host as `docker compose exec -T api python -m app.jobs.remove_old_security_events` (the command's docstring shows the cron line). It is part of the `app` package because the API image installs only that package; as `scripts/remove_old_security_events.py` it could not run there (finding #151), and the integration tests now run it in the real image. The application's database user may insert, read, and remove rows older than a year; it may not change them. Database grants enforce this (`app/db/grants.py`, #43), and a security test shows the writer only ever inserts. Security events are **not** audit entries: they record what someone sent, not something the application did, and a flood of them must not grow the signed audit chain.

### Backend

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/security-events` | `security.view` | the company's events, newest first, paged (at most 200), filtered by `kind`, `user_id`, and a date range |
| `GET /api/security-events/summary` | `security.view` | counts per kind for the last 7 and 30 days |

There is no endpoint to change or remove events. Both endpoints read only `security_events`, filtered to the session's company by the tenancy layer like every other table; `platform_security_events` has no endpoint.

- **List filters:** `kind` is one of `detection.sql_injection`, `detection.xss`, `detection.path_traversal`, `detection.command_injection`, `detection.format_string`, `detection.summary`, or `audit.chain_broken` (anything else: 422); `user_id` is a person (another company's person matches nothing, an empty page); `from` and `to` are days in the company's time zone, both included. Paged with `cursor` (the last event's ID, looked up in the company) and `limit` (1 to 200, default 50).
- **An event in an answer:** `id`, `kind`, `pattern_id`, `field`, `method`, `route`, `user_id`, `user_name`, `client_address`, `request_id`, `excerpt` (exactly as stored), `count`, `occurred_at` (UTC).
- **The summary:** `{"kinds": [{"kind", "last_7_days", "last_30_days"}]}` for every kind above, zero included, counted back from now. A summary row adds its `count` (the events the rate cap held back), not 1.
- Reads are not audited. Errors: 401 not signed in, 403 without `security.view`, 422 invalid filters.

### Frontend

The security page (workforce-ops-app/workforce-ops-frontend#61): counts per type at the top, then the event list with filters. The seed script gives both demo companies events to show before any real traffic exists ([organization: demo data](organization.md#demo-data)). Each row shows the time, type, pattern, field, route, person (or "not signed in"), address, and excerpt. Every value is set with `textContent`.

### Audit and security

- Threats for the detector itself are in the [threat model](../security/threat-model.md): D4 (slow patterns), D5 (event flooding), T7 (attack text shown on the security page), I8 (secrets captured by detection), S6 (blaming another address), and R4 (evading detection).
- Security tests (`tests/security/`):
  - a request with an attack string gets the same status and body as without (DE1);
  - secrets are never stored (DE3): attack strings in headers, on credential routes, and in secret-named fields nested inside objects and lists leave no row and no text anywhere; and the `SecretStr` walk over every request model (rule 4);
  - the caps hold (DE4, DE6): after 20 events a source gets exactly one summary row with the right count, and no row is ever updated;
  - a full queue never slows a request (DE11): with the worker paused, requests still answer at normal speed and the drops are counted;
  - the excerpt survives as plain text (DE7);
  - company separation (DE9): another company's events never appear in the list, under any filter, or in the summary, and a bookmark naming one is refused; a Manager and an Employee get 403 on both endpoints, their own events included; `platform_security_events` is never read (built, `tests/security/test_security_events_api.py`); a sign-in attempt with an attack string in the email, for an account of a real company, writes nothing to that company's `security_events`; a request without a session writes only to `platform_security_events`.
- Reading the security page is not audited, like other reads.

### Known limitations

- **Detection can be evaded.** Pattern matching only sees known shapes of attack; a determined attacker can find a form that slips through (R4). That is acceptable because detection is a record, not a protection, and the study measures how much slips through.
- **Requests from people not signed in are not on any company's page** until the platform view exists (stretch).
- **Credential routes are not inspected,** so an injection attempt in the sign-in form leaves no detection event. These routes are protected by bound parameters and the sign-in lockout, and lockouts are recorded (#92).
- **Under a flood, some requests are not inspected:** a full queue drops copies (DE11), and the drops are counted, not hidden. If the application stops suddenly, at most one minute of held-back summary counts is lost.
- **Text that looks like an attack on purpose is recorded too.** Some fields hold user text where such strings are legitimate, for example an announcement body that quotes `<img src=x onerror=alert(1)>` (the demo data includes one on purpose, see [announcements](announcements.md)). Detection records these as events like any other match; that is a false positive on the security page, not an error, and the text is stored and shown exactly as typed. Detection never filters or refuses it (DE1).
- **Only text the API receives is inspected.** Attacks against nginx, or traffic that never reaches the API, are out of scope.

---
## Detection study (RQ1)

How the detector is measured for the report. The scripts, datasets, and results live in the [research repository](https://github.com/workforce-ops-app/workforce-ops-research), so the study can be repeated.

### Question and measures

**RQ1:** what types of attacks can pattern-based inspection of input detect reliably? For each attack type, on a test set the patterns were never tuned on:

| Measure | Meaning |
|---|---|
| Precision | of the inputs flagged as this type, how many really were |
| Recall | of the inputs that really were this type, how many were flagged |
| F1 | one number balancing the two |
| 95% confidence interval | Wilson interval for precision and recall, so a small set is not reported as more certain than it is |
| Confusion matrix | rows: the true type (or harmless); columns: the types flagged (or none). An input flagged as two types counts in both columns |
| False alarm rate on harmless input | the share of harmless inputs flagged as anything |
| Time per value | median and 99th percentile per pattern and for the whole detector |

"Reliably" is decided per type from these numbers and their intervals, and the report states the threshold it uses before the test set is scored.

### Data and how it is chosen

| Set | Source | Why |
|---|---|---|
| Attack input | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) and [SecLists](https://github.com/danielmiessler/SecLists) (both MIT licensed), pinned to one commit each | widely used public collections, agreed at the design review; already labelled by attack type through their folder layout |
| Tricky harmless input | written by the team: names such as *O'Brien*, notes such as "please select a new shift", "I'll drop by at 5", "<3", "see ../notes", prices and times with `%` and `$` | false alarms are what make pattern matching look bad, so the harmless set is chosen to be hard, not easy |
| Ordinary harmless input | the demo data's text fields, and a public list of common surnames | the false alarm rate on everyday text, not only on tricky text |
| Field set | requests sent by ZAP and sqlmap against the final audit commits (backend #118, #119), rerun with recording on because the original runs did not keep every request, labelled by the tool's attack category, plus a scripted walk-through of the final demo as harmless traffic. Burp hand tests are not included: the field set's labels must come from the tool, and hand-sent requests have none (Repeater and Intruder requests were also not in the saved Proxy history) | checks the numbers on traffic the patterns were not built from |

**Selection rules,** written down before anything is scored:
1. Take every entry from the files for each type at the pinned commits. Leave out entries that need a different setting to be dangerous (binary data, attacks on other protocols), and record each excluded file with the reason.
2. Remove duplicates after normalization, and keep near-duplicates (equal after removing digits and whitespace) together in one set, so the test set is not just copies of the tuning set.
3. If a type has more than 1,000 entries, take a random sample of 1,000 with a fixed seed, so one large type does not dominate.
4. Target at least 300 test entries per attack type and 1,000 harmless test entries, which keeps the confidence intervals within about 3 to 6 percentage points.

### Tuning and test split

- Each type's entries are split **60% tuning, 40% test**, stratified by type and by source, with a fixed seed.
- The split is committed, with each file's SHA-256 checksum, **before any pattern is tuned**. Nobody looks at the test set while writing patterns.
- When tuning ends, the detector is tagged (for example `detector-v1`) and scored on the test set **once**. A later change is a new version with its own score; the first score stays in the report.
- The field set is scored with the same tagged version.

### Tuning (backend #199)

Tuning read only `datasets/detection/tuning.jsonl` in the research repository; `test.jsonl` was never opened. Each run was scored on the tuning split; the final run, from the merged backend, is committed in the research repository (`results/detection/tuning-<commit>`). A pattern added in tuning describes how a kind of attack is built, never one payload from the data.

| Type | Before (precision / recall) | After (precision / recall) |
|---|---|---|
| SQL injection | 98.8% / 53.5% | 99.1% / 74.7% |
| Cross-site scripting | 99.4% / 87.7% | 99.5% / 91.0% |
| Path traversal | 95.7% / 37.3% | 98.0% / 91.3% |
| Command injection | 99.3% / 96.2% | 99.2% / 98.2% |
| Format string | 27.5% / 71.8% | 95.7% / 76.1% |

False alarms on harmless tuning text: the team's tricky text went from 8 of 187 to 4; ordinary text (demo and census) stayed at 0 of 1,535. The tuning numbers are not the result: the tuned detector is scored once on the test split (research #8).

**What changed:**

| Pattern | What it adds |
|---|---|
| `SQLI-07` | a test between two literals with no quote before it (`or 1=1`, `and 1=0`): numeric injection |
| `SQLI-08` | a quote, then a clause that changes the query (`' having 1=1`), and `order by <n>` cut off by a comment |
| `SQLI-09` | a subquery (`(select count(*)`), a function selected on its own (`select version()`), `select * from`, a full `case when ... then ... else ... end` |
| `SQLI-10` | server variables and error-based functions (`@@version`, `xp_cmdshell`, `extractvalue(`, `convert(int,`), DB2's catalogs |
| `SQLI-11` | a quote, then `or`/`and` a constant, then a comment (`")or true#`): the login-bypass family |
| `XSS-06` | a quote ending an attribute, then an event handler (`" onfocus=alert(1)`) |
| `XSS-07` | a script call right after a character that ends a string or statement (`'-alert(1)-'`) |
| `XSS-08` | script run from CSS (`width:expression(`, `behavior:url(`) |
| `XSS-09` | script in another namespace or XML (`<html:script`, `<?xml-stylesheet`) |
| `PATH-04` | steps up with the slash disguised (`..0x5c..`, `..%u2216..`, `..2f..`) and runs of `/.` and `/..` |
| `PATH-05` | a full path into a system folder (`/etc/...`, `/var/log/...`, `c:\windows`), but not `c:\users\...`, where people keep their own files |
| `PATH-06` | a well-known system file whatever its slash became (`etc0x2fpasswd`) |
| `CMD-04` | a separator, then a Windows or network command (`& ipconfig`, `; netstat`); after a single `&`, only commands that are not everyday words (`dog & cat` is a note) |
| `CMD-05` | a program by its full path (`/usr/bin/id`), a server-side include (`<!--#exec`), a PHP call that runs a command (`system('id')`) |
| `FMT-05` | replaces `FMT-04`: `${...}` or `#{...}` only when it computes something (an operator, call, dot, quote, or bracket), so `${price}` and the shell's `${str1}` are not flagged |
| `FMT-06` | replaces `FMT-03` for the same reason: `{{customer}}` is a mail-merge field |
| `FMT-07` | a template reaching into the server's objects (`{{''.__class__`, `\|attr(`, `{$smarty.`, `{php}`), including payloads too long for `FMT-06` |
| `FMT-08` | a run of printf number conversions (`%d%d%d`, `%u%u%u`) |

`FMT-03` and `FMT-04` are **retired** (`RETIRED` in `patterns.py`): their IDs are never used again, so a stored event still means what its ID meant. Most of `FMT-04`'s false alarms were command injection payloads using the shell's `${#str}`, which made format string precision 27.5%.

**What tuning left alone, and why:** most remaining SQL injection misses are fragments such as `")` or `'^'` (SecLists `login_bypass.txt`) that ordinary text also contains, so a pattern for them would flag names like O'Brien; sqlmap's templates with placeholders (`[randnum]`) are not what is sent on the wire; event handler names on their own (`onmousedown`) are words, not attacks. The four remaining tricky harmless alarms (`/etc/hosts` in a class title, a `<script>` for a video, `Sleep(8)`, `%n` in a manual) look exactly like the attack and stay as the measured cost.

### Timing

- Each value is matched 100 times and the median is kept, using `time.perf_counter_ns`, on one stated machine with nothing else running.
- **Worst case:** for each pattern, crafted inputs at the 2,000 character cap (long runs of characters that almost match) must finish within a fixed budget per value (DE5). This doubles as the safety check against slow patterns, and runs as a test in CI.
- The time detection adds to the server's work per request is measured with and without the detection layer on the same requests.

### Threats to validity (for the report)

- **The test data comes from public collections,** which may over-represent attacks that are easy to spot. The field set and the tricky harmless set are there to check this.
- **The team wrote both the patterns and the tricky harmless set.** The harmless set is written and committed before tuning starts, so it cannot be chosen to fit the patterns.
- **Lab conditions:** timing comes from one machine, and the field set comes from our own audits, not real attackers.
- **Labels follow the collections' folders,** which are sometimes wrong or overlap; disagreements found while checking are recorded, not silently fixed.

---
## Slices

Filed under tracker workforce-ops-app/.github#91: the backend slices are sub-issues of #116, the security page is workforce-ops-app/workforce-ops-frontend#61, and the study's slices are in the research repository (under workforce-ops-app/.github#92). Each is one pull request.

| ID | Repository | Slice | Depends on | Issue |
|---|---|---|---|---|
| DT1 | backend | this design page | | #115 (done) |
| DT2 | backend | `security_events` and `platform_security_events` tables, the insert-only writer with the rate cap (DE6), and the yearly clean-up job | DT1 | #128 |
| DT3 | backend | the detector module: normalization, patterns, unit tests, and the worst-case timing test (DE4, DE5, DE10) | DT1 | #129 |
| DT4 | backend | the detection layer: copy values by the collection rules (including `SecretStr` on credential fields), the bounded queue, inspect after the answer, record events (DE1 to DE3, DE7 to DE9, DE11) | DT2, DT3 | #130 |
| DT5 | backend | `security.view` permission and the two endpoints | DT2 | #131 |
| DT6 | backend | security events in the demo data | DT2 | #132 |
| DT7 | frontend | the security page | DT5 | workforce-ops-app/workforce-ops-frontend#61 |
| DS1 | research | fetch the datasets at pinned commits, apply the selection rules, write the split with checksums | DT1 | workforce-ops-app/workforce-ops-research#6 |
| DS2 | research | the scoring script with tests: precision, recall, F1, intervals, confusion matrix, timing | DS1, DT3 | workforce-ops-app/workforce-ops-research#7 |
| DS3 | research | score the tagged detector on the test set and the field set; publish the results | DS2, DT4, backend #118, #119 | workforce-ops-app/workforce-ops-research#8 |
