# Data classification

**In short:** every kind of data the backend holds, sorted into four protection levels, and what each level requires for storage, logs, caching, how long it is kept, and who may see it. A new feature finds its data here and follows that level's rules. The last section checks today's code against the rules.

- **Status:** current for the final backend (2026-11-28); answers midterm audit finding A2 (#93) for ASVS 5.0 V14.1.1, V14.1.2, and V14.2.4
- **Related:** [security controls](security-controls.md) (each protection and its test; the [key lifecycle](security-controls.md#key-lifecycle)), [threat model](threat-model.md), [data model](../architecture/data-model.md#retention), [audit log](../architecture/audit-log.md), [rotate secrets](../operations/rotate-secrets.md), [backup and restore](../operations/backup-and-restore.md)

## The four levels

| Level | What it is | Harm if it leaks |
|---|---|---|
| **Restricted** | secrets that prove who someone is or let someone act as the system: keys, passwords, tokens, and their hashes | anyone holding it can sign in as a person, forge requests or audit entries, or read the backups |
| **Confidential** | personal data and what people do at work: names, emails, schedules, time off, messages, and the records about them | people's privacy, and their employer's; one company's people seen by another company is the worst case (threat I1) |
| **Internal** | how a company is set up: departments, teams, roles, permissions given, settings | shows a company's structure and who may do what, which helps an attacker plan; not personal on its own |
| **Public** | anything meant to be seen without signing in | none |

When one record mixes levels, it follows the highest one. A record that names a person is Confidential even if the rest is Internal.

## What is at each level

| Data | Level | Where it is |
|---|---|---|
| `AUDIT_SIGNING_KEY`, `AUDIT_PREVIOUS_KEYS`, `CSRF_KEY` | Restricted | environment only (`.env` on the machine running the API) |
| Database passwords (application, migrations, backup, root) | Restricted | environment only |
| Private backup key (`backup-key.pem`) | Restricted | off the machine, one copy per teammate ([backup and restore](../operations/backup-and-restore.md)) |
| `DEMO_PASSWORD` | Restricted | environment of a local or demo machine; never set in production |
| Passwords | Restricted | never stored; only their Argon2id hash in `users.password_hash` |
| Password hashes | Restricted | `users.password_hash` |
| Session tokens | Restricted | the browser's `__Host-session` cookie only; their SHA-256 in `sessions.token_hash` |
| Setup and reset link tokens | Restricted | after the `#` of the link, shown once; their SHA-256 in `one_time_tokens.token_hash` |
| CSRF tokens | Restricted | worked out from the session on each request; never stored |
| Names and email addresses (`users.display_name`, `users.email`) | Confidential | `users` |
| Shifts, their notes, and who works them | Confidential | `shifts` |
| Time-off requests, their reasons, review comments, and coverage offers | Confidential | `time_off_requests`, `coverage_offers`, `approval_requests`, `approval_decisions` |
| Announcements and who read them | Confidential | `announcements`, `announcement_reads` |
| Reporting lines and which roles each person holds | Confidential (they name people) | `reporting_lines`, `role_assignments`, `team_members` |
| Approval requests and decisions | Confidential | `approval_requests`, `approval_decisions` |
| Audit log | Confidential | `audit_events`, `audit_chain_heads` |
| Security events (address, route, a 200 character excerpt of attack-like input) | Confidential | `security_events`, `platform_security_events` |
| Application log lines (request ID, address, person and company IDs) | Confidential | standard output of the API container |
| Backups | Restricted (a copy of the whole database, password and token hashes included; encrypted) | the `backups` volume |
| Departments, teams, their time zones | Internal | `departments`, `teams` |
| Roles and what they grant | Internal | `roles`, `role_permissions` |
| Company settings and department settings | Internal | `company_settings`, `department_settings` |
| Company name and time zone | Internal | `companies` |
| The permission list (codes and descriptions) | Internal | `permissions` (the same for every company) |
| The frontend's pages, scripts, styles, and logos; the health check; the error format | Public | the frontend image; `GET /api/health` |
| API documentation | Internal (served only outside production) | `create_app()` in `app/main.py` |
| Source code and documentation | Public | the public repositories (no secrets in them: the secret scan in CI) |

## Rules for each level

### Restricted

- **Storage:** keys and database passwords live only in the environment, never in the database, the repository, an image, or a log. The code has no default for any of them, so a missing one stops the API (or the one action that needs it) instead of falling back to a weak value (`app/core/config.py`). Passwords are stored only as Argon2id hashes and tokens only as SHA-256 hashes, so a copy of the database (or a backup) holds no password or token that works as it is. A token cannot be found from its hash: tokens are 256 random bits. A password can still be guessed from its hash offline; Argon2id only makes each guess slow and costly, so a weak password falls sooner. That is why the password rules refuse common passwords, and why a copy of the database is still Restricted.
- **Backups:** a backup is a copy of the whole database, hashes included, so it is Restricted too. It is encrypted to the backup certificate before it leaves the backup container, and only the private key, kept off the machine, reads it.
- **In transit:** only over HTTPS once hosted (HSTS, frontend `nginx/nginx.conf`); the session cookie is `Secure`, `HttpOnly`, `SameSite=Strict`.
- **Logs:** never, in any log. The application log writes no request bodies, headers, or cookies; the audit log refuses an entry with a field whose name means a credential (password, token, secret, hash: `_check_details()` checks names, not values, so services never put a credential into an entry at all); detection never collects headers, skips credential routes, and leaves out fields with secret-like names (DE3). Detection cannot tell a secret by its value: see Known limits.
- **Caching:** never cached: every API answer is `Cache-Control: no-store`, and no answer contains a password hash or token hash (test below).
- **Kept:** keys until rotated (see the [key lifecycle](security-controls.md#key-lifecycle)); backups 30 days daily and 92 days weekly; sessions at most 30 days or 1 hour idle; links 48 hours or until used; a password hash until the password changes. Expired rows are removed: when that person acts again, and for everyone else by a nightly job (finding #217, fixed in #221).
- **Access:** nobody through the API, ever. Keys: the two teammates who run the system, through the machine's `.env`. Database passwords: each to the one service that uses it (the API never gets the migrations or backup password).

### Confidential

- **Storage:** in the database, in company-owned tables that the company filter covers on every query (`app/tenancy/filter.py`), so one company's people are never another's. Backups hold it too, and follow the Restricted rules.
- **In transit:** as Restricted.
- **Logs:** the application log may hold IDs (request, person, company) and the sender's address, but never a name, an email, or anything a person typed ([decision 0035](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0035-logging-unexpected-errors.md)). The audit log records who did what to which record, with the names of changed fields but never free text (shift notes, announcement text, time-off reasons and comments). A security event may hold a 200 character excerpt of attack-like input, because that is what the security page must show; that excerpt can hold whatever was typed (see Known limits).
- **Caching:** never cached by browsers or proxies (`no-store`); the frontend keeps nothing in browser storage.
- **Kept:** while the company uses the service; deactivating a person keeps their records, so past shifts and the audit log stay whole. Security events 1 year. The audit log forever (it is the evidence). Application log lines until the container is removed (hosting will set a limit).
- **Access:** only people whose role reaches the record, checked by `authorize()` and `scope_filter()` on every request (`app/authz/check.py`); another company's record answers 404 like a missing one. Security events need `security.view`; the audit log is not readable through the API yet (`audit.view`, Phase 4). Shown by the frontend as text, never as HTML.

### Internal

- **Storage, transit, caching:** as Confidential (the same tables, filter, and `no-store`).
- **Logs:** IDs only; changes to roles, settings, departments, and teams are audited with the names of what changed.
- **Kept:** while the company uses the service; archived rather than deleted, so old records still make sense.
- **Access:** anyone in the company whose role covers the record (for example `role.view` for roles, `org.manage` for changing departments); never another company.

### Public

- No rules beyond keeping secrets out of it: the frontend image holds no keys, and the repositories are scanned for secrets on every pull request.

## Checked against the code

The rules above are requirements. This table says how each is met today: **code** (the code enforces it, and a test fails if it stops), **convention** (each service follows it by how it is written; tests check some services, nothing stops a new one), **procedure** (a person follows a runbook), or **not yet** (an open finding). Tests are in `tests/security/` unless another folder is named.

| Rule | Met by | How | Test |
|---|---|---|---|
| Keys and passwords only in the environment, no defaults | `app/core/config.py` (`SecretStr`, no default); the API refuses to start without `CSRF_KEY` or with the audit key's value (`app/main.py`); Compose refuses to start without each (the `:?` checks in `docker-compose.yml`) | code | `tests/unit/test_main.py::test_the_api_does_not_start_without_a_csrf_key`, `test_the_csrf_key_must_differ_from_the_audit_key`; the secret scan in CI |
| Passwords as Argon2id, tokens as SHA-256 | `app/auth/passwords.py`, `new_token()` in `app/auth/sessions.py`, `app/auth/links.py` | code | `test_password_rules.py::test_the_stored_hash_never_contains_the_password`, `test_sign_in.py::test_no_answer_contains_a_password_hash_or_token_hash` |
| Restricted data never logged | `app/core/logging.py`, `_check_details()` in `app/audit/record.py`, `collect()` in `app/modules/security/layer.py` | code for headers, cookies, bodies, and secret-like field names; **convention** for values (see Known limits) | `test_audit_log.py::test_no_entry_can_contain_a_password_token_or_hash`, `test_detection_layer.py::test_headers_are_never_collected`, `test_secret_named_fields_are_left_out_at_any_depth`, `test_refusal_logging.py` (no secrets in refusal lines) |
| Never cached | `app/core/caching.py` | code | `test_no_store.py` |
| Company filter on Confidential and Internal data | `app/tenancy/filter.py` | code | `test_cross_company.py`, including `test_every_model_with_company_id_is_covered_by_the_filter` |
| Access by role and scope | `app/authz/check.py` | code | `test_authorization.py` and each feature's tests ([security controls](security-controls.md#permissions-and-scopes)) |
| Free text never in the audit log | each service records field names only | convention | `test_time_off.py::test_the_reason_is_kept_as_plain_text`, `tests/unit/test_shifts_api.py::test_changing_assigning_opening_and_cancelling` |
| Names and emails never in the application log | `app/auth/sessions.py` logs unknown sign-ins without the email; error lines carry the type and `error_id`, not the message, outside development | convention | `tests/unit/test_errors.py`, `test_refusal_logging.py` |
| Backups encrypted, private key off the machine | `docker/backup/backup.sh` | code (encryption); procedure (where the key is kept, [rotate secrets](../operations/rotate-secrets.md)) | `tests/unit/test_backup_script.py`; the restore drill |
| Sessions and links removed once they end | removed when that person signs in, signs out, is deactivated, or gets a new link, and for everyone else by `app/auth/cleanup.py`, run nightly as `app/jobs/remove_ended_sign_ins.py` in every company (finding #217, fixed in #221) | code (the cleanup); procedure (the host runs it nightly, [data model](../architecture/data-model.md)) | `test_sign_in_cleanup.py`; `tests/integration/test_compose.py::test_the_ended_sign_ins_cleanup_runs_in_the_api_image` |
| Security events kept 1 year | the cleanup in `app/modules/security/writer.py`, run nightly as `app/jobs/remove_old_security_events.py` inside the API image (finding #151, fixed in #221) | code (the cleanup); procedure (the host runs it nightly) | `tests/integration/test_compose.py::test_the_security_events_cleanup_runs_in_the_api_image` |

### Known limits

- **No erasure of one person's data.** A deactivated person's name, email, and records stay while the company uses the service, because the audit log and past schedules refer to them. Removing a whole company (and so its people) is not built. A real service would need a retention period after a company leaves; the course project keeps this as a known limit.
- **Secrets typed into ordinary fields.** Detection leaves out fields whose names look secret, but it cannot recognize a secret by its value: someone who pastes a password into a shift note or a search box, in a request that looks like an attack, gets up to 200 characters of it kept in a security event for a year. Those events are shown only to people with `security.view`, as text. The audit log has the same limit in principle (`_check_details()` checks names), but services record field names, not typed values, so free text does not reach it.
- **Application log retention** is "until the container is removed" until there is hosting. The lines hold addresses and IDs, so hosting must set a limit (for example 30 days).
