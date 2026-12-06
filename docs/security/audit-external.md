# Final audit: the outside attacker (profile P1)

**In short:** the whole application attacked from outside with no account, as attacker profile P1 of the [threat model](threat-model.md): someone on the internet who wants to take over accounts, read data, or disrupt the service. Both teammates run it together on a local copy with the standard tools ([0030](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0030-security-study-method.md)). With the internal audit, its findings give research question RQ2 its comparison of outside and inside threats.

- **Status:** run on 2026-12-03 and 2026-12-04 by both teammates on the commits below; the cases first marked not tried were run on 2026-12-05 (see "Untried cases" below); the results are agreed in review. The scripted tools found no high or medium risk; three findings: F1 (forged `X-Forwarded-For`, medium), F3 and F4 (nginx headers, low); F5 and F6 (old links, high) were found inside, and an outsider can use them only with a previously issued link
- **Related:** #119 (this audit), the tools in workforce-ops-app/workforce-ops-research `audit/`, [threat model](threat-model.md), [security controls](security-controls.md), [findings log](findings-log.md), [midterm audit](audit-midterm.md)

## Scope

- **What:** every endpoint and page an outsider can reach, on the combined code of every open pull request (`review/integration` of the backend and the frontend). Record the two commits here when the audit starts: backend `d22e23f`, frontend `36e90f1`.
- **Who attacks:** both teammates together, on the whole application, not split by who built what (0030).
- **Where:** a local copy only, started as the tools' README says (demo data from `scripts/seed_demo.py`, development settings so `/api/openapi.json` exists). Never a hosted copy, never anyone else's system.
- **Not covered:** the signed-in attacker profiles (P2 employee, P3 manager or administrator), the platform staff profile (P4), and hosting (TLS, HSTS), which stays deferred as in the midterm audit.

## Method

1. Start the local copy and note both commits above.
2. Run the tools from the research repository's `audit/` folder, each writing to its own folder in `results/audit/` with `run.json` (times and commits):
   - `check_signed_out.py`: every operation once with no session (the endpoint table below);
   - `run_zap.sh baseline`, then `run_zap.sh api` twice: as an outsider meets it, and with the Origin header (`ORIGIN=...`), so the attacks also reach the checks behind the forged-request check;
   - `run_sqlmap.sh` on the public endpoints;
   - Burp Suite Community by hand, for each threat row below.
3. For every row, write the result and where the evidence is (a run folder, a Burp note, a screenshot).
4. Each finding gets an issue from the security-finding template (a private advisory first if it reaches another company's data or acts without permission), a row in the Findings table below, and, once fixed, a row in the [findings log](findings-log.md) with its tool, fix, regression test, threat ID, and attacker profile.

**Results:** **Pass** (the protection held, and the evidence shows it); **Finding** (it did not: file it); **Expected** (an alert or odd answer that is the documented behavior; say which document); **False alarm** (a tool alert that is wrong; say why); **Observation** (worth recording, not a weakness). Where part of a row was not tried, its evidence says so.

**Evidence:** every test is written up in the research repository's `results/audit/final-audit-results.md` (workforce-ops-app/workforce-ops-research#26). A row's evidence below names its line there (for example "P2: T5" is the T5 line of the P2 table) and any run folder in `results/audit/`. Burp's history (redacted) and the database exports of the audit log and security events are in `results/audit/20261203-burp-internal/`. "Untried cases" points to the section of that name: the cases these checklists marked as not tried, run on 2026-12-05 (backend code of `d22e23f`, frontend `6021e17`), with evidence in `results/audit/20261205T022729Z-untried-cases/`.

## Threats from outside

One row for each P1 threat in the [threat model](threat-model.md). "What to try" is the starting point, not the limit: follow anything that looks wrong.

| Threat | What to try | Tools | Result | Evidence |
|---|---|---|---|---|
| S1 Password guessing and stuffing | 25 wrong passwords on one demo account: the 5th locks it, and from then on even the right password gets the same answer as a wrong one; the 21st request from one address in a minute gets 429 with `Retry-After`. Common passwords on sign-up and set-password must be refused | Burp Intruder, ZAP | Pass | P1: S1, D1. 25 wrong passwords (Intruder): the same 401 for every attempt, locked or not; the right password refused while locked; 429 after 20 a minute (by hand: Burp Community's Intruder is too slow), `Retry-After: 22`; sign-up refuses a blocklisted password and one with the company's name (422, 422). Untried cases: on set-password, short common passwords 422 (the length rule) and a 15-character one from the blocklist 422 "too common" |
| S2 Stealing a session cookie | Inspect the cookie after sign-in: `__Host-session`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. Try reading it from the browser console (`document.cookie`). Look for the token in any answer body, URL, or log | browser, Burp | Pass | P1: S2. `__Host-session`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`; not readable from `document.cookie` |
| S3 Session fixation | Set a made-up `__Host-session` cookie, sign in, and check the cookie changes; set an old valid token from another browser and check sign-in replaces it | Burp | Pass | P1: S3. Sign-in with a made-up cookie, then with a real old one: a new cookie both times; the made-up one never works |
| S4 Forged requests (CSRF) | From a page on another origin (a local file or another port), send POSTs with the victim's cookie: no Origin, a wrong Origin, a right Origin without the `X-CSRF-Token`, a token from another session. All must be refused | Burp, a local HTML file | Pass | P1: S4. No Origin, a foreign Origin, no CSRF token, another session's token: 403 each; a form on another origin 403, a `fetch` from it stopped by the browser; the correct request 204 |
| S5 Setup and reset links | A redeemed link used again, an expired one, one with a changed character, one from another company; the token never in a server log or `Referer` | Burp, browser | Pass | P1: S5. A changed middle character: 400; a link used twice: 204 then 400; the token never in a URL, `Referer`, or log. Untried cases: an expired link, 400. Another company's link: N/A (redeeming involves no company; the token alone decides whose password it sets). Observation: the last character has four accepted spellings (padding bits, `app/auth/sessions.py`); no strength lost |
| S6 Forged `X-Forwarded-For` | Send sign-in attempts with a made-up `X-Forwarded-For` straight to the API port and through nginx: the limit and the security events must count the real address | Burp | Finding (F1) | P2: S6 (the same cause): a made-up `X-Forwarded-For` was recorded in the security events. That the per-address limits count it too was settled by reading the code, not by a bypass test |
| S7 Sign-up around the sign-in limits | Alternate sign-in and sign-up requests from one address: together they count toward the 20 a minute; the 6th sign-up in an hour gets 429. A taken email gets the same answer as on the people screen | Burp | Pass | P1: I3, D6. A taken email in two letter cases: the same 409 both times; the 6th sign-up in an hour: 429. Untried cases: 19 sign-ins and 1 sign-up inside one clock minute, then a sign-in: 429, so sign-ups count toward the 20 a minute. Observation: the answer reads "This email can't be used." |
| T1 SQL injection | sqlmap on the public endpoints; ZAP's injection rules on the API scan; hand-written quotes and comments in every field Burp sees | sqlmap, ZAP, Burp | Pass | `20261203T204535Z-sqlmap`: none of the 4 fields of sign-in and redeem injectable (a PostgreSQL hit shown false by a timing test); ZAP API scans; quotes in every field by hand |
| T3 Other companies' records by ID | Unreachable without an account: confirm every ID route answers 401 signed out (endpoint table); IDs are UUIDv7, so look for any sequential or guessable ID in an answer | check script, Burp | Pass | `20261203T171136Z-signed-out`: every one of the 78 operations that needs a session answered 401. Untried cases: all 78 IDs seen in signed-in answers are UUIDv7 |
| T6 Numbers past their limits | Very large and negative numbers, `1e309`, and 2^53 + 1 in every numeric field the public endpoints accept (and in query strings such as `limit`): 422, never 500 | Burp, ZAP | Pass | P1: T6. `limit` of 1e309, 2^53 + 1, -1, 0: 401 signed out, 422 signed in; never 500 |
| T7 Stored XSS through the security page | Send XSS inputs (research `audit/xss-inputs.txt`) in a sign-in email and a URL path so detection records them; then, signed in as an owner, open the security page: the excerpt must show as text | Burp, browser | Pass | P1: T7. Attack text in a sign-in email and a URL path is not recorded (by design: sign-in is skipped so a password never enters detection, DE3; a path that matches no route has no values to read, `detection.md`); the Security page shows earlier excerpts as text |
| R3 Forged log lines | Send line breaks (`%0d%0a`, `\n`) and JSON fragments in sign-in fields and paths; read the API's log: every entry stays one JSON line with the input escaped inside a field | Burp, `docker compose logs api` | Pass | P1: R3. Line breaks and a fake JSON entry in a sign-in email and a path: each log entry stays one line; the email is never logged; the path stays percent-encoded |
| R4 Evading detection | Send the same injection in forms detection might miss (double URL encoding, mixed case, comments inside keywords) and note which appear on the security page. This only measures detection; the protection is T1 and the course-topic rows | Burp, security page | Observation | P1: R4. Mixed case and double encoding, signed out: both recorded. The comment-split miss is in the inside audit (P2: R4) |
| I1 Reading another company's records | Without an account, every company data route answers 401 (endpoint table). The cross-company tests cover signed-in reads | check script | Pass | `20261203T171136Z-signed-out`: every company data route 401 |
| I3 Finding out what exists | Compare answers, timing, and headers for an unknown email and a known one with a wrong password at sign-in; a taken email at sign-up in any letter case; a made-up and a real ID on any route (401 either way when signed out) | Burp (Comparer, timing column) | Pass | P1: I3. An unknown email and a known one with a wrong password: the same 401 body (163 bytes); a taken email at sign-up: the same 409 in any letter case |
| I4 Errors that reveal internals | Malformed JSON, wrong content types, huge bodies, unknown fields, wrong HTTP methods on every public endpoint: one problem format, no stack trace, SQL, or file path | ZAP, Burp | Pass | P1: I4. Extra `company_id`, `role`, `password_hash`, cut-off JSON, a wrong content type: 422; `PUT` on sign-in: 405; no stack trace, SQL, or path |
| I5 Leaking hashes, tokens, or secrets | Search every answer, header, and page (including `/api/openapi.json` and the JavaScript files) for hashes, tokens, keys, and internal addresses | ZAP, Burp search | Finding (F3) | P1: I5. `/api/openapi.json` and all 58 served scripts searched for hashes, keys, and internal addresses: nothing. ZAP baseline and API scans: nginx shows its version (`nginx/1.31.10`): F3 |
| I6 Data left in the browser cache | Sign in, open pages, sign out, then press Back and look in the browser's cache: answers say `Cache-Control: no-store`; nothing stays in `localStorage` or `sessionStorage` | browser developer tools | Pass | P1: I6. After use, storage is empty; only the `HttpOnly` cookie; API answers `Cache-Control: no-store` |
| I7 Format strings | `{0.__class__}`, `%s%s%s%n`, and `${7*7}` in every public text field; the answer and the log show them as plain text | Burp | Pass | P1: I7. Format strings in sign-in: never evaluated |
| D1 Flooding sign-in, locking users out | A burst of requests from one address (429 after 20 a minute); lock a demo account on purpose and check the lock ends (never longer than 1 hour) | Burp Intruder | Pass | P1: S1, D1. 429 after 20 a minute from one address; the right password after the 15-minute lock signs in (the lock ends by itself) |
| D2 Expensive requests | Bodies of several megabytes, very long strings in every field, thousands of JSON keys, deep nesting: refused quickly with a 4xx answer, and the API stays responsive | Burp, ZAP | Pass | P1: D2, D4. A 3 MB body: 413 (refused by nginx); 5,000 extra keys: 422; a 10,000-character value: 422; the API stayed responsive |
| D4 Slow patterns (ReDoS) | Long repeated input such as `aaaa...!` (10,000 characters) in fields and paths while timing other requests: answers stay quick, since inspection runs after the answer | Burp | Pass | P1: D2, D4. A 10,000-character value: 422; the API stayed responsive |
| D5 Flooding security events | Many attack-looking requests from one address in a minute: at most 20 events, then one summary row; real requests keep working | Burp Intruder, security page | Pass | P1: D5. The step 2 runs left summary rows standing for 20,764 events (`app-platform-security-events.tsv`) |
| D6 Mass fake sign-ups | Sign-ups in a loop from one address (429 from the 6th in an hour); check that nothing half-made is left after a refused one | Burp Intruder | Pass | P1: D6. The 6th sign-up from one address in an hour: 429. Untried cases: companies, users, departments, and role assignments unchanged after refused sign-ups |
| E10 Memory corruption in compiled parts | Covered by the dependency checks and checksec (#107) rather than by attacking; confirm the image versions match the ones those checks ran on | `pip-audit`, checksec | Pass | CI on the audited commit `d22e23f` (workflow run 46537936974): `pip-audit` "No known vulnerabilities found" and `native-hardening` "PASS, all required defenses present" on the image built from it |

## Endpoints

### Public (no account needed)

| Endpoint | What to try | Result | Evidence |
|---|---|---|---|
| `GET /api/health` | Only `{"status": "ok"}`: no version, host name, or database details | Pass | `20261203T171136Z-signed-out`: 200 with `{"status":"ok"}` only |
| `POST /api/sessions` (sign in) | S1, S3, S6, T1, I3, I4, D1 above | Pass, except S6 (F1) | S1, S3, T1, I3, I4, D1 above |
| `POST /api/sign-up` | S7, T1, T6, I3, I4, D2, D6 above; also extra fields (`company_id`, `role`, `password_hash`): 422 | Pass | S7, T1, T6, I3, I4, D2, D6 above; extra `company_id`, `role`, `password_hash`: 422 (P1: I4) |
| `POST /api/password-links/redeem` | S5, T1, I4 above | Pass | S5, T1 (sqlmap), I4 above |
| The pages (`/pages/*.html`) | ZAP baseline: the security headers on every page (CSP, `nosniff`, `Referrer-Policy`, `frame-ancestors 'none'`); no comments or files that should not be served | Finding (F3, F4) | `20261203T173055Z-zap-baseline`: 0 failures, 7 warnings, 61 passes. Findings: F3, F4. The rest: "Absence of Anti-CSRF Tokens" (false alarm: the token travels in a header from JavaScript, the cookie is `SameSite=Strict`, and the Origin is checked), "Unexpected Content-Type" (false alarm: nginx's own redirect and 404 pages), "Suspicious Comments" (false alarm: ordinary words in code comments), "Sensitive Information in URL" (false alarm: record IDs, never tokens), and the caching and client-error notes (expected) |

### Every other operation must answer 401 with no session

Filled from `check_signed_out.py` on the audited commit (`20261203T171136Z-signed-out`): the expected answer is 401 for every row, and the script marked none "look". The list was first written from the OpenAPI document at `1879557` (2026-11-19); the run on `d22e23f` found 8 more operations (the offer endpoints, `send-up`, department settings, `departments/mine`, and announcement audiences), now included: 78 in all.

| Method | Path | Expected | Result |
|---|---|---|---|
| GET | `/api/announcements` | 401 | Pass |
| POST | `/api/announcements` | 401 | Pass |
| GET | `/api/announcements/audiences` | 401 | Pass |
| GET | `/api/announcements/managed` | 401 | Pass |
| GET | `/api/announcements/{announcement_id}` | 401 | Pass |
| PATCH | `/api/announcements/{announcement_id}` | 401 | Pass |
| POST | `/api/announcements/{announcement_id}/archive` | 401 | Pass |
| POST | `/api/announcements/{announcement_id}/read` | 401 | Pass |
| GET | `/api/announcements/{announcement_id}/reads` | 401 | Pass |
| GET | `/api/approval-requests` | 401 | Pass |
| GET | `/api/approval-requests/{request_id}` | 401 | Pass |
| POST | `/api/approval-requests/{request_id}/approve` | 401 | Pass |
| POST | `/api/approval-requests/{request_id}/cancel` | 401 | Pass |
| POST | `/api/approval-requests/{request_id}/deny` | 401 | Pass |
| POST | `/api/audit/verify` | 401 | Pass |
| GET | `/api/departments` | 401 | Pass |
| POST | `/api/departments` | 401 | Pass |
| GET | `/api/departments/mine` | 401 | Pass |
| PATCH | `/api/departments/{department_id}` | 401 | Pass |
| POST | `/api/departments/{department_id}/archive` | 401 | Pass |
| GET | `/api/departments/{department_id}/settings` | 401 | Pass |
| PUT | `/api/departments/{department_id}/settings/{key}` | 401 | Pass |
| PUT | `/api/me/password` | 401 | Pass |
| GET | `/api/owners` | 401 | Pass |
| POST | `/api/owners` | 401 | Pass |
| POST | `/api/owners/{user_id}/remove` | 401 | Pass |
| GET | `/api/permissions` | 401 | Pass |
| GET | `/api/reporting-lines` | 401 | Pass |
| POST | `/api/reporting-lines` | 401 | Pass |
| POST | `/api/reporting-lines/{line_id}/end` | 401 | Pass |
| GET | `/api/role-assignments` | 401 | Pass |
| POST | `/api/role-assignments` | 401 | Pass |
| DELETE | `/api/role-assignments/{assignment_id}` | 401 | Pass |
| GET | `/api/roles` | 401 | Pass |
| POST | `/api/roles` | 401 | Pass |
| GET | `/api/roles/{role_id}` | 401 | Pass |
| PATCH | `/api/roles/{role_id}` | 401 | Pass |
| POST | `/api/roles/{role_id}/archive` | 401 | Pass |
| GET | `/api/security-events` | 401 | Pass |
| GET | `/api/security-events/summary` | 401 | Pass |
| DELETE | `/api/sessions` | 401 | Pass |
| GET | `/api/sessions/current` | 401 | Pass |
| DELETE | `/api/sessions/current` | 401 | Pass |
| POST | `/api/sessions/current/reauth` | 401 | Pass |
| GET | `/api/shifts` | 401 | Pass |
| POST | `/api/shifts` | 401 | Pass |
| POST | `/api/shifts/batch` | 401 | Pass |
| GET | `/api/shifts/{shift_id}` | 401 | Pass |
| PATCH | `/api/shifts/{shift_id}` | 401 | Pass |
| POST | `/api/shifts/{shift_id}/assign` | 401 | Pass |
| POST | `/api/shifts/{shift_id}/cancel` | 401 | Pass |
| GET | `/api/teams` | 401 | Pass |
| POST | `/api/teams` | 401 | Pass |
| PATCH | `/api/teams/{team_id}` | 401 | Pass |
| POST | `/api/teams/{team_id}/archive` | 401 | Pass |
| POST | `/api/teams/{team_id}/members` | 401 | Pass |
| DELETE | `/api/teams/{team_id}/members/{user_id}` | 401 | Pass |
| GET | `/api/time-off-requests` | 401 | Pass |
| POST | `/api/time-off-requests` | 401 | Pass |
| GET | `/api/time-off-requests/offerable` | 401 | Pass |
| GET | `/api/time-off-requests/waiting` | 401 | Pass |
| GET | `/api/time-off-requests/{request_id}` | 401 | Pass |
| POST | `/api/time-off-requests/{request_id}/approve` | 401 | Pass |
| POST | `/api/time-off-requests/{request_id}/cancel` | 401 | Pass |
| POST | `/api/time-off-requests/{request_id}/deny` | 401 | Pass |
| PUT | `/api/time-off-requests/{request_id}/offers/{shift_id}` | 401 | Pass |
| DELETE | `/api/time-off-requests/{request_id}/offers/{shift_id}` | 401 | Pass |
| POST | `/api/time-off-requests/{request_id}/send-up` | 401 | Pass |
| GET | `/api/users` | 401 | Pass |
| POST | `/api/users` | 401 | Pass |
| GET | `/api/users/{user_id}` | 401 | Pass |
| PATCH | `/api/users/{user_id}` | 401 | Pass |
| POST | `/api/users/{user_id}/deactivate` | 401 | Pass |
| POST | `/api/users/{user_id}/reactivate` | 401 | Pass |
| POST | `/api/users/{user_id}/reset-link` | 401 | Pass |
| DELETE | `/api/users/{user_id}/sessions` | 401 | Pass |
| POST | `/api/users/{user_id}/setup-link` | 401 | Pass |
| POST | `/api/users/{user_id}/unlock` | 401 | Pass |

## Findings

One row per finding (numbered as in the research results, F1 to F6). Severity as in the midterm audit: high (an attacker gets in, reads other data, or stops the service), medium, low.

| Finding | Threat | Tool | Severity | Issue | Fixed by |
|---|---|---|---|---|---|
| F1: a forged `X-Forwarded-For` header is believed (details in the [inside audit](audit-internal.md#findings), where it was found) | S6 (also R1, D1) | Burp; code reading | medium | [workforce-ops-app/workforce-ops-frontend#141](https://github.com/workforce-ops-app/workforce-ops-frontend/issues/141) | |
| F3: nginx shows its version in every `Server` header and on its own error pages (`nginx/1.31.10`). Fix: `server_tokens off;` (frontend `nginx/nginx.conf`) | I5 | ZAP baseline and API scans | low | [workforce-ops-app/workforce-ops-frontend#142](https://github.com/workforce-ops-app/workforce-ops-frontend/issues/142) | |
| F4: no `Cross-Origin-Opener-Policy` or `Cross-Origin-Resource-Policy` header on the pages (frontend nginx) | I5, S4 (hardening) | ZAP baseline | low | [workforce-ops-app/workforce-ops-frontend#143](https://github.com/workforce-ops-app/workforce-ops-frontend/issues/143) | |
| F5: old setup and reset links work again after a reactivation (details in the [inside audit](audit-internal.md#findings), where it was found); an outsider can use it only with a previously issued link | S5 | runtime testing; code reading | high | [#244](https://github.com/workforce-ops-app/workforce-ops-backend/issues/244) | |
| F6: an old reset link still works after a password change (as F5) | S5 | runtime testing; code reading | high | [#245](https://github.com/workforce-ops-app/workforce-ops-backend/issues/245) | |

None reaches another company's data. F5 and F6 act without permission through a previously issued link, but the application is not deployed anywhere, so all are filed as public issues rather than private advisories. The scripted tools found no high or medium risk: ZAP's API scans, with and without the Origin header, gave the same 3 low and 4 informational alerts, so getting past the forged-request check exposed nothing new.

## Summary for the report

- **The untried cases:** every part of a row first marked not tried was run on 2026-12-05: all held.
- **Threat rows:** 25: 22 Pass, 1 Observation (R4), and 2 rows with a Finding: S6 (F1, medium) and I5 (F3, low). F4 (low) came from the pages row.
- **Endpoints:** the 4 public endpoints pass except F1 on sign-in; the pages carry F3 and F4. All 78 operations that need a session answered 401 with none.
- **Findings by severity:** 2 high (F5, F6, authentication code: found inside; an outsider can use them only with a previously issued link); 1 medium (F1, spoofing: a deployment setting shared by nginx and the API); 2 low (F3, F4, nginx hardening). F1, F3 and F4 are in the deployment, none in the application's code.
- **For RQ2:** an outsider got no further than the sign-in, sign-up, and link checks, which all held (lockout, limits, identical answers, CSRF). The outside findings are information and hardening, plus F1, which inside attackers can use too. The comparison with the inside audit (P2, P3) is in the research report.
