# Security findings log

**In short:** every security weakness our audits found, once it has been fixed. A finding is added here only after the pull request that fixes it has merged, so this page never tells anyone about a weakness that still works. Open findings are tracked as issues (and, while exploitable, in a private advisory) as the [security policy](https://github.com/workforce-ops-app/.github/blob/main/SECURITY.md) describes.

- **Status:** started by the [midterm audit](audit-midterm.md) (#67); first entry from the native hardening check (#107)
- **Related:** [midterm audit](audit-midterm.md), [security controls](security-controls.md), [threat model](threat-model.md), tracker workforce-ops-app/.github#56 (AU2)

## How an entry is added

1. The finding has an issue from the security-finding template (or a private advisory first, if it could be exploited).
2. Its fix merges, with a regression test in `tests/security/` where possible.
3. The same pull request, or the next one, adds a row below: the audit that found it, the threat ID from the [threat model](threat-model.md), and the issue and fix.

## Findings

A finding marked *already planned before the audit* was on the plan before the audit, which recorded it as missing; the report counts those apart from the weaknesses the audits discovered.

| Finding | Found by | Threat | Severity | Issue | Fixed in |
|---|---|---|---|---|---|
| Compiled Python packages (libargon2, cffi, cryptography's OpenSSL, SQLAlchemy, MarkupSafe) installed from PyPI wheels built without stack canaries or FORTIFY_SOURCE, most with partial RELRO; now built in the image with them ([native hardening](native-hardening.md)) | `scripts/check_native_hardening.py` (#107) | E10 | low | #107 | #204 |
| Refused requests were not logged: a 403, a cross-company 404, or a forged request left no trace, and log lines did not say who sent a request or from where (A1) | [midterm audit](audit-midterm.md) (#67): review against ASVS V16.2.1, V16.3.2, V16.3.3 | S4, I3 | medium | #92 | #212 |
| Passwords of any length reached Argon2id, so huge passwords cost the server time and memory | midterm audit (#67): review against ASVS V6.3.1, V15.2.2 | D2 | medium | #85 | #211 |
| No lockouts or rate limits on sign-in: passwords could be guessed without limit, and sign-in could be flooded (already planned before the audit) | midterm audit (#67): review against ASVS V6.3.1, V2.4.1, V15.2.2 | S1, D1 | high | #50 | #144 |
| The application's database user could change the schema and edit the audit log (already planned before the audit) | midterm audit (#67): review against ASVS V13.2.2, V16.4.2 | T4, R2 | medium | #43 | #149 |
| Nothing verified the audit log: changes were detectable but not detected (already planned before the audit) | midterm audit (#67): review against ASVS V16.4.2 | T4 | medium | #58 | #145 |
| Sensitive data had no protection levels, and the keys had no written lifecycle (A2) | midterm audit (#67): review against ASVS V11.1.1, V14.1.1, V14.1.2, V14.2.4 | I5 | low | #93 | #218 |
| Limits on use were not defined: requests per person, sessions per account, expensive functions, and query time limits (A3) | midterm audit (#67): review against ASVS V2.1.3, V2.4.1, V7.1.2, V15.1.3 | D1, D2 | low | #94 | #222, workforce-ops-app/.github#136 |
| Sign-in used a password only, against ASVS Level 2's second factor, and the deviation was not recorded (A4) | midterm audit (#67): review against ASVS V6.3.3 | S1 | medium | workforce-ops-app/.github#71 | workforce-ops-app/.github#134 (accepted deviation, decision 0040) |
| No time frames for fixing vulnerable dependencies, and no software bill of materials (A5) | midterm audit (#67): review against ASVS V15.1.1, V15.1.2 | E10 | low | workforce-ops-app/.github#72 | workforce-ops-app/.github#135 |
