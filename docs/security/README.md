# Security

**In short:** what we protect, what we protect it from, how, and what our audits have found. This supports the project's security study.

| Document | Status |
|---|---|
| [Threat model](threat-model.md) (data flows, attacker profiles, STRIDE threats and protections) | design, core tier |
| [Security controls](security-controls.md) (every protection, where it lives in the code, and its test; keys, algorithms, the key lifecycle, and logs) | current for the midterm backend; key lifecycle added (#93) |
| [Data classification](data-classification.md) (four protection levels, what data is at each, the rules for each level, checked against the code) | current (#93) |
| [Midterm audit](audit-midterm.md) (the backend checked against OWASP ASVS 5.0 Level 2, with its findings) | done 2026-10-12; batch shift changes checked when they merge |
| [Final audit: the outside attacker](audit-external.md) (profile P1 against every endpoint and page, with ZAP, sqlmap, and Burp Suite; #119) | prepared; run by both teammates on `review/integration` |
| [Final audit: the inside attacker](audit-internal.md) (profiles P2 and P3 with the demo accounts, every endpoint by account; #118) | prepared; run by both teammates on `review/integration` |
| [Native hardening](native-hardening.md) (memory-safety defenses of the compiled code in both images: ASLR, PIE, NX, RELRO, canaries, FORTIFY; threat E10, #107) | checked 2026-11-25; Python packages now built with the defenses |
| [Findings log](findings-log.md) (fixed findings only; entries are added after a finding's fix merges, [security policy](https://github.com/workforce-ops-app/.github/blob/main/SECURITY.md)) | started; no fixes merged yet |
| Detection study (pattern-based detection results) | designed in [detection](../features/detection.md#detection-study-rq1); results will be in the [research repository](https://github.com/workforce-ops-app/workforce-ops-research) |

## Scope (from the project proposal)

- Prevent unauthorized cross-tenant access
- Prevent unauthorized privilege escalation
- Protect credentials and authentication mechanisms
- Protect customer and employee data
- Detect unauthorized activity
- Maintain trustworthy audit records
- Maintain service availability and recoverability
- Minimize the impact of compromised accounts
- Identify vulnerabilities before deployment
- Establish repeatable security processes
