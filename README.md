# DVWA Engagement Inventory Summary

Date: 2026-08-18
Engagement root: [engagements/dvwa](.)

## Purpose

This file is the entry point for the DVWA engagement set under `engagements/dvwa`. It is intended to make the shared folder easy to traverse via markdown links.

## Scope note

This inventory covers the exposed DVWA menu labs that were assessed during this engagement, plus one explicit note about the unexposed Broken Access Control source tree.

## Final inventory table

| Lab | Final status | Module report | Low | Medium | High | Impossible |
|---|---|---|---|---|---|---|
| Brute Force | Completed | [report-all-levels.md](brute-force/report-all-levels.md) | [findings](brute-force/low/findings.md) | [findings](brute-force/medium/findings.md) | [findings](brute-force/high/findings.md) | [findings](brute-force/impossible/findings.md) |
| Command Injection | Completed | [report-all-levels.md](command-injection/report-all-levels.md) | [findings](command-injection/low/findings.md), [report](command-injection/low/report.md) | [findings](command-injection/medium/findings.md), [report](command-injection/medium/report.md) | [findings](command-injection/high/findings.md), [report](command-injection/high/report.md) | [findings](command-injection/impossible/findings.md), [report](command-injection/impossible/report.md) |
| CSRF | Completed | [report-all-levels.md](csrf/report-all-levels.md) | [findings](csrf/low/findings.md) | [findings](csrf/medium/findings.md) | [findings](csrf/high/findings.md) | [findings](csrf/impossible/findings.md) |
| File Inclusion | Completed | [report-all-levels.md](file-inclusion/report-all-levels.md) | [findings](file-inclusion/low/findings.md) | [findings](file-inclusion/medium/findings.md) | [findings](file-inclusion/high/findings.md) | [findings](file-inclusion/impossible/findings.md) |
| File Upload | Completed | [report-all-levels.md](file-upload/report-all-levels.md) | [findings](file-upload/low/findings.md) | [findings](file-upload/medium/findings.md) | [findings](file-upload/high/findings.md) | [findings](file-upload/impossible/findings.md) |
| Insecure CAPTCHA | Completed | [report-all-levels.md](captcha/report-all-levels.md) | [findings](captcha/low/findings.md) | [findings](captcha/medium/findings.md) | [findings](captcha/high/findings.md) | [findings](captcha/impossible/findings.md) |
| SQL Injection | Completed | [report-all-levels.md](sql-injection/report-all-levels.md) | [findings](sql-injection/low/findings.md) | [findings](sql-injection/medium/findings.md) | [findings](sql-injection/high/findings.md) | [findings](sql-injection/impossible/findings.md) |
| SQL Injection (Blind) | Completed | [report-all-levels.md](sqli-blind/report-all-levels.md) | [findings](sqli-blind/low/findings.md), [report](sqli-blind/low/report-2026-08-16-sqli-blind.md) | [findings](sqli-blind/medium/findings.md), [report](sqli-blind/medium/report.md) | [findings](sqli-blind/high/findings.md), [report](sqli-blind/high/report.md) | [findings](sqli-blind/impossible/findings.md), [report](sqli-blind/impossible/report.md) |
| Weak Session IDs | Completed | [report-all-levels.md](weak-session-ids/report-all-levels.md) | [findings](weak-session-ids/low/findings.md) | [findings](weak-session-ids/medium/findings.md) | [findings](weak-session-ids/high/findings.md) | [findings](weak-session-ids/impossible/findings.md) |
| XSS (DOM) | Completed | [report-all-levels.md](xss-dom/report-all-levels.md) | [findings](xss-dom/low/findings.md) | [findings](xss-dom/medium/findings.md) | [findings](xss-dom/high/findings.md) | [findings](xss-dom/impossible/findings.md) |
| XSS (Reflected) | Completed | [report-all-levels.md](xss-reflected/report-all-levels.md) | [findings](xss-reflected/low/findings.md) | [findings](xss-reflected/medium/findings.md) | [findings](xss-reflected/high/findings.md) | [findings](xss-reflected/impossible/findings.md) |
| XSS (Stored) | Completed | [report-all-levels.md](xss-stored/report-all-levels.md) | [findings](xss-stored/low/findings.md) | [findings](xss-stored/medium/findings.md) | [findings](xss-stored/high/findings.md) | [findings](xss-stored/impossible/findings.md) |
| CSP Bypass | Completed | [report-all-levels.md](csp-bypass/report-all-levels.md) | [findings](csp-bypass/low/findings.md) | [findings](csp-bypass/medium/findings.md) | [findings](csp-bypass/high/findings.md) | [findings](csp-bypass/impossible/findings.md) |
| JavaScript Attacks | Completed | [report-all-levels.md](javascript/report-all-levels.md) | [findings](javascript/low/findings.md) | [findings](javascript/medium/findings.md) | [findings](javascript/high/findings.md) | [findings](javascript/impossible/findings.md) |
| Authorisation Bypass | Completed | [report-all-levels.md](authorization-bypass/report-all-levels.md) | [findings](authorization-bypass/low/findings.md) | [findings](authorization-bypass/medium/findings.md) | [findings](authorization-bypass/high/findings.md) | [findings](authorization-bypass/impossible/findings.md) |
| Open HTTP Redirect | Completed | [report-all-levels.md](open-http-redirect/report-all-levels.md) | [findings](open-http-redirect/low/findings.md) | [findings](open-http-redirect/medium/findings.md) | [findings](open-http-redirect/high/findings.md) | [findings](open-http-redirect/impossible/findings.md) |
| Cryptography | Completed | [report-all-levels.md](cryptography/report-all-levels.md) | [findings](cryptography/low/findings.md) | [findings](cryptography/medium/findings.md) | [findings](cryptography/high/findings.md) | [findings](cryptography/impossible/findings.md) |
| API | Completed | [report-all-levels.md](api/report-all-levels.md) | [findings](api/low/findings.md) | [findings](api/medium/findings.md) | [findings](api/high/findings.md) | [findings](api/impossible/findings.md) |
| Broken Access Control | Not included in primary exposed-lab assessment | No report in `engagements/dvwa` | n/a | n/a | n/a | n/a |

## Traversal notes

- The `Module report` column is the best starting point for each lab.
- Each security-level column links to that level's `findings.md`.
- Where a standalone per-level report exists, the table includes both `findings` and `report` in the same cell.
- Older canonical reports are preserved in place and linked through the normalized `report-all-levels.md` landing pages.
- The combined XSS narrative still exists at [report-all-xss-labs-all-levels.md](report-all-xss-labs-all-levels.md), while each XSS lab folder also has its own `report-all-levels.md` landing page.
- Insecure CAPTCHA was intentionally tested against `[REDACTED_LOCAL_DVWA_URL]` instead of `http://[REDACTED_INTERNAL_IP]/dvwa/` per owner instruction.
- Broken Access Control was intentionally excluded from the primary exposed-lab assessment because its menu entry is commented out in `D:\xampp\htdocs\dvwa\dvwa\includes\dvwaPage.inc.php`.
