# Penetration Test Report — DVWA SQL Injection (Blind), All Security Levels

Date range: 2026-08-16 to 2026-08-17
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/sqli-blind/

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application) on the owner's Windows host
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/sqli_blind/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-authorized DVWA lab assessment

## 2. Summary

This normalized landing page exists so the `sqli-blind` folder matches the newer `report-all-levels.md` naming convention used elsewhere in `engagements/dvwa`.

Result by level:
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: blocked

## 3. Canonical report

- [report-all-difficulties.md](report-all-difficulties.md)

## 4. Findings by level

- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 5. Notes

- This file is a traversal-friendly alias page.
- The full narrative, screenshots, HTTP transcripts, and dump references remain in [report-all-difficulties.md](report-all-difficulties.md).
