# Penetration Test Report — DVWA XSS (Reflected), All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/xss-reflected/

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application) on the owner's Windows host
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/xss_r/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-authorized DVWA lab assessment

## 2. Summary

Reflected XSS was re-verified across all four security levels.

Result by level:
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: blocked

Plain-English summary:
- low, medium, and high reflected attacker-controlled browser input back into the page in executable form
- impossible encoded the same payloads so they rendered inertly instead of executing

## 3. Canonical combined XSS report

- [../report-all-xss-labs-all-levels.md](../report-all-xss-labs-all-levels.md)

## 4. Findings by level

- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 5. Notes

- This file normalizes the per-lab report naming for easier traversal.
- The combined XSS narrative covering DOM, reflected, and stored XSS remains in [../report-all-xss-labs-all-levels.md](../report-all-xss-labs-all-levels.md).
