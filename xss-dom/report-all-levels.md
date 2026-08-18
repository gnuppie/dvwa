# Penetration Test Report — DVWA XSS (DOM), All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/xss-dom/

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application) on the owner's Windows host
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/xss_d/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-authorized DVWA lab assessment

## 2. Summary

DOM XSS was re-verified across all four security levels.

Result by level:
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: blocked

Plain-English summary:
- low, medium, and high allowed attacker-controlled URL data to reach a dangerous DOM sink and execute browser code
- impossible removed the unsafe client-side behavior that made the fragment/query payloads executable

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
