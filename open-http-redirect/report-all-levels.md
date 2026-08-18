# Penetration Test Report — DVWA Open HTTP Redirect, All Security Levels

## 1. Target & scope
- Target: owner-authorized DVWA on local XAMPP
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: /dvwa/vulnerabilities/open_redirect/
- Levels: low, medium, high, impossible

## 2. Summary
LOW, MEDIUM, and HIGH were all externally redirectable via progressively weaker validation logic. The live IMPOSSIBLE code also remains externally redirectable because its ID map still contains `99 -> https://digi.ninja`.

## 3. Vulnerabilities found
- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 4. Outcome
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: vulnerable in live code
