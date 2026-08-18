# Penetration Test Report — DVWA Weak Session IDs, All Security Levels

## 1. Target & scope
- Target: owner-authorized DVWA on local XAMPP
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: /dvwa/vulnerabilities/weak_id/
- Levels: low, medium, high, impossible

## 2. Summary
LOW, MEDIUM, and HIGH generated predictable session cookies through a counter, timestamp, and md5(counter) respectively. IMPOSSIBLE switched to cryptographically random identifiers with Secure and HttpOnly flags.

## 3. Vulnerabilities found
- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 4. Outcome
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: blocked
