# Penetration Test Report — DVWA SQL Injection, All Security Levels

## 1. Target & scope
- Target: owner-authorized DVWA on local XAMPP
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: /dvwa/vulnerabilities/sqli/
- Levels: low, medium, high, impossible

## 2. Summary
LOW, MEDIUM, and HIGH all allowed the users table to be dumped with a UNION payload that returned usernames and password hashes. IMPOSSIBLE blocked the same payload with numeric validation, CSRF tokening, and parameterized queries.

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
