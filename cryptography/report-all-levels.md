# Penetration Test Report — DVWA Cryptography, All Security Levels

## 1. Target & scope
- Target: owner-authorized DVWA on local XAMPP
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: /dvwa/vulnerabilities/cryptography/
- Levels: low, medium, high, impossible

## 2. Summary
LOW exposed a static-key XOR scheme that revealed the password directly. MEDIUM allowed ECB block splicing to forge an admin token. HIGH allowed CBC token malleability via IV manipulation to impersonate the admin user Geoffery. IMPOSSIBLE resisted the tampering test with AES-256-GCM.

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
