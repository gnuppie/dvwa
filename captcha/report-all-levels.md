# Penetration Test Report — DVWA Insecure CAPTCHA, All Security Levels

## 1. Target & scope
- Target: owner-authorized DVWA on local XAMPP
- Base URL: [REDACTED_LOCAL_DVWA_URL]
- Module: /dvwa/vulnerabilities/captcha/
- Levels: low, medium, high, impossible
- Note: per owner instruction, this lab was tested against localhost rather than [REDACTED_INTERNAL_IP]

## 2. Summary
LOW, MEDIUM, and HIGH all allowed password changes without solving the CAPTCHA. LOW trusted a direct step jump, MEDIUM trusted a client-side `passed_captcha` flag, and HIGH contained a hidden development bypass keyed off a magic CAPTCHA value and User-Agent. IMPOSSIBLE blocked the bypass attempt.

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

## 5. Post-test note
- The lab password was restored to `password` after testing to avoid leaving the DVWA environment altered.
