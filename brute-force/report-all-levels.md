# Penetration Test Report — DVWA Brute Force, All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/brute-force/

## 1. Target & scope
- Target: DVWA on the owner-authorized local XAMPP deployment
- Base URL or endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/brute/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-directed testing against the owner’s DVWA lab
- Traffic routing: all HTTP requests sent through the Burp proxy from Kali (`http://[REDACTED_INTERNAL_IP]:8080`)
- Evidence method: browser screenshots, verbatim HTTP Request/Response snippets, and live source-code excerpts

## 2. Summary
LOW, MEDIUM, and HIGH all permitted direct credential guessing against the admin account. MEDIUM only added a fixed delay, and HIGH only added a CSRF token plus random sleep; neither stopped a token-aware brute-force workflow. IMPOSSIBLE enforced account lockout and blocked even the valid password after repeated failures.

Result by level or outcome:
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: blocked for the tested workflow

Overall severity / risk:
- Overall: high

## 3. Step-by-step narrative
1. Logged into DVWA and switched each security level through the real settings page.
2. Read the live brute-force source for all levels.
3. Sent direct credential guesses through the live login form route.
4. Confirmed low, medium, and high all accepted the valid admin password.
5. Confirmed impossible switched to a POST-based lockout design and blocked the account after repeated failures.

## 4. Cross-level comparison
| Level | Input location | Real weakness | Result |
|---|---|---|---|
| low | GET params | no bruteforce control | success |
| medium | GET params | fixed delay only | success |
| high | GET params + token | token is not a brute-force defense | success |
| impossible | POST + stateful lockout | real lockout after failures | blocked |

## 5. Vulnerabilities found
- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 6. Objective / outcome
- Objective: determine whether the admin password can be brute forced across all levels.
- Outcome: successful at low, medium, and high; blocked by lockout at impossible.

## 7. Remediation
- Add request throttling and account lockout.
- Use MFA for administrative accounts.
- Log and alert on repeated failures.
- Do not rely on CSRF tokens or fixed sleeps as brute-force protection.

## 8. Evidence index
- [low/findings.md](low/findings.md)
- [low/evidence/brute-success-low.png](low/evidence/brute-success-low.png)
- [high/findings.md](high/findings.md)
- [high/evidence/brute-success-high.png](high/evidence/brute-success-high.png)
- [impossible/findings.md](impossible/findings.md)
- [impossible/evidence/brute-locked-impossible.png](impossible/evidence/brute-locked-impossible.png)

## 9. Conclusion
The brute-force module demonstrates that delaying requests and adding CSRF tokens do not meaningfully mitigate password guessing. Only the impossible level introduced a real lockout control that blocked the tested attack path.
