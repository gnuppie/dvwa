# Penetration Test Report — DVWA File Inclusion, All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/file-inclusion/

## 1. Target & scope
- Target: DVWA on the owner-authorized local XAMPP deployment
- Base URL or endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/fi/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-directed testing against the owner’s DVWA lab
- Traffic routing: all HTTP requests sent through the Burp proxy from Kali (`http://[REDACTED_INTERNAL_IP]:8080`)
- Evidence method: browser screenshots, verbatim HTTP Request/Response snippets, and live source-code excerpts

## 2. Summary
LOW, MEDIUM, and HIGH all allowed attacker-controlled file inclusion paths to reach the hidden `hackable/flags/fi.php` file. The exact bypass changed by level, but the root flaw remained user-controlled input reaching `include()`. IMPOSSIBLE switched to an exact allowlist and blocked the attack.

Result by level or outcome:
- low: vulnerable
- medium: vulnerable
- high: vulnerable
- impossible: blocked

Overall severity / risk:
- Overall: high

## 3. Step-by-step narrative
1. Read the live file-inclusion sources for all four levels.
2. Tested the hidden quote file objective described in the help page.
3. Confirmed direct traversal at low.
4. Confirmed filter bypass at medium.
5. Confirmed `file://` wrapper inclusion at high.
6. Confirmed exact allowlist rejection at impossible.

## 4. Cross-level comparison
| Level | Input location | Real weakness | Result |
|---|---|---|---|
| low | `page` GET param | direct include | success |
| medium | `page` GET param | blacklist filter bypass | success |
| high | `page` GET param | wildcard/prefix allowlist | success |
| impossible | `page` GET param | exact allowlist | blocked |

## 5. Vulnerabilities found
- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 6. Objective / outcome
- Objective: read the hidden quote file through file inclusion only.
- Outcome: successful at low, medium, and high; blocked at impossible.

## 7. Remediation
- Never include files directly from user input.
- Use exact server-side allowlists of canonical filenames.
- Reject wrappers and normalize paths before validation.

## 8. Evidence index
- [low/findings.md](low/findings.md)
- [low/evidence/fi-low-result.png](low/evidence/fi-low-result.png)
- [high/findings.md](high/findings.md)
- [high/evidence/fi-high-result.png](high/evidence/fi-high-result.png)
- [impossible/findings.md](impossible/findings.md)
- [impossible/evidence/fi-impossible-blocked.png](impossible/evidence/fi-impossible-blocked.png)

## 9. Conclusion
The file-inclusion lab shows three different failure patterns that all lead to the same result: attacker-controlled input reaches PHP file inclusion. Exact allowlisting at impossible is the first level that cleanly closes the tested path.
