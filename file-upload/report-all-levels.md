# Penetration Test Report — DVWA File Upload, All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/file-upload/

## 1. Target & scope
- Target: DVWA on the owner-authorized local XAMPP deployment
- Base URL or endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/upload/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-directed testing against the owner’s DVWA lab
- Traffic routing: all HTTP requests sent through the Burp proxy from Kali (`http://[REDACTED_INTERNAL_IP]:8080`)
- Evidence method: browser screenshots, verbatim HTTP Request/Response snippets, and live source-code excerpts

## 2. Summary
LOW, MEDIUM, and HIGH all led to server-side code execution. LOW accepted arbitrary PHP directly, MEDIUM trusted the client-declared MIME type, and HIGH could still be chained into execution by uploading an image polyglot and including it through the separate file-inclusion weakness. IMPOSSIBLE blocked the tested payload path by attempting to re-encode the image server-side.

Result by level or outcome:
- low: vulnerable
- medium: vulnerable
- high: vulnerable via FI chain
- impossible: blocked for the tested payload path

Overall severity / risk:
- Overall: critical

## 3. Step-by-step narrative
1. Read the live upload handlers for all four levels.
2. Built simple PHP payload files for low and medium.
3. Verified direct web execution after upload at low and medium.
4. Built an image polyglot for high and impossible.
5. Confirmed the high-level upload accepted the file and that the high-level file-inclusion weakness executed the appended PHP.
6. Confirmed the impossible-level payload did not reach an executable published state.

## 4. Cross-level comparison
| Level | Input location | Real weakness | Result |
|---|---|---|---|
| low | uploaded file | no validation | execution |
| medium | uploaded file + MIME header | trust in client-declared type | execution |
| high | uploaded image + FI chain | image validation without sanitization | execution via chain |
| impossible | uploaded image | re-encode defensive path | blocked |

## 5. Vulnerabilities found
- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 6. Objective / outcome
- Objective: achieve PHP execution through the file upload feature at each level.
- Outcome: successful at low, medium, and high; blocked for the tested path at impossible.

## 7. Remediation
- Store uploads outside executable web paths.
- Reject executable extensions.
- Validate content server-side and re-encode images before publication.
- Prevent later inclusion of attacker-controlled uploaded content.

## 8. Evidence index
- [low/findings.md](low/findings.md)
- [low/evidence/upload-low-exec.png](low/evidence/upload-low-exec.png)
- [medium/findings.md](medium/findings.md)
- [medium/evidence/upload-medium-exec.png](medium/evidence/upload-medium-exec.png)
- [high/findings.md](high/findings.md)
- [high/evidence/upload-high-fi-chain.png](high/evidence/upload-high-fi-chain.png)
- [impossible/findings.md](impossible/findings.md)
- [impossible/evidence/upload-impossible-form.png](impossible/evidence/upload-impossible-form.png)

## 9. Conclusion
The upload module demonstrates three realistic unrestricted-upload failure modes: no checks, client-controlled metadata trust, and chainable image polyglots. The impossible-level design is materially stronger because it re-encodes images before publication, though its error handling should still be hardened.
