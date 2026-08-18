# Findings Log — DVWA Open HTTP Redirect, Security: Impossible

## F-001 — Live impossible-level mapping still contains an external redirect target
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/open_redirect/source/impossible.php
- Timestamp: 2026-08-18T13:29:40Z
- Description: Although the help text describes an allowlisted-ID model, the live impossible-level code still maps `redirect=99` to `https://digi.ninja`. This is a controlled but external redirect and remains an open redirect in practice.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/open_redirect/source/impossible.php?redirect=99&proof=or-imp-20260818`

HTTP Request
```http
GET /dvwa/vulnerabilities/open_redirect/source/impossible.php?redirect=99&proof=or-imp-20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
```

HTTP Response
```http
HTTP/1.1 302 Found
location: https://digi.ninja
```
- Impact: Any reachable external mapping can still be used to bounce users to a third-party destination.
- Remediation: Remove external destinations from the allowlist and restrict IDs to internal paths only.
- Vulnerable code:
```php
case 99:
    $target = "https://digi.ninja";
    break;
```
- Why it is vulnerable: the supposed safe-ID scheme still contains an off-site destination.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\open_redirect\source\impossible.php`
