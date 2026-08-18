# Findings Log — DVWA Weak Session IDs, Security: Medium

## F-001 — Timestamp-based session cookies are predictable
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/weak_id/
- Timestamp: 2026-08-18T13:28:19Z
- Description: MEDIUM uses `time()` directly as the session cookie value. Three observed cookies were `1787059700`, `1787059710`, and `1787059720`, matching predictable wall-clock progression.
- Evidence:
  - Command: POST `/dvwa/vulnerabilities/weak_id/?proof=weakid-medium-20260818-1`

HTTP Request
```http
POST /dvwa/vulnerabilities/weak_id/?proof=weakid-medium-20260818-1 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: dvwaSession=3; PHPSESSID=oa1l71sd3m3ie0a9rp3c2lpihq; security=medium
Content-Length: 0
```

HTTP Response
```http
HTTP/1.1 200 OK
Set-Cookie: dvwaSession=1787059700
```
- Supporting sequence observed: `1787059700`, `1787059710`, `1787059720`
- Impact: Attackers who can estimate server time can predict valid session identifiers.
- Remediation: Use CSPRNG-backed session IDs, not timestamps.
- Vulnerable code:
```php
$cookie_value = time();
setcookie("dvwaSession", $cookie_value);
```
- Why it is vulnerable: timestamps are guessable and low entropy.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\weak_id\source\medium.php`
