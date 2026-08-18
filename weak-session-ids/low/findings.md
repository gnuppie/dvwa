# Findings Log — DVWA Weak Session IDs, Security: Low

## F-001 — Sequential session cookie values are trivially predictable
- Phase: exploitation
- Status: confirmed
- Severity: high
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/weak_id/
- Timestamp: 2026-08-18T13:27:49Z
- Description: LOW increments `dvwaSession` as a simple counter. Three consecutive POSTs produced cookie values `1`, `2`, and `3`, proving complete predictability.
- Evidence:
  - Command: POST `/dvwa/vulnerabilities/weak_id/?proof=weakid-low-20260818-1`

HTTP Request
```http
POST /dvwa/vulnerabilities/weak_id/?proof=weakid-low-20260818-1 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: PHPSESSID=oa1l71sd3m3ie0a9rp3c2lpihq; security=low
Content-Length: 0
```

HTTP Response
```http
HTTP/1.1 200 OK
Set-Cookie: dvwaSession=1
```
- Supporting sequence observed: `1`, `2`, `3`
- Impact: An attacker can infer or brute-force neighboring session IDs cheaply.
- Remediation: Use cryptographically random session identifiers.
- Vulnerable code:
```php
if (!isset ($_SESSION['last_session_id'])) {
    $_SESSION['last_session_id'] = 0;
}
$_SESSION['last_session_id']++;
$cookie_value = $_SESSION['last_session_id'];
setcookie("dvwaSession", $cookie_value);
```
- Why it is vulnerable: the cookie is a deterministic incrementing counter.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\weak_id\source\low.php`
