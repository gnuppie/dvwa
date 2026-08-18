# Findings Log — DVWA Weak Session IDs, Security: High

## F-001 — MD5(counter) disguises but does not remove predictability
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/weak_id/
- Timestamp: 2026-08-18T13:28:50Z
- Description: HIGH hashes an incrementing counter with MD5. The observed sequence `c4ca4238a0b923820dcc509a6f75849b`, `c81e728d9d4c2f636f067f89cc14862c`, and `eccbc87e4b5ce2fe28308fd9f2a7baf3` corresponds to `md5(1)`, `md5(2)`, and `md5(3)`.
- Evidence:
  - Command: POST `/dvwa/vulnerabilities/weak_id/?proof=weakid-high-20260818-1`

HTTP Request
```http
POST /dvwa/vulnerabilities/weak_id/?proof=weakid-high-20260818-1 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: dvwaSession=1787059720; PHPSESSID=oa1l71sd3m3ie0a9rp3c2lpihq; security=high
Content-Length: 0
```

HTTP Response
```http
HTTP/1.1 200 OK
Set-Cookie: dvwaSession=c4ca4238a0b923820dcc509a6f75849b; path=/vulnerabilities/weak_id/; domain=[REDACTED_INTERNAL_IP]
```
- Supporting sequence observed: `md5(1)`, `md5(2)`, `md5(3)`
- Impact: A disguised but deterministic session scheme remains predictable.
- Remediation: Replace deterministic derivation with random session IDs and add Secure/HttpOnly where appropriate.
- Vulnerable code:
```php
if (!isset ($_SESSION['last_session_id_high'])) {
    $_SESSION['last_session_id_high'] = 0;
}
$_SESSION['last_session_id_high']++;
$cookie_value = md5($_SESSION['last_session_id_high']);
```
- Why it is vulnerable: hashing a counter does not add entropy.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\weak_id\source\high.php`
