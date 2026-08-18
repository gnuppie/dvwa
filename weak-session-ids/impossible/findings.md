# Findings Log — DVWA Weak Session IDs, Security: Impossible

## F-001 — Random session IDs with Secure and HttpOnly resisted prediction in testing
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/weak_id/
- Timestamp: 2026-08-18T13:29:20Z
- Description: IMPOSSIBLE emitted 40-hex-character random values with `Secure` and `HttpOnly` flags. No deterministic pattern was observed across repeated requests.
- Evidence:
  - Command: POST `/dvwa/vulnerabilities/weak_id/?proof=weakid-impossible-20260818-1`

HTTP Request
```http
POST /dvwa/vulnerabilities/weak_id/?proof=weakid-impossible-20260818-1 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: dvwaSession=1787059720; PHPSESSID=pmedtce7ingka0j3bgvbesgr3j; security=impossible
Content-Length: 0
```

HTTP Response
```http
HTTP/1.1 200 OK
Set-Cookie: dvwaSession=c7362805bae4715c6988dfb6a37a1b9eb0e6d25b; path=/vulnerabilities/weak_id/; domain=[REDACTED_INTERNAL_IP]; secure; HttpOnly
```
- Supporting values observed: `c7362805...`, `bd3d7797...`, `496ae223...`
- Impact: The tested prediction attack path was blocked.
- Remediation: n/a
- Relevant code:
```php
$cookie_value = bin2hex(random_bytes(20));
setcookie("dvwaSession", $cookie_value, time()+3600, "/vulnerabilities/weak_id/", $_SERVER['HTTP_HOST'], true, true);
```
- Why it is not vulnerable: the identifier is generated from cryptographically random bytes and protected with cookie flags.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\weak_id\source\impossible.php`
