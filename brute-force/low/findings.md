# Findings Log — DVWA Brute Force, Security: Low

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Brute Force
- Security level: low
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Login endpoint permits unrestricted password guessing
- Phase: exploitation
- Status: confirmed
- Severity: high
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/brute/
- Timestamp: 2026-08-18T13:13:57Z
- Description: LOW accepts credential guesses over a GET request with no anti-automation controls, no CSRF token, and no lockout. A direct request with `admin/password` succeeded immediately.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login&proof=brute-low-20260818-password`
  - Output: successful authenticated page content with `Welcome to the password protected area admin`
  - Screenshot: ![Brute force low success](evidence/brute-success-low.png)
  - Request/Response:

HTTP Request
```http
GET /dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login&proof=brute-low-20260818-password HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=lpcjrif11jihf5fi0sp3c8caon; security=low
Connection: keep-alive
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<p>Welcome to the password protected area admin</p>
<img src="/dvwa/hackable/users/admin.jpg" />
```
- Why this exchange proves the finding: the server accepted a single direct password guess with no friction or stateful protection.
- Impact: Attackers can brute-force credentials at full speed.
- Remediation: Require POST, implement rate limiting and lockout, and monitor repeated login attempts.
- Vulnerable code:

```php
if( isset( $_GET[ 'Login' ] ) ) {
    $user = $_GET[ 'username' ];
    $pass = md5( $_GET[ 'password' ] );
    $query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
```
- Why it is vulnerable: the endpoint is stateless and lacks any anti-bruteforce control.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\brute\source\low.php`
