# Findings Log — DVWA Brute Force, Security: High

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Brute Force
- Security level: high
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — CSRF token does not stop direct brute-force credential submission
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/brute/
- Timestamp: 2026-08-18T13:10:43Z
- Description: HIGH adds a CSRF token and random sleep, but once the current token is fetched from the page, direct credential attempts remain possible. A live request with `admin/password` and the valid token succeeded.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login&user_token=9f332400c0867997857b4cada0087d1b&proof=brute-high-20260818-password`
  - Output: successful authenticated page content with `Welcome to the password protected area admin`
  - Screenshot: ![Brute force high success](evidence/brute-success-high.png)
  - Request/Response:

HTTP Request
```http
GET /dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login&user_token=9f332400c0867997857b4cada0087d1b&proof=brute-high-20260818-password HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=e6fhpf550qt5829abtvk8hn077; security=high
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
- Why this exchange proves the finding: the tokenized request still performs a direct password guess successfully.
- Impact: Credential brute-force remains viable for any attacker able to automate token fetching.
- Remediation: Use rate limiting, account lockout, MFA, and detection controls; CSRF tokens are not a brute-force defense.
- Vulnerable code:

```php
checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
...
sleep( rand( 0, 3 ) );
```
- Why it is vulnerable: CSRF protection and random delay do not address repeated password guessing as an attack class.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\brute\source\high.php`
