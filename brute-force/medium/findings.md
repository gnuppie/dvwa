# Findings Log — DVWA Brute Force, Security: Medium

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Brute Force
- Security level: medium
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Fixed delay slows brute force but does not prevent it
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/brute/
- Timestamp: 2026-08-18T13:13:57Z
- Description: MEDIUM adds a fixed 2-second sleep after failed logins, but the successful credential guess `admin/password` still works directly and there is no lockout or request-origin protection.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login&proof=brute-medium-20260818-password`
  - Output: successful authenticated page content with `Welcome to the password protected area admin`
  - Request/Response:

HTTP Request
```http
GET /dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login&proof=brute-medium-20260818-password HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=lpcjrif11jihf5fi0sp3c8caon; security=medium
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
- Why this exchange proves the finding: the credential guess still succeeds despite the only mitigation being a fixed sleep on failures.
- Impact: Brute-force attacks remain practical, just slower.
- Remediation: Add true rate limiting, lockout, and anomaly monitoring rather than fixed sleeps.
- Vulnerable code:

```php
else {
    sleep( 2 );
    $html .= "<pre><br />Username and/or password incorrect.</pre>";
}
```
- Why it is vulnerable: a constant delay affects speed but not attack feasibility.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\brute\source\medium.php`
