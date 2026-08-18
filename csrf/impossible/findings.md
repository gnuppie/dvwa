# Findings Log — DVWA Cross Site Request Forgery (CSRF), Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Cross Site Request Forgery (CSRF)
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Password change is blocked without the current password even with a valid token
- Phase: vulnerability-analysis
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/csrf/
- Timestamp: 2026-08-18T11:10:11Z
- Description: IMPOSSIBLE requires both a valid anti-CSRF token and the victim's current password. Using a valid token but the wrong current password caused the request to fail with `current password incorrect`.
- Evidence:
  - Command: admin authenticated through Kali curl via Burp, security set to impossible, token scraped from `/dvwa/vulnerabilities/csrf/`, then GET `/dvwa/vulnerabilities/csrf/?password_current=wrongpass&password_new=impcsrf18&password_conf=impcsrf18&Change=Change&user_token=350126903b8b346a05d99e478ac4f14f&proof=csrfimp220260818`
  - Output: response body contained `current password incorrect`
  - Request/Response:

```http
GET /dvwa/vulnerabilities/csrf/?password_current=wrongpass&password_new=impcsrf18&password_conf=impcsrf18&Change=Change&user_token=350126903b8b346a05d99e478ac4f14f&proof=csrfimp220260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=uomld8sgkj06r8sp5atfpqejkp; security=impossible
Connection: keep-alive
```

```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<pre>Passwords did not match or current password incorrect.</pre>
```
- Impact: Positive control showing the anti-CSRF and re-authentication requirements prevent the simple password-change attack.
- Remediation: n/a
- Relevant code (defensive path):

```php
checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
...
$data = $db->prepare( 'SELECT password FROM users WHERE user = (:user) AND password = (:password) LIMIT 1;' );
...
if( ( $pass_new == $pass_conf ) && ( $data->rowCount() == 1 ) ) {
    ...
} else {
    $html .= "<pre>Passwords did not match or current password incorrect.</pre>";
}
```
- Why it is not vulnerable: A forged request without the victim's current password cannot complete the password change, even with a valid CSRF token.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\csrf\source\impossible.php`
