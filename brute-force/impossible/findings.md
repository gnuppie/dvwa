# Findings Log — DVWA Brute Force, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Brute Force
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Account lockout blocks valid login after repeated failures
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/brute/
- Timestamp: 2026-08-18T13:10:51Z
- Description: IMPOSSIBLE tracks failed logins and locks the target account after multiple bad attempts. After several wrong passwords against `admin`, a subsequent request with the correct password still returned the lockout message instead of granting access.
- Evidence:
  - Command: after repeated bad POSTs, POST `/dvwa/vulnerabilities/brute/?proof=brute-imp-20260818-password` with valid `admin/password`
  - Output: `Username and/or password incorrect ... account has been locked ... please try again in 15 minutes`
  - Screenshot: ![Brute force impossible locked](evidence/brute-locked-impossible.png)
  - Request/Response:

HTTP Request
```http
POST /dvwa/vulnerabilities/brute/?proof=brute-imp-20260818-password HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=to9nr2v0i0tom3kuce11t3vf0t; security=impossible
Content-Type: application/x-www-form-urlencoded

username=admin&password=password&Login=Login&user_token=c1ae03461bd9b5ff289fbb210ea8e484
```

HTTP Response
```http
HTTP/1.1 200 OK
Set-Cookie: PHPSESSID=618t642nr9em0rqnunko259v6g; ... HttpOnly; SameSite=Strict
Content-Type: text/html;charset=utf-8
...
<pre><br />Username and/or password incorrect.<br /><br/>Alternative, the account has been locked because of too many failed logins.<br />If this is the case, <em>please try again in 15 minutes</em>.</pre>
```
- Why this exchange proves the remediation: a correct password did not bypass the lockout state once the threshold was reached.
- Impact: The tested brute-force workflow was blocked, though the defense may still permit denial-of-service against user accounts.
- Remediation: n/a for the lab objective; in production, pair lockout with anti-DoS and IP/device-based controls.
- Relevant code (defensive path):

```php
if( ( $data->rowCount() == 1 ) && ( $row[ 'failed_login' ] >= $total_failed_login ) )  {
    ...
    if( $timenow < $timeout ) {
        $account_locked = true;
    }
}
```
- Why it is not vulnerable: the route enforces a real lockout window based on failed-login state.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\brute\source\impossible.php`
