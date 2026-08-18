# Penetration Test Report — DVWA Command Injection, Security: Impossible

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/command-injection/impossible/

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application) on the owner's Windows host at http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: Vulnerability: Command Injection — /dvwa/vulnerabilities/exec/
- Security level: impossible
- Authorization: owner-authorized engagement against the owner's own lab.
- Constraints honored: all attack traffic executed from Kali through the Burp proxy at http://[REDACTED_INTERNAL_IP]:8080; screenshots captured under the approved browser-evidence exception.

## 2. Summary

At security level IMPOSSIBLE, the tested command-injection path was not exploitable. The exact payload that succeeded at higher levels, `127.0.0.1|whoami`, was rejected with `ERROR: You have entered an invalid IP.`

Plain-English takeaway:
- the application validates that the input is really an IP address
- it also checks a CSRF token before processing the request
- because the malicious characters never reach the shell command, the tested exploit path fails

Overall severity: INFO / defensive verification

## 3. Step-by-step narrative

### Phase 0 — Pre-flight
- Kali MCP health check: healthy
- Burp MCP reachable
- Burp proxy path verified with a canary request recorded in proxy history
- Note: Kali health still reported dirb/gobuster/nikto/nmap unavailable, but curl-based web testing was sufficient for this engagement

### Phase 1 — Authentication and setup
The tester authenticated to DVWA as `admin/password` through the Burp proxy, then set the DVWA security level to `impossible`.

### Phase 2 — Source review and expectation
The source code showed two important protections:
- anti-CSRF token validation
- strict input validation that only permits exactly four numeric octets before shell execution is reached

This meant the correct test was not to skip the token, but to send the same malicious payload through the legitimate application flow and confirm it was still rejected.

### Phase 3 — Validation test
The tester submitted the exact payload:

`127.0.0.1|whoami`

using a valid session and valid CSRF token.

The response returned:
- HTTP 200 OK
- the error message `ERROR: You have entered an invalid IP.`

No command output appeared. This confirms the tested injection vector is blocked at this level.

## 4. Exploitation evidence

Payload staged in the form:

![Impossible command injection payload in the IP field](evidence/2026-08-18_F-002_payload_form.png)

Rendered result rejecting the payload:

![Impossible validation result rejecting the payload](evidence/2026-08-18_F-002_result.png)

Verbatim proving exchange:

HTTP Request
```http
POST /dvwa/vulnerabilities/exec/ HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=[REDACTED]; security=impossible
Content-Length: 61

ip=127.0.0.1%7Cwhoami&Submit=Submit&user_token=[REDACTED]
```

HTTP Response
```http
HTTP/1.1 200 OK
Date: Tue, 18 Aug 2026 08:19:55 GMT
Server: Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12
X-Powered-By: PHP/8.2.12
Content-Type: text/html;charset=utf-8

...
<pre>ERROR: You have entered an invalid IP.</pre>
```

Why this proves the defense works:
- the request used the same malicious structure that succeeded at lower levels
- the request was sent through a valid authenticated flow with a real CSRF token
- the application rejected the value as invalid instead of executing `whoami`

## 5. Vulnerabilities found

### F-002 — Strict input validation prevents the tested command-injection path

Relevant code (defensive path):

```php
checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
$target = $_REQUEST[ 'ip' ];
$target = stripslashes( $target );
$octet = explode( ".", $target );
if( ( is_numeric( $octet[0] ) ) && ( is_numeric( $octet[1] ) ) &&
    ( is_numeric( $octet[2] ) ) && ( is_numeric( $octet[3] ) ) &&
    ( sizeof( $octet ) == 4 ) ) {
    $target = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];
    $cmd = shell_exec( 'ping  ' . $target );
    $html .= "<pre>{$cmd}</pre>";
}
else {
    $html .= '<pre>ERROR: You have entered an invalid IP.</pre>';
}
```

Why it is not vulnerable:
The application does not allow arbitrary shell syntax to reach the command-execution sink. The input must be split into exactly four parts, each part must be numeric, and invalid values are rejected before any shell command runs. The pipe character in `127.0.0.1|whoami` breaks that validation, so the payload never reaches execution.

File/path reference:
- `D:\xampp\htdocs\dvwa\vulnerabilities\exec\source\impossible.php`

Impact:
- the tested command-injection vector is blocked
- this level behaves as a useful secure reference implementation for the lower levels

## 6. Objective / outcome

Confirmed outcome:
- tested payload path blocked at security level impossible
- tested payload: `127.0.0.1|whoami`
- observed result: `ERROR: You have entered an invalid IP.`

## 7. Remediation guidance

The impossible implementation is much closer to the correct fix. To preserve and strengthen it:

1. Keep strict allowlist validation.
   - Accept only real IP address syntax when the field is supposed to hold an IP.
2. Keep CSRF protection enabled.
   - This is not the core command-injection fix, but it improves overall request integrity.
3. Prefer removing shell execution entirely where feasible.
   - Even validated shell calls deserve caution.
4. Reuse this pattern in the lower security-level source only as a learning comparison.
   - For a real application, the lower implementations should never exist.

## 8. Evidence index

- [findings.md](findings.md)
- [evidence/2026-08-18_F-002_payload_form.png](evidence/2026-08-18_F-002_payload_form.png)
- [evidence/2026-08-18_F-002_result.png](evidence/2026-08-18_F-002_result.png)

## 9. Conclusion

The impossible-level DVWA command-injection lab successfully resisted the tested payload. Unlike the lower levels, it validates the input as an actual IP address before the shell is reached, which prevented command execution in this test.