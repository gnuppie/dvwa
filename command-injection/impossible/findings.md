# Findings Log — DVWA Command Injection, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/exec/
- Scope: owner-authorized lab engagement (owner's own environment)
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — MCP/Burp pre-flight validated for the command-injection engagement
- Phase: scope-and-authorization / recon
- Status: confirmed
- Severity: info
- Target/endpoint: Kali MCP server, Burp MCP, Burp proxy listener
- Timestamp: 2026-08-18T08:03:08Z
- Description: Pre-flight completed before touching the DVWA command-injection target. Kali API server is healthy, Burp MCP is reachable, and a canary request sent from Kali through the Burp proxy reached Burp proxy history successfully. Kali health still reports dirb/gobuster/nikto/nmap unavailable, but curl-based web testing remains available for this engagement.
- Evidence:
  - Command: mcp__kali__server_health
  - Output: status=healthy; all_essential_tools_available=false; tools_status dirb=false gobuster=false nikto=false nmap=false
  - Command: mcp__burp__get_proxy_http_history(count=1, offset=0)
  - Output: successful response from proxy history API (Burp MCP reachable)
  - Command: mcp__kali__execute_command: curl -m 12 -s -x http://[REDACTED_INTERNAL_IP]:8080 -o /dev/null -w 'diag-canary-cmdi-lowmed:%{http_code}' http://example.com/diag-canary-cmdi-lowmed
  - Output: diag-canary-cmdi-lowmed:404
  - Command: mcp__burp__get_proxy_http_history_regex(count=5, offset=0, regex=diag-canary-cmdi-lowmed)
  - Output: request GET /diag-canary-cmdi-lowmed HTTP/1.1 present in Burp history with HTTP/1.1 404 Not Found response
- Impact: establishes trustworthy logging and proxy visibility for the engagement.
- Remediation: n/a

## F-002 — Impossible level correctly rejects command-injection payloads with strict input validation
- Phase: vuln-analysis / exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: POST http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/exec/ (param `ip`)
- Timestamp: 2026-08-18T08:19:55Z
- Description: At security level IMPOSSIBLE the application checks the anti-CSRF
  token and validates that the `ip` input is exactly four numeric octets before it
  reaches `shell_exec()`. The high-level bypass payload `127.0.0.1|whoami` was
  submitted with a valid session and valid CSRF token. Instead of executing a shell
  command, the page returned `ERROR: You have entered an invalid IP.` This confirms
  that the implemented defense prevents the command-injection vector tested in the
  lower levels.
- Evidence:
  - HTTP Request:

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

  - HTTP Response:

    ```http
    HTTP/1.1 200 OK
    Date: Tue, 18 Aug 2026 08:19:55 GMT
    Server: Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12
    X-Powered-By: PHP/8.2.12
    Content-Type: text/html;charset=utf-8

    ...
    <pre>ERROR: You have entered an invalid IP.</pre>
    ```

  - Command (proof extraction): `mcp__kali__execute_command` with proxied curl to
    `/dvwa/vulnerabilities/exec/` using payload `127.0.0.1|whoami` and a valid
    anti-CSRF token
  - Output: `HTTP/1.1 200 OK` and response line `<pre>ERROR: You have entered an invalid IP.</pre>`
  - Screenshots:

    ![Impossible command injection payload in the IP field](evidence/2026-08-18_F-002_payload_form.png)

    ![Impossible validation result rejecting the payload](evidence/2026-08-18_F-002_result.png)
- Reproduction (step-by-step):
  1. Log in to DVWA as `admin/password`.
  2. Set the security level to `impossible`.
  3. Open Vulnerability: Command Injection.
  4. In the IP field enter the exact payload: `127.0.0.1|whoami`
  5. Submit the form with the valid CSRF token provided by the page.
  6. Observe that the page returns `ERROR: You have entered an invalid IP.`
  7. Observe that no injected command output appears, confirming the tested attack
     path is blocked.
- Relevant code (defensive path):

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
- Why it is not vulnerable: the application does not allow attacker-controlled
  shell metacharacters to reach the execution sink. The input must parse into four
  numeric octets, so the pipe character and appended command fail validation before
  any shell execution occurs. The anti-CSRF check also ensures the request came
  through a valid application flow.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\exec\source\impossible.php` (lines 3-39)
- Impact: the tested command-injection vector is blocked at this level.
- Remediation: preserve this validation approach and keep shell-based helpers under
  review. A stronger long-term design is to avoid shell invocation entirely even
  after validation.
