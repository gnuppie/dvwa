# Findings Log — DVWA Stored Cross Site Scripting (XSS), Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_s/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Stored Cross Site Scripting (XSS)
- DVWA page id: xss_s
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — MCP/Burp pre-flight validated for the XSS engagement
- Phase: scope-and-authorization / recon
- Status: confirmed
- Severity: info
- Target/endpoint: Kali MCP server, Burp MCP, Burp proxy listener, DVWA base URL
- Timestamp: 2026-08-18T09:29:31Z
- Description: Pre-flight completed before touching the DVWA XSS modules. Kali API server is reachable and healthy, although it reports all_essential_tools_available=false with dirb/gobuster/nikto/nmap unavailable. Burp MCP is reachable, a fresh canary sent from Kali through the Burp proxy landed in Burp proxy history, and DVWA responded through the proxy at the expected base URL.
- Evidence:
  - Command: mcp__kali__server_health
  - Output: status=healthy; message="Kali Linux Tools API Server is running"; all_essential_tools_available=false; tools_status dirb=false gobuster=false nikto=false nmap=false
  - Command: mcp__burp__get_proxy_http_history(count=1, offset=0)
  - Output: successful response from proxy history API (Burp MCP reachable)
  - Command: mcp__kali__execute_command: curl -m 12 -s -x http://[REDACTED_INTERNAL_IP]:8080 -o /dev/null -w '%{http_code}' http://example.com/diag-canary-20260818-xss
  - Output: 404
  - Command: mcp__burp__get_proxy_http_history_regex(count=5, offset=0, regex=diag-canary-20260818-xss)
  - Output: request GET /diag-canary-20260818-xss HTTP/1.1 present in Burp history with HTTP/1.1 404 Not Found response
  - Command: mcp__kali__execute_command: curl -m 12 -s -x http://[REDACTED_INTERNAL_IP]:8080 -i http://[REDACTED_INTERNAL_IP]/dvwa/login.php | head -40
  - Output: HTTP/1.1 200 OK from Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12; title Login :: Damn Vulnerable Web Application (DVWA)
- Impact: establishes auditable proxy coverage and confirms the target is reachable in the expected state before testing.
- Remediation: n/a

## F-002 — Stored XSS blocked by input/output encoding and CSRF token check
- Phase: vuln-analysis / exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_s/
- Timestamp: 2026-08-18T09:29:31Z
- Description: At security level IMPOSSIBLE the same name payload was stored and rendered as encoded text instead of active markup. Browser verification found no `#xssproof` element, confirming the guestbook render path stayed non-executable.
- Evidence:
  - Command: proxied DVWA request/response recorded in [evidence/http-proof.txt](evidence/http-proof.txt)
  - Output: Browser evidence: `document.querySelector("#xssproof")` returned null and the stored payload displayed encoded.
  - Screenshots:

    ![F-002 payload state](evidence/2026-08-18_F-002_payload_form.png)

    ![F-002 result state](evidence/2026-08-18_F-002_result.png)
- Reproduction (step-by-step):
  1. Log in to DVWA as `admin/password`.
  2. Set the security level to `impossible`.
  3. Open Stored Cross Site Scripting (XSS).
  4. Use the exact payload/input below.
  5. Submit the request or load the exact browser URL.
  6. Observe the proving behavior described below.
- Exact successful payload/input:

  ```text
  <img src=x onerror="document.body.insertAdjacentHTML('beforeend','<div id=xssproof>SXSS</div>')">
  ```

HTTP Request
```http
POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Content-Type: application/x-www-form-urlencoded
Cookie: [authenticated DVWA session; security=impossible]

txtName=<img src=x onerror="document.body.insertAdjacentHTML('beforeend','<div id=xssproof>SXSS</div>')">&mtxMessage=stored check&btnSign=Sign Guestbook&user_token=[dynamic-token]
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...

<div id="guestbook_comments">Name: &amp;lt;img src=x onerror=\&amp;quot;document.body.insertAdjacentHTML(...)</div>
```

- Why this evidence proves the finding: Browser evidence: `document.querySelector("#xssproof")` returned null and the stored payload displayed encoded.
- Vulnerable code:

```php
if( isset( $_POST[ "btnSign" ] ) ) {
    checkToken( $_REQUEST[ "user_token" ], $_SESSION[ "session_token" ], 'index.php' );
    $message = htmlspecialchars( mysqli_real_escape_string($GLOBALS["___mysqli_ston"], stripslashes( $message ) ) );
    $name = htmlspecialchars( mysqli_real_escape_string($GLOBALS["___mysqli_ston"], stripslashes( $name ) ) );
    $data = $db->prepare( 'INSERT INTO guestbook ( comment, name ) VALUES ( :message, :name );' );
    $data->execute();
}
...
if( dvwaSecurityLevelGet() == 'impossible' ) {
    $name    = htmlspecialchars( $row[0] );
    $comment = htmlspecialchars( $row[1] );
}
```
- Why it is not vulnerable: Both input handling and output rendering encode attacker-controlled HTML, so the browser receives text rather than executable markup. The CSRF token strengthens the form flow further.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\xss_s\source\impossible.php`; `D:\xampp\htdocs\dvwa\dvwa\includes\dvwaPage.inc.php` (guestbook renderer)
- Impact: The tested payload did not execute. The page treated attacker input as text rather than executable markup.
- Remediation: Maintain this control set: output encoding, token checks where applicable, and for DOM sinks avoid decoding attacker-controlled URL content into HTML.
