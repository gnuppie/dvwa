# Findings Log — DVWA Reflected Cross Site Scripting (XSS), Security: Medium

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_r/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Reflected Cross Site Scripting (XSS)
- DVWA page id: xss_r
- Security level: medium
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

## F-002 — Reflected XSS bypasses lowercase-only `<script>` stripping in `name`
- Phase: vuln-analysis / exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_r/
- Timestamp: 2026-08-18T09:29:31Z
- Description: At security level MEDIUM the application only strips the exact lowercase string `<script>` and still reflects other attacker-supplied HTML. The exact `<img ... onerror=...>` payload was returned unencoded and executed in the browser, producing the `RXSS` proof marker.
- Evidence:
  - Command: proxied DVWA request/response recorded in [evidence/http-proof.txt](evidence/http-proof.txt)
  - Output: Browser evidence: `document.querySelector("#xssproof").textContent` returned `RXSS`.
  - Screenshots:

    ![F-002 payload state](evidence/2026-08-18_F-002_payload_form.png)

    ![F-002 result state](evidence/2026-08-18_F-002_result.png)
- Reproduction (step-by-step):
  1. Log in to DVWA as `admin/password`.
  2. Set the security level to `medium`.
  3. Open Reflected Cross Site Scripting (XSS).
  4. Use the exact payload/input below.
  5. Submit the request or load the exact browser URL.
  6. Observe the proving behavior described below.
- Exact successful payload/input:

  ```text
  <img src=x onerror="document.body.insertAdjacentHTML('beforeend','<div id=xssproof>RXSS</div>')">
  ```

HTTP Request
```http
GET /dvwa/vulnerabilities/xss_r/?name=%3Cimg%20src%3Dx%20onerror%3D%22document.body.insertAdjacentHTML%28%27beforeend%27%2C%27%3Cdiv%20id%3Dxssproof%3ERXSS%3C%2Fdiv%3E%27%29%22%3E&Submit=Submit HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: [authenticated DVWA session; security=medium]
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...

<pre>Hello <img src=x onerror="document.body.insertAdjacentHTML('beforeend','<div id=xssproof>RXSS</div>')"></pre>
```

- Why this evidence proves the finding: Browser evidence: `document.querySelector("#xssproof").textContent` returned `RXSS`.
- Vulnerable code:

```php
header ("X-XSS-Protection: 0");
if( array_key_exists( "name", $_GET ) && $_GET[ "name" ] != NULL ) {
    $name = str_replace( '<script>', '', $_GET[ "name" ] );
    $html .= "<pre>Hello {$name}</pre>";
}
```
- Why it is vulnerable: The filter only removes one exact tag pattern and does not perform context-appropriate output encoding. Non-script HTML such as an image with an event handler survives and executes.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\xss_r\source\medium.php`
- Impact: Arbitrary JavaScript execution in the application origin. An attacker can modify page content, run same-origin requests, and abuse any non-HttpOnly client-side state available to the victim session.
- Remediation: Perform context-appropriate output encoding on every untrusted value before it reaches the browser; avoid blacklist-based filtering; validate inputs only as a secondary control; and keep dangerous inline script/event-handler sinks out of templates.
