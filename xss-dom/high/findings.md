# Findings Log — DVWA DOM Based Cross Site Scripting (XSS), Security: High

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: DOM Based Cross Site Scripting (XSS)
- DVWA page id: xss_d
- Security level: high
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

## F-002 — DOM XSS survives the server whitelist by moving the payload into the URL fragment
- Phase: vuln-analysis / exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/
- Timestamp: 2026-08-18T09:29:31Z
- Description: At security level HIGH the server whitelists `default` values, but the client-side code still reads from `document.location.href`, which includes the fragment. The exact browser URL kept `default=English` server-side while placing the script after `#`, and the page executed it client-side: the background turned red and `document.body.dataset.xss` became `high`.
- Evidence:
  - Command: proxied DVWA request/response recorded in [evidence/http-proof.txt](evidence/http-proof.txt)
  - Output: Browser evidence: `document.body.dataset.xss` returned `high` and the computed background color was `rgb(255, 0, 0)`.
  - Screenshots:

    ![F-002 payload state](evidence/2026-08-18_F-002_payload_form.png)

    ![F-002 result state](evidence/2026-08-18_F-002_result.png)
- Reproduction (step-by-step):
  1. Log in to DVWA as `admin/password`.
  2. Set the security level to `high`.
  3. Open DOM Based Cross Site Scripting (XSS).
  4. Use the exact payload/input below.
  5. Submit the request or load the exact browser URL.
  6. Observe the proving behavior described below.
- Exact successful payload/input:

  ```text
  http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/?default=English#<script>document.body.style.background='red';document.body.dataset.xss='high'</script>
  ```

Browser URL used
```text
http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/?default=English#<script>document.body.style.background='red';document.body.dataset.xss='high'</script>
```

HTTP Request
```http
GET /dvwa/vulnerabilities/xss_d/?default=English HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: [authenticated DVWA session; security=high]
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...

document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
```

- Why this evidence proves the finding: Browser evidence: `document.body.dataset.xss` returned `high` and the computed background color was `rgb(255, 0, 0)`.
- Vulnerable code:

```php
// xss_d/source/high.php
switch ($_GET["default"]) {
    case "French":
    case "English":
    case "German":
    case "Spanish":
        break;
    default:
        header ("location: ?default=English");
        exit;
}
```
```php
// xss_d/index.php
if (document.location.href.indexOf("default=") >= 0) {
    var lang = document.location.href.substring(document.location.href.indexOf("default=")+8);
    document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
}
```
- Why it is vulnerable: The whitelist only inspects what reaches the server. The fragment never travels in the HTTP request, but the client-side sink still consumes it from `location.href` and executes it after `decodeURI()`.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\xss_d\source\high.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\xss_d\index.php`
- Impact: Arbitrary JavaScript execution in the application origin. An attacker can modify page content, run same-origin requests, and abuse any non-HttpOnly client-side state available to the victim session.
- Remediation: Perform context-appropriate output encoding on every untrusted value before it reaches the browser; avoid blacklist-based filtering; validate inputs only as a secondary control; and keep dangerous inline script/event-handler sinks out of templates.
