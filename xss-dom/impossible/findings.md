# Findings Log — DVWA DOM Based Cross Site Scripting (XSS), Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: DOM Based Cross Site Scripting (XSS)
- DVWA page id: xss_d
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

## F-002 — DOM XSS blocked by disabling `decodeURI()` in the client-side sink
- Phase: vuln-analysis / exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/
- Timestamp: 2026-08-18T09:29:31Z
- Description: At security level IMPOSSIBLE the same fragment-based browser URL no longer executed. The fragment remained percent-encoded text in the selector, the page background stayed at the default grey, and `document.body.dataset.xss` remained unset.
- Evidence:
  - Command: proxied DVWA request/response recorded in [evidence/http-proof.txt](evidence/http-proof.txt)
  - Output: Browser evidence: `document.body.dataset.xss` returned null and `getComputedStyle(document.body).backgroundColor` stayed `rgb(231, 231, 231)`.
  - Screenshots:

    ![F-002 payload state](evidence/2026-08-18_F-002_payload_form.png)

    ![F-002 result state](evidence/2026-08-18_F-002_result.png)
- Reproduction (step-by-step):
  1. Log in to DVWA as `admin/password`.
  2. Set the security level to `impossible`.
  3. Open DOM Based Cross Site Scripting (XSS).
  4. Use the exact payload/input below.
  5. Submit the request or load the exact browser URL.
  6. Observe the proving behavior described below.
- Exact successful payload/input:

  ```text
  http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/?default=English#<script>document.body.style.background='red';document.body.dataset.xss='impossible'</script>
  ```

Browser URL used
```text
http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/xss_d/?default=English#<script>document.body.style.background='red';document.body.dataset.xss='impossible'</script>
```

HTTP Request
```http
GET /dvwa/vulnerabilities/xss_d/?default=English HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: [authenticated DVWA session; security=impossible]
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...

document.write("<option value='" + lang + "'>" + (lang) + "</option>");
```

- Why this evidence proves the finding: Browser evidence: `document.body.dataset.xss` returned null and `getComputedStyle(document.body).backgroundColor` stayed `rgb(231, 231, 231)`.
- Vulnerable code:

```php
// xss_d/source/impossible.php
# Don't need to do anything, protection handled on the client side
```
```php
// xss_d/index.php
$decodeURI = "decodeURI";
if ($vulnerabilityFile == "impossible.php") {
    $decodeURI = "";
}
...
document.write("<option value='" + lang + "'>" + (lang) + "</option>");
```
- Why it is not vulnerable: The dangerous automatic decode step is removed, so percent-encoded fragment content stays inert text instead of becoming active HTML/JavaScript.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\xss_d\source\impossible.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\xss_d\index.php`
- Impact: The tested payload did not execute. The page treated attacker input as text rather than executable markup.
- Remediation: Maintain this control set: output encoding, token checks where applicable, and for DOM sinks avoid decoding attacker-controlled URL content into HTML.
