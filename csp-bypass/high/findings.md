# Findings Log — DVWA Content Security Policy (CSP) Bypass, Security: High

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Content Security Policy (CSP) Bypass
- Security level: high
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — JSONP callback is attacker-controlled, defeating the self-only CSP
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/csp/source/jsonp.php
- Timestamp: 2026-08-18T11:11:48Z
- Description: HIGH locks the CSP to `'self'`, but the trusted same-origin JSONP endpoint reflects an arbitrary `callback` parameter. Requesting `callback=jsonpCb20260818` returned executable JavaScript using the attacker-supplied function name.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/csp/source/jsonp.php?callback=jsonpCb20260818`
  - Output: response body `jsonpCb20260818({"answer":"15"})`
  - Request/Response:

```http
GET /dvwa/vulnerabilities/csp/source/jsonp.php?callback=jsonpCb20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Connection: keep-alive
```

```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8

jsonpCb20260818({"answer":"15"})
```
- Impact: Because the page trusts same-origin scripts, an attacker who can influence the JSONP callback can execute arbitrary same-origin JavaScript despite the restrictive CSP.
- Remediation: Remove JSONP, return pure JSON only, and never reflect callback names into executable script responses.
- Vulnerable code:

```php
if (array_key_exists ("callback", $_GET)) {
	$callback = $_GET['callback'];
}
...
echo $callback . "(".json_encode($outp).")";
```
```javascript
function clickButton() {
    var s = document.createElement("script");
    s.src = "source/jsonp.php?callback=solveSum";
    document.body.appendChild(s);
}
```
- Why it is vulnerable: JSONP turns attacker-controlled data into script. Since the callback is reflected directly, the endpoint becomes a same-origin script gadget that bypasses the CSP design.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\csp\source\jsonp.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\csp\source\high.js`
