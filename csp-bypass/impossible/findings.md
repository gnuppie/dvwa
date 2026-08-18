# Findings Log — DVWA Content Security Policy (CSP) Bypass, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Content Security Policy (CSP) Bypass
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — JSONP endpoint hardcodes the callback and closes the prior bypass path
- Phase: vulnerability-analysis
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/csp/source/jsonp_impossible.php
- Timestamp: 2026-08-18T11:11:48Z
- Description: IMPOSSIBLE no longer honors a user-controlled callback parameter. Supplying `callback=ignored20260818` still returned the fixed `solveSum (...)` wrapper.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/csp/source/jsonp_impossible.php?callback=ignored20260818`
  - Output: response body `solveSum ({"answer":"15"})`
  - Request/Response:

```http
GET /dvwa/vulnerabilities/csp/source/jsonp_impossible.php?callback=ignored20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Connection: keep-alive
```

```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8

solveSum ({"answer":"15"})
```
- Impact: Positive control showing the attacker-controlled callback vector was removed.
- Remediation: n/a
- Relevant code (defensive path):

```php
$outp = array ("answer" => "15");
echo "solveSum (".json_encode($outp).")";
```
- Why it is not vulnerable: The response no longer reflects attacker input into executable script.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\csp\source\jsonp_impossible.php`
