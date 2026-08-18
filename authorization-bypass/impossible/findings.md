# Findings Log — DVWA Authorisation Bypass, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Authorisation Bypass
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Non-admin write attempt is denied at IMPOSSIBLE
- Phase: vulnerability-analysis
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/authbypass/change_user_details.php
- Timestamp: 2026-08-18T11:02:28Z
- Description: At IMPOSSIBLE the server-side write endpoint finally checks the current user role before applying the update. The same forged JSON request that succeeded at HIGH is rejected for `gordonb`.
- Evidence:
  - Command: gordonb authenticated through Kali curl via Burp, security set to impossible, then POST JSON to `/dvwa/vulnerabilities/authbypass/change_user_details.php?proof=abimp20260818`
  - Output: `{"result":"fail","error":"Access denied"}`
  - Request/Response:

```http
POST /dvwa/vulnerabilities/authbypass/change_user_details.php?proof=abimp20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=4lhps74rqimu5uug2gpmui3jfs; security=impossible
Content-Type: application/json
Content-Length: 47
Connection: keep-alive

{"id":1,"first_name":"NOPE","surname":"Denied"}
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8
...
{"result":"fail","error":"Access denied"}
```
- Impact: Positive control showing the broken-authorisation path is closed for the write endpoint.
- Remediation: n/a
- Relevant code (defensive path):

```php
if (dvwaSecurityLevelGet() == "impossible" && dvwaCurrentUser() != "admin") {
	print json_encode (array ("result" => "fail", "error" => "Access denied"));
	exit;
}
```
- Why it is not vulnerable: The endpoint now validates the caller's role before applying the update.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\authbypass\change_user_details.php`
