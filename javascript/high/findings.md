# Findings Log — DVWA Client Side JavaScript, Security: High

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Client Side JavaScript
- Security level: high
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Obfuscated JavaScript still leaks the server-accepted token formula
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/javascript/
- Timestamp: 2026-08-18T11:06:45Z
- Description: HIGH obfuscates the browser code, but the application still accepts a token derived from a deterministic client-side formula. Using the derived value `ec7ef8687050b6fe803867ea696734c67b541dfafb286a0b1239f42ac5b0aa84` for the phrase `success` bypassed the challenge and returned `Well done!`.
- Evidence:
  - Command: admin authenticated through Kali curl via Burp, security set to high, then POST `/dvwa/vulnerabilities/javascript/?proof=jshigh20260818` with `phrase=success&token=ec7ef8687050b6fe803867ea696734c67b541dfafb286a0b1239f42ac5b0aa84`
  - Output: response body contained `Well done!`
  - Request/Response:

```http
POST /dvwa/vulnerabilities/javascript/?proof=jshigh20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=04veqvnugb0huj2c2gp2d0ddla; security=high
Content-Type: application/x-www-form-urlencoded

phrase=success&token=ec7ef8687050b6fe803867ea696734c67b541dfafb286a0b1239f42ac5b0aa84
```

```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<p style='color:red'>Well done!</p>
```
- Impact: Heavy obfuscation slows analysis but does not create a real security boundary when the server still trusts client-computable tokens.
- Remediation: Eliminate client-side trust and enforce challenge logic on the server.
- Vulnerable code:

```php
// vulnerabilities/javascript/index.php
if ($phrase == "success") {
    if ($token == hash("sha256", hash("sha256", "XX" . strrev("success")) . "ZZ")) {
        $message = "<p style='color:red'>Well done!</p>";
    }
}
```
```php
// vulnerabilities/javascript/source/high.php
$page[ 'body' ] .= '<script src="' . DVWA_WEB_PAGE_TO_ROOT . 'vulnerabilities/javascript/source/high.js"></script>';
```
- Why it is vulnerable: Even though the browser-side implementation is obfuscated, the server still accepts a deterministic value that an attacker can recover and submit directly.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\index.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\source\high.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\source\high.js`
