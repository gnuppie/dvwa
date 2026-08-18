# Findings Log — DVWA Client Side JavaScript, Security: Medium

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Client Side JavaScript
- Security level: medium
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Minified client-side token logic is reversible and bypassable
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/javascript/
- Timestamp: 2026-08-18T11:06:45Z
- Description: MEDIUM moves the token logic into a minified external JavaScript file, but the server still trusts a client-computable value. Reversing the logic shows the accepted token is the reverse of `XXsuccessXX`, namely `XXsseccusXX`, which the server accepted directly.
- Evidence:
  - Command: admin authenticated through Kali curl via Burp, security set to medium, then POST `/dvwa/vulnerabilities/javascript/?proof=jsmed20260818` with `phrase=success&token=XXsseccusXX`
  - Output: response body contained `Well done!`
  - Request/Response:

```http
POST /dvwa/vulnerabilities/javascript/?proof=jsmed20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=04veqvnugb0huj2c2gp2d0ddla; security=medium
Content-Type: application/x-www-form-urlencoded

phrase=success&token=XXsseccusXX
```

```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<p style='color:red'>Well done!</p>
```
- Impact: Obfuscation/minification does not prevent attackers from deriving and replaying trusted client-side tokens.
- Remediation: Move trust decisions server-side and treat client-side JavaScript purely as presentation or convenience logic.
- Vulnerable code:

```php
// vulnerabilities/javascript/index.php
if ($phrase == "success") {
    if ($token == strrev("XXsuccessXX")) {
        $message = "<p style='color:red'>Well done!</p>";
    }
}
```
```javascript
// vulnerabilities/javascript/source/medium.js
function do_something(e){for(var t="",n=e.length-1;n>=0;n--)t+=e[n];return t}
setTimeout(function(){do_elsesomething("XX")},300);
function do_elsesomething(e){document.getElementById("token").value=do_something(e+document.getElementById("phrase").value+"XX")}
```
- Why it is vulnerable: The token is still generated entirely on the client and can be reconstructed from shipped JavaScript, regardless of minification.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\index.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\source\medium.js`
