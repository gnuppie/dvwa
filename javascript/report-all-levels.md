# Penetration Test Report — DVWA JavaScript Attacks, All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/javascript/

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application) on the owner-authorized local XAMPP deployment
- Base URL or endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/
- Module tested: /dvwa/vulnerabilities/javascript/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-directed testing against the owner’s DVWA lab
- Traffic routing: all HTTP requests sent through the Burp proxy from Kali (`http://[REDACTED_INTERNAL_IP]:8080`)
- Evidence method: verbatim HTTP Request/Response snippets and live source-code excerpts from the DVWA tree

## 2. Summary

The JavaScript Attacks module remained bypassable at low, medium, and high because the server trusted values that were entirely derivable from client-side code shipped to the user. Each harder level only changed presentation — inline code, minified code, then obfuscated code — without moving trust to the server. The impossible level correctly states that there is no secure client-side-only version of the challenge.

Result by level or outcome:
- Low: vulnerable — MD5 token derived and replayed
- Medium: vulnerable — minified reverse-string token derived and replayed
- High: vulnerable — obfuscated SHA-256 token derived and replayed
- Impossible: not a live challenge — module explicitly acknowledges the trust model is unsound

Plain-English summary:
- Hiding logic in JavaScript does not secure it.
- Minification and obfuscation increase analyst effort but do not create a security boundary.

Overall conclusion:
- All vulnerable levels fail because the server validates secrets the client can calculate.
- Impossible is the only honest implementation because it removes the false promise.

Overall severity / risk:
- Overall: medium

## 3. Methodology

This engagement followed a standard sequence:
1. Confirm authorization and scope
2. Run pre-flight checks
3. Authenticate and set the relevant security level
4. Review the live source code for the exact path under test
5. Exercise normal input behavior
6. Submit exact payloads through the real application flow
7. Capture proof as:
   - verbatim HTTP Request/Response snippets
   - source-code excerpts from the live DVWA files
8. Write findings immediately into findings.md and the report

Shared workflow / setup details:
- Logged in as `admin / password`.
- Switched levels through `security.php`.
- Derived the accepted tokens from the actual JavaScript and server-side validation logic, then replayed them through the real form endpoint.

Representative command pattern:

```bash
curl -sS -x http://[REDACTED_INTERNAL_IP]:8080 -b dvwa.jar -X POST "http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/javascript/" --data-urlencode 'phrase=success' --data-urlencode 'token=<derived-token>'
```

## 4. Cross-level comparison

| Level | Input location | Real weakness | Result |
|---|---|---|---|
| low | form POST | token fully derivable from inline JS | bypass works |
| medium | form POST | token derivable from minified JS | bypass works |
| high | form POST | token derivable from obfuscated JS and server logic | bypass works |
| impossible | page body only | no server trust decision offered | no bypass target |

## 5. Detailed findings by difficulty

### 5.1 LOW — Inline JavaScript token is reproducible
HTTP Request
```http
POST /dvwa/vulnerabilities/javascript/?proof=jslow20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=04veqvnugb0huj2c2gp2d0ddla; security=low
Content-Type: application/x-www-form-urlencoded

phrase=success&token=38581812b435834ebf84ebcc2c6424d6
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<p style='color:red'>Well done!</p>
```

Why this exchange proves the finding:
- The derived token was accepted directly and the server returned the success banner.

Vulnerable code
```php
if ($token == md5(str_rot13("success"))) {
    $message = "<p style='color:red'>Well done!</p>";
}
```
```php
document.getElementById("token").value = md5(rot13(phrase));
```

Why it is vulnerable:
- The server trusts a value the client can compute from shipped code.

File/path reference
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\index.php`
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\source\low.php`

Impact
- Any user can forge the accepted token without following the intended browser workflow.

### 5.2 MEDIUM — Minified logic is still reversible
HTTP Request
```http
POST /dvwa/vulnerabilities/javascript/?proof=jsmed20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=04veqvnugb0huj2c2gp2d0ddla; security=medium
Content-Type: application/x-www-form-urlencoded

phrase=success&token=XXsseccusXX
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<p style='color:red'>Well done!</p>
```

Why this exchange proves the finding:
- The reversed string token was accepted directly by the server.

Vulnerable code
```php
if ($token == strrev("XXsuccessXX")) {
    $message = "<p style='color:red'>Well done!</p>";
}
```
```javascript
function do_something(e){for(var t="",n=e.length-1;n>=0;n--)t+=e[n];return t}
function do_elsesomething(e){document.getElementById("token").value=do_something(e+document.getElementById("phrase").value+"XX")}
```

Why it is vulnerable:
- Minification changes readability, not the trust model.

File/path reference
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\index.php`
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\source\medium.js`

Impact
- Attackers can still derive and replay the trusted value.

### 5.3 HIGH — Obfuscation still leaves the server-accepted formula recoverable
HTTP Request
```http
POST /dvwa/vulnerabilities/javascript/?proof=jshigh20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=04veqvnugb0huj2c2gp2d0ddla; security=high
Content-Type: application/x-www-form-urlencoded

phrase=success&token=ec7ef8687050b6fe803867ea696734c67b541dfafb286a0b1239f42ac5b0aa84
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<p style='color:red'>Well done!</p>
```

Why this exchange proves the finding:
- The derived token matched the server’s acceptance logic and triggered the success response.

Vulnerable code
```php
if ($token == hash("sha256", hash("sha256", "XX" . strrev("success")) . "ZZ")) {
    $message = "<p style='color:red'>Well done!</p>";
}
```

Why it is vulnerable:
- Obfuscation increases effort but does not stop reverse engineering of a client-side trust decision.

File/path reference
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\index.php`
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\source\high.js`

Impact
- Determined attackers can still forge the accepted token.

### 5.4 IMPOSSIBLE — No secure client-side trust model is offered
HTTP Request
```http
GET /dvwa/vulnerabilities/javascript/?proof=jsimp20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=tgc7fnh5528av85rmmuo2bad35; security=impossible
Connection: keep-alive
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
You can never trust anything that comes from the user or prevent them from messing with it and so there is no impossible level.
```

Why this exchange proves the remediation:
- The page explicitly removes the challenge instead of pretending client-side trust can be hardened.

Relevant code (defensive path)
```php
if ( dvwaSecurityLevelGet() == "impossible" ) {
    ...
    You can never trust anything that comes from the user ... there is no impossible level.
}
```

Why it is not vulnerable:
- There is no client-trusted token to bypass.

File/path reference
- `D:\xampp\htdocs\dvwa\vulnerabilities\javascript\index.php`

Impact
- The vulnerable design is removed rather than cosmetically hidden.

## 6. Objective / outcome

- Objective: determine whether client-side-only protections can stop token forgery across levels.
- Outcome:
  - low bypassed
  - medium bypassed
  - high bypassed
  - impossible intentionally removes the invalid trust model

## 7. Remediation

### Priority 1 — move trust decisions to the server
Do not rely on browser-side token generation or hidden fields for security validation.

### Priority 2 — treat client JavaScript as untrusted by design
Assume users can inspect, modify, and replay any logic sent to them.

### Priority 3 — stop using obfuscation as a security control
Use obfuscation only for code distribution concerns, never as the primary protection for sensitive checks.

## 8. Evidence index

- [low/findings.md](low/findings.md)
- [medium/findings.md](medium/findings.md)
- [high/findings.md](high/findings.md)
- [impossible/findings.md](impossible/findings.md)

## 9. Conclusion

This module reinforces a core application-security principle: anything computed on the client can be studied and replayed by the attacker. Low, medium, and high differ only in how inconvenient the token derivation is, not in whether the trust boundary is real.
