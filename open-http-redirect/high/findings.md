# Findings Log — DVWA Open HTTP Redirect, Security: High

## F-001 — Substring allow check is bypassable with external URL containing info.php
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/open_redirect/source/high.php
- Timestamp: 2026-08-18T13:29:40Z
- Description: HIGH checks only whether the redirect target contains `info.php`. An external URL such as `https://example.com/highredir20260818?ok=info.php` passed validation and redirected the browser off-site.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/open_redirect/source/high.php?redirect=https://example.com/highredir20260818?ok=info.php&proof=or-high-20260818`
  - Screenshot: ![Open redirect high landing](evidence/open-redirect-high-landing.png)

HTTP Request
```http
GET /dvwa/vulnerabilities/open_redirect/source/high.php?redirect=https://example.com/highredir20260818?ok=info.php&proof=or-high-20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
```

HTTP Response
```http
HTTP/1.1 302 Found
location: https://example.com/highredir20260818?ok=info.php
```
- Impact: Users can still be redirected to attacker-controlled destinations.
- Remediation: Match only exact internal route IDs or canonical local paths.
- Vulnerable code:
```php
if (strpos($_GET['redirect'], "info.php") !== false) {
    header ("location: " . $_GET['redirect']);
```
- Why it is vulnerable: substring checks do not prove the destination is local or safe.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\open_redirect\source\high.php`
