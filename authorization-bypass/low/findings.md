# Findings Log — DVWA Authorisation Bypass, Security: Low

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: Authorisation Bypass
- Security level: low
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Non-admin user can browse directly to the admin-only page
- Phase: exploitation
- Status: confirmed
- Severity: medium
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/authbypass/
- Timestamp: 2026-08-18T11:02:28Z
- Description: At LOW security the application hides the menu item from non-admin users but does not enforce any server-side authorisation check on the page itself. A non-admin session for `gordonb` can request the admin-only page directly and receive the full user-manager interface.
- Evidence:
  - Command: gordonb authenticated through Kali curl via Burp, security set to low, then GET `/dvwa/vulnerabilities/authbypass/?proof=ablow20260818b`
  - Output: response title `Vulnerability: Authorisation Bypass :: Damn Vulnerable Web Application (DVWA)` and page body `Welcome to the user manager, please enjoy updating your user's details.`
  - Request/Response:

```http
GET /dvwa/vulnerabilities/authbypass/?proof=ablow20260818b HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=76rod03g2np7775vfeaivfrf1r; security=low
Connection: keep-alive
```

```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<title>Vulnerability: Authorisation Bypass :: Damn Vulnerable Web Application (DVWA)</title>
...
<p>This page should only be accessible by the admin user.</p>
...
<p>
		Welcome to the user manager, please enjoy updating your user's details.
	</p>
```
- Impact: Any authenticated low-privilege user can directly access the admin-only user-management interface.
- Remediation: Enforce server-side authorisation on every privileged route, not only in menu rendering or client-visible navigation.
- Vulnerable code:

```php
// vulnerabilities/authbypass/source/low.php
/*
Nothing to see here for this vulnerability, have a look
instead at the dvwaHtmlEcho function in:
* dvwa/includes/dvwaPage.inc.php
*/
```
```php
// dvwa/includes/dvwaPage.inc.php
if (dvwaCurrentUser() == "admin") {
    $menuBlocks['vulnerabilities'][] = array('id' => 'authbypass', 'name' => 'Authorisation Bypass', 'url' => 'vulnerabilities/authbypass/');
}
```
- Why it is vulnerable: The only effective restriction at LOW is that the menu link is hidden from non-admin users. The target page itself does not reject non-admin sessions, so direct browsing succeeds.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\authbypass\source\low.php`; `D:\xampp\htdocs\dvwa\dvwa\includes\dvwaPage.inc.php`
