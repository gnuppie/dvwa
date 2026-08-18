# DVWA Pentest Report — CSRF, CSP Bypass, JavaScript Attacks, Authorisation Bypass, API

## Target & scope
- Target: DVWA on the owner-authorized local XAMPP deployment at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope basis: explicit owner request to test DVWA CSRF, CSP Bypass, JavaScript Attacks, Authorisation Bypass, and API labs across all DVWA security levels.
- Traffic routing: all attack traffic was sent through the Burp proxy (`127.0.0.1:8080` from host tools where used, `[REDACTED_INTERNAL_IP]:8080` from Kali curl).
- Note on evidence completeness: this run collected verified HTTP proof and live source-code excerpts for the requested labs. Browser-rendered screenshot evidence was not fully collected in this pass.

## Summary
- Completed dynamic testing for:
  - CSRF: low, medium, high, impossible
  - CSP Bypass: low, medium, high, impossible
  - JavaScript Attacks: low, medium, high, impossible
  - Authorisation Bypass: low, medium, high, impossible
- API lab status:
  - Dynamic testing was blocked at all levels by a deployment issue: `D:\xampp\htdocs\dvwa\vulnerabilities\api\bootstrap.php` requires a missing `vendor/autoload.php`.
- Highest confirmed severity: High
- Most important confirmed findings:
  1. CSRF low: password change via bare GET
  2. Authorisation Bypass high: non-admin JSON write endpoint can modify admin data
  3. Multiple client-side trust failures in JavaScript Attacks
  4. Multiple CSP implementation weaknesses enabling bypass despite a policy being present

## Step-by-step narrative
1. Scope and pre-flight
   - Confirmed owner-authorized DVWA engagement.
   - Verified Burp MCP reachability and Kali-to-Burp proxying.
   - Kali health was reachable but reported missing optional heavy tools (`dirb`, `gobuster`, `nikto`, `nmap`). This did not block the web-lab workflow because the testing here used proxied `curl`, Burp history, and source review.

2. Reconnaissance and enumeration
   - Enumerated the DVWA modules under `D:\xampp\htdocs\dvwa\vulnerabilities` and confirmed the requested modules exist: `csrf`, `csp`, `javascript`, `authbypass`, `api`.
   - Read each module's help and source files to map intended attack surfaces and identify the exact security-level code paths.

3. Authorisation Bypass
   - Low: authenticated as `gordonb / abc123`, set security to low, and browsed directly to `/dvwa/vulnerabilities/authbypass/`. The full admin-only page rendered.
   - Medium: the HTML page was protected, but `/dvwa/vulnerabilities/authbypass/get_user_data.php` still returned all user rows to a non-admin.
   - High: the read endpoint was fixed, but `/dvwa/vulnerabilities/authbypass/change_user_details.php` still accepted a non-admin JSON POST and modified user 1. The test change was verified and then restored.
   - Impossible: the same forged write was denied.

4. JavaScript Attacks
   - Low: derived the accepted token `38581812b435834ebf84ebcc2c6424d6` from the shipped client logic and submitted it directly.
   - Medium: reversed the minified client logic and submitted `XXsseccusXX`.
   - High: derived the accepted SHA-256 token and submitted it directly.
   - Impossible: the module correctly states there is no secure impossible client-side level because user-controlled code cannot be trusted.

5. CSRF
   - Low: changed `gordonb`'s password with a plain GET request and verified the new password login.
   - Medium: repeated the attack by adding an in-scope `Referer` header; the password changed and the new password worked.
   - High: scraped a valid CSRF token from the authenticated page and used the JSON side-channel with `user-token:` header to change the password; the new password worked.
   - Impossible: with a valid token but the wrong current password, the password change failed.

6. CSP Bypass
   - Low: posted an allowed jsDelivr URL and confirmed the page emitted a trusted external `<script src=...>` under the CSP allowlist.
   - Medium: posted an inline script using the static nonce and confirmed the page reflected it verbatim with the matching CSP header.
   - High: requested the same-origin JSONP endpoint with an attacker-controlled callback and received executable JavaScript using the supplied callback name.
   - Impossible: the JSONP callback became fixed and no longer reflected attacker input.

7. API
   - Attempted dynamic API requests at low and impossible representative endpoints.
   - All API calls failed before route logic with a fatal bootstrap error because `vendor/autoload.php` is missing.
   - Result: API labs could not be dynamically validated in the live deployment.

## Vulnerabilities found

### Authorisation Bypass
- Low — direct browsing to admin-only page succeeds for non-admin users
  - Findings: `engagements/dvwa/authorization-bypass/low/findings.md`
- Medium — non-admin can read privileged user data via forgotten JSON endpoint
  - Findings: `engagements/dvwa/authorization-bypass/medium/findings.md`
- High — non-admin can still modify privileged user data through the write API
  - Findings: `engagements/dvwa/authorization-bypass/high/findings.md`
- Impossible — write endpoint correctly denies non-admin updates
  - Findings: `engagements/dvwa/authorization-bypass/impossible/findings.md`

### JavaScript Attacks
- Low — client-side MD5 token is reproducible and forgeable
  - Findings: `engagements/dvwa/javascript/low/findings.md`
- Medium — minified client-side token logic is reversible and forgeable
  - Findings: `engagements/dvwa/javascript/medium/findings.md`
- High — obfuscated client-side token logic is still recoverable and forgeable
  - Findings: `engagements/dvwa/javascript/high/findings.md`
- Impossible — no false promise of client-side trust remains
  - Findings: `engagements/dvwa/javascript/impossible/findings.md`

### CSRF
- Low — password changes via unauthenticated-in-origin GET parameters
  - Findings: `engagements/dvwa/csrf/low/findings.md`
- Medium — Referer-based CSRF defence is bypassable
  - Findings: `engagements/dvwa/csrf/medium/findings.md`
- High — tokenised JSON password change still works once a valid token is available
  - Findings: `engagements/dvwa/csrf/high/findings.md`
- Impossible — current-password requirement blocks the simple attack path
  - Findings: `engagements/dvwa/csrf/impossible/findings.md`

### CSP Bypass
- Low — attacker-hostable third-party script origins are trusted by CSP
  - Findings: `engagements/dvwa/csp-bypass/low/findings.md`
- Medium — static nonce enables inline script injection
  - Findings: `engagements/dvwa/csp-bypass/medium/findings.md`
- High — attacker-controlled JSONP callback bypasses the self-only CSP
  - Findings: `engagements/dvwa/csp-bypass/high/findings.md`
- Impossible — fixed JSONP callback closes the reflection path
  - Findings: `engagements/dvwa/csp-bypass/impossible/findings.md`

### API
- All levels — runtime blocker: missing Composer autoloader prevents live API testing
  - Findings:
    - `engagements/dvwa/api/low/findings.md`
    - `engagements/dvwa/api/medium/findings.md`
    - `engagements/dvwa/api/high/findings.md`
    - `engagements/dvwa/api/impossible/findings.md`

## Flag(s)
- No flags were part of this DVWA engagement.

## Remediation
1. CSRF
   - Require unpredictable per-request CSRF tokens for all state-changing actions.
   - Use POST for state changes only.
   - Require current-password re-authentication for password changes.
   - Remove alternate password-change interfaces unless operationally necessary.

2. CSP
   - Do not reflect attacker-controlled script URLs or raw HTML into pages.
   - Remove third-party script origins you do not fully control.
   - Use per-response unpredictable nonces.
   - Eliminate JSONP and return pure JSON only.

3. JavaScript Attacks
   - Never trust hidden fields or client-side transformations for security decisions.
   - Perform all validation and decision logic on the server.

4. Authorisation Bypass
   - Enforce role checks server-side on every privileged route and backend endpoint.
   - Protect read and write paths consistently.
   - Deny by default and validate resource ownership/role on every request.

5. API lab blocker
   - Restore the missing Composer dependencies for `D:\xampp\htdocs\dvwa\vulnerabilities\api` so the API routes can execute and be tested.
