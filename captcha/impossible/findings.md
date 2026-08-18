# Findings Log — DVWA Insecure CAPTCHA, Security: Impossible

## F-001 — Single-step server-side validation blocked the bypass attempt
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: [REDACTED_LOCAL_DVWA_URL]vulnerabilities/captcha/
- Timestamp: 2026-08-18T13:41:08Z
- Description: IMPOSSIBLE validates CSRF, current password, password confirmation, and CAPTCHA within one server-side flow. Replaying the high-level dev bypass values failed with `The CAPTCHA was incorrect.` and the new password did not work.
- Evidence:
  - Attempted password: `CaptchaImp20260818!`
  - Verification: fresh login with `admin / CaptchaImp20260818!` failed
  - Screenshot: ![CAPTCHA impossible result](evidence/captcha-impossible-result.png)

HTTP Request
```http
POST /dvwa/vulnerabilities/captcha/ HTTP/1.1
Host: [REDACTED_LOCAL_HOST]
Cookie: PHPSESSID=1uiotold713ihm8hh652rof06d; security=impossible
Content-Type: application/x-www-form-urlencoded

password_current=CaptchaHigh20260818!&password_new=CaptchaImp20260818!&password_conf=CaptchaImp20260818!&g-recaptcha-response=hidd3n_valu3&Change=Change&user_token=cf3a62170e30c29a288ee03f68fb697a&proof=captcha-imp-20260818
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<pre><br />The CAPTCHA was incorrect. Please try again.</pre>
```
- Impact: The tested automated bypass path was blocked.
- Remediation: n/a
- Relevant code:
```php
checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
...
$resp = recaptcha_check_answer($_DVWA[ 'recaptcha_private_key' ], $_POST['g-recaptcha-response']);
...
if( ( $pass_new == $pass_conf) && ( $data->rowCount() == 1 ) ) {
```
- Why it is not vulnerable: the state and password checks are server-side and evaluated together with CAPTCHA.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\captcha\source\impossible.php`
