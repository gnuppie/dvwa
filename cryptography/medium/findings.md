# Findings Log — DVWA Cryptography, Security: Medium

## F-001 — AES-ECB block splicing forges an admin session token
- Phase: exploitation
- Status: confirmed
- Severity: critical
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/cryptography/
- Timestamp: 2026-08-18T13:35:28Z
- Description: MEDIUM uses AES-128-ECB over JSON token blocks. Because ECB encrypts equal blocks independently, blocks from three captured tokens were recombined into a forged token for user `sweep` with a valid expiry and `admin` role. The application returned `Welcome administrator Sweep`.
- Evidence:
  - Forged token: `3061837c4f9debaf19d4539bfa0074c1174d4b2659239bbc50646e14a70becef837d1e6b16bfae07b776feb7afe57630caeb574f10f349ed839fbfd223903368873580b2e3e494ace1e9e8035f0e7e07`
  - Screenshot: ![Cryptography medium success](evidence/crypto-medium-success.png)

HTTP Request
```http
POST /dvwa/vulnerabilities/cryptography/ HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: PHPSESSID=1hj13ukr1ei5rrf97pjrp2474n; security=medium
Content-Type: application/x-www-form-urlencoded

token=3061837c4f9debaf19d4539bfa0074c1174d4b2659239bbc50646e14a70becef837d1e6b16bfae07b776feb7afe57630caeb574f10f349ed839fbfd223903368873580b2e3e494ace1e9e8035f0e7e07&proof=crypto-medium-20260818
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<div class="success">Welcome administrator Sweep</div>
```
- Impact: Attackers can forge privileged session tokens without knowing the encryption key.
- Remediation: Do not use ECB for structured tokens; use authenticated encryption or signed tokens.
- Vulnerable code:
```php
$e = openssl_encrypt($plaintext, 'aes-128-ecb', $key, OPENSSL_PKCS1_PADDING);
...
if ($user->user == "sweep" && $user->ex > time() && $user->level == "admin") {
    $success = "Welcome administrator Sweep";
}
```
- Why it is vulnerable: ECB preserves block independence, enabling block-cut-and-paste token forgery.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\cryptography\source\medium.php`
