# Findings Log — DVWA Cryptography, Security: Impossible

## F-001 — GCM integrity check rejects tampered token
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/cryptography/source/check_token_impossible.php
- Timestamp: 2026-08-18T13:37:11Z
- Description: IMPOSSIBLE uses AES-256-GCM with a random IV and authentication tag appended to the ciphertext. Flipping a byte in the token caused decryption failure instead of a privilege change.
- Evidence:
  - Tampered JSON token: `{"token":"BHClFfthUaEABXEx51+FyzQ5a1WRZW5H","iv":"7fBWSWr8pJwo4A1m"}`
  - Screenshot: ![Cryptography impossible fail](evidence/crypto-impossible-fail.png)

HTTP Request
```http
POST /dvwa/vulnerabilities/cryptography/source/check_token_impossible.php?proof=crypto-imp-20260818d HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: PHPSESSID=1g2e48s9gp7lo0kg0jorveqhme; security=impossible
Content-Type: application/json

{"token":"BHClFfthUaEABXEx51+FyzQ5a1WRZW5H","iv":"7fBWSWr8pJwo4A1m"}
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8

{"status":526,"message":"Unable to decrypt token","extra":"Decryption failed"}
```
- Impact: The tested tampering path was blocked.
- Remediation: n/a
- Relevant code:
```php
define ("ALGO", "aes-256-gcm");
...
$e = openssl_encrypt($plaintext, ALGO, KEY, OPENSSL_RAW_DATA, $iv, $tag);
return $e . $tag;
...
$tag = substr($ciphertext, -16);
$text = substr($ciphertext, 0, -16);
$e = openssl_decrypt($text, ALGO, KEY, OPENSSL_RAW_DATA, $iv, $tag);
```
- Why it is not vulnerable: GCM authenticates ciphertext and IV-derived decryption context, so tampering is detected.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\cryptography\source\token_library_impossible.php`
