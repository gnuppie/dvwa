# Findings Log — DVWA Cryptography, Security: Low

## F-001 — XOR+Base64 “encryption” leaks the password directly
- Phase: exploitation
- Status: confirmed
- Severity: high
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/cryptography/
- Timestamp: 2026-08-18T13:35:28Z
- Description: LOW uses a repeating-key XOR cipher with a static key and then base64-encodes the result. Decoding the provided ciphertext yielded `Your new password is: Olifant`, and submitting `Olifant` succeeded.
- Evidence:
  - Derived plaintext: `Your new password is: Olifant`
  - Command: POST `/dvwa/vulnerabilities/cryptography/` with body `password=Olifant&proof=crypto-low-20260818`
  - Screenshot: ![Cryptography low success](evidence/crypto-low-success.png)

HTTP Request
```http
POST /dvwa/vulnerabilities/cryptography/ HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: PHPSESSID=1hj13ukr1ei5rrf97pjrp2474n; security=low
Content-Type: application/x-www-form-urlencoded

password=Olifant&proof=crypto-low-20260818
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<div class="success">Welcome back user</div>
```
- Impact: Any observer can recover protected messages and the login secret.
- Remediation: Replace XOR obfuscation with authenticated encryption and avoid hard-coded shared keys.
- Vulnerable code:
```php
$key = "wachtwoord";
...
$encoded = base64_encode(xor_this ($message, $key));
...
$decoded = xor_this (base64_decode ($password), $key);
```
- Why it is vulnerable: repeating-key XOR with a static key is reversible and provides no real confidentiality.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\cryptography\source\low.php`
