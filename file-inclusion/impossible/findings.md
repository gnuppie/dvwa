# Findings Log — DVWA File Inclusion, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: File Inclusion
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Exact allowlist blocks the file inclusion attack path
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/fi/
- Timestamp: 2026-08-18T13:08:27Z
- Description: IMPOSSIBLE restricts inclusion to a fixed set of exact filenames. Replaying the low-level traversal payload returned `ERROR: File not found!`.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/fi/?page=../../hackable/flags/fi.php&proof=fi-imp-20260818`
  - Output: `ERROR: File not found!`
  - Screenshot: ![File inclusion impossible blocked](evidence/fi-impossible-blocked.png)
  - Request/Response:

HTTP Request
```http
GET /dvwa/vulnerabilities/fi/?page=../../hackable/flags/fi.php&proof=fi-imp-20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=ff97qtj9encvgf5nrb328qo39q; security=impossible
Connection: keep-alive
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8

ERROR: File not found!
```
- Why this exchange proves the remediation: the attacker-controlled path no longer reaches `include()`.
- Impact: The tested LFI payload is blocked.
- Remediation: n/a
- Relevant code (defensive path):

```php
$configFileNames = [
    'include.php',
    'file1.php',
    'file2.php',
    'file3.php',
];

if( !in_array($file, $configFileNames) ) {
    echo "ERROR: File not found!";
    exit;
}
```
- Why it is not vulnerable: only an exact allowlist of expected files is accepted.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\fi\source\impossible.php`
