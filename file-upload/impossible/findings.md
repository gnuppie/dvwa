# Findings Log — DVWA File Upload, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Scope: owner-authorized lab engagement (owner's own environment)
- Module: File Upload
- Security level: impossible
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Polyglot image payload is rejected before any execution path is reached
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/upload/
- Timestamp: 2026-08-18T13:09:43Z
- Description: IMPOSSIBLE adds CSRF protection, extension/type checks, image parsing, and server-side re-encoding. The PNG+PHP polyglot used at HIGH did not survive these checks; the server threw image-processing errors and no uploaded executable path was obtained.
- Evidence:
  - Command: POST multipart upload `/dvwa/vulnerabilities/upload/?proof=upload-imp-20260818b` with `fileimp.png` containing valid PNG bytes plus `<?php echo 'UPLOADIMP20260818'; ?>`
  - Output: imagecreatefrompng/imagepng processing failed; later direct retrieval of `/dvwa/hackable/uploads/fileimp.png` returned 404.
  - Screenshot: ![File upload impossible form](evidence/upload-impossible-form.png)
  - Request/Response:

HTTP Request
```http
POST /dvwa/vulnerabilities/upload/?proof=upload-imp-20260818b HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=88des97d65meg795pn7me575p1; security=impossible
Content-Type: multipart/form-data; ...

uploaded: fileimp.png
Content-Type: image/png
<valid PNG bytes><?php echo 'UPLOADIMP20260818'; ?>
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8
...
Warning: imagecreatefrompng(): ... is not a valid PNG file ...
Fatal error: Uncaught TypeError: imagepng(): Argument #1 ($image) must be of type GdImage, bool given ...
```
- Why this exchange proves the remediation: the payload did not reach a usable uploaded-file execution state, and no executable file path was available afterwards.
- Impact: The tested code-execution upload path was blocked, though the fatal error itself still indicates robustness issues in error handling.
- Remediation: Preserve the re-encode model and add graceful error handling instead of fatal warnings.
- Relevant code (defensive path):

```php
if( ( strtolower( $uploaded_ext ) == 'jpg' || strtolower( $uploaded_ext ) == 'jpeg' || strtolower( $uploaded_ext ) == 'png' ) &&
    ( $uploaded_size < 100000 ) &&
    ( $uploaded_type == 'image/jpeg' || $uploaded_type == 'image/png' ) &&
    getimagesize( $uploaded_tmp ) ) {
    ...
    $img = imagecreatefrompng( $uploaded_tmp );
    imagepng( $img, $temp_file, 9);
```
- Why it is not vulnerable: the intended design is to decode and re-encode images, stripping non-image payloads before publication.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\upload\source\impossible.php`
