# Findings Log — DVWA API Security, Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: API Security
- Security level: impossible
- Scope: owner-authorized lab engagement (owner's own environment)
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Earlier runtime blocker was observed before retest
- Phase: reconnaissance
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/api/v2/login/login
- Timestamp: 2026-08-18T11:13:10Z
- Description: Earlier in the day, the API login route failed during bootstrap. The later retest confirmed the OAuth-style flow was operational.
- Evidence:
  - Command: earlier representative login returned a bootstrap fatal error.
- Impact: Temporary test blocker only.
- Remediation: Keep deployment state stable.

## F-002 — OAuth-style login, token validation, and refresh flow work as the defensive path
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/api/v2/login/
- Timestamp: 2026-08-18T12:54:04Z
- Description: The impossible API level is not a vulnerability challenge; the objective is to automate the OAuth-like login workflow. Using the documented client credentials and user credentials, the live login route issued an access token and refresh token, `check_token` accepted the access token, and `refresh` returned a new token pair.
- Evidence:
  - Command: POST login `/v2/login/login?proof=api-imp-loginflow-20260818b`, then POST `/v2/login/check_token?proof=api-imp-check-20260818b`, then POST `/v2/login/refresh?proof=api-imp-refresh-20260818b`
  - Output: login returned `access_token` and `refresh_token`; token check returned `{"token":"Valid"}`; refresh returned a new token pair.
  - Screenshot: ![DVWA API impossible page](evidence/api-page-impossible.png)
  - Request/Response:

HTTP Request
```http
POST /dvwa/vulnerabilities/api/v2/login/login?proof=api-imp-loginflow-20260818b HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Authorization: Basic MTQ3MS5kdndhLmRpZ2kubmluamE6QUJpZ0xvbmdTZWNyZXQ=
User-Agent: curl/8.20.0
Accept: */*
Content-Type: application/x-www-form-urlencoded

grant_type=password&username=mrbennett&password=becareful
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8
...
{"access_token":"raPTDP5io07CKIJFRl40GDo6Ojo68wsxGCvr+gsvZuPyOjo6Ojo4bGxiNFdwOUtBWU44M3A2SXpvRzVaZFVoTkV4cFVSQlRnR0dsQ0dnU3RjTnJQb0JxZVl6","refresh_token":"1FD+3L5fL+cYwBfFXJDqkTo6Ojo6gJiU4\/lXg4QgHmMXOjo6Ojp1ZklWQXg3Q3pjVzhRbGtyNWdhbnJiZTdaZE1IZzZFY012dW1QdlpYanF3b2NRVC8rVU1q","token_type":"bearer","expires_in":180}
```

Token check request
```http
POST /dvwa/vulnerabilities/api/v2/login/check_token?proof=api-imp-check-20260818b HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Content-Type: application/json

{"token":"raPTDP5io07CKIJFRl40GDo6Ojo68wsxGCvr+gsvZuPyOjo6Ojo4bGxiNFdwOUtBWU44M3A2SXpvRzVaZFVoTkV4cFVSQlRnR0dsQ0dnU3RjTnJQb0JxZVl6"}
```

Token check response
```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8

{"token":"Valid"}
```

Refresh request
```http
POST /dvwa/vulnerabilities/api/v2/login/refresh?proof=api-imp-refresh-20260818b HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Authorization: Basic MTQ3MS5kdndhLmRpZ2kubmluamE6QUJpZ0xvbmdTZWNyZXQ=
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=1FD+3L5fL+cYwBfFXJDqkTo6Ojo6gJiU4/lXg4QgHmMXOjo6Ojp1ZklWQXg3Q3pjVzhRbGtyNWdhbnJiZTdaZE1IZzZFY012dW1QdlpYanF3b2NRVC8rVU1q
```

Refresh response
```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8
...
{"access_token":"sAKsGRF6+GF4EttsavCYLTo6Ojo6bwZ6c2JeAayGMjlLOjo6OjpTZlRia0xUcWIxZlZ4b3Mrd0lhQm9MSHV6eXk3a2VuRTJDTVpuVU5pSHF1WENhckRwT21Y","refresh_token":"mf2deCNNxqe\/5r1rDCNQgTo6Ojo6dH6RIhMeFWsPCTpEOjo6OjpZWWg1SjVxell4MDFoeURNdVlIOVhOZ2dlYjJpWFlsR1YwYUlIaWc2MHJENEZyWVlSWEov","token_type":"bearer","expires_in":180}
```
- Why these exchanges prove the remediation: the route requires valid client authentication, valid user credentials, then successfully issues and refreshes tokens through the intended workflow rather than exposing a direct exploit path.
- Impact: Positive control showing the impossible-level objective can be automated and the route behaves as designed.
- Remediation: n/a
- Relevant code (defensive path):

```php
if ($client_id == "1471.dvwa.digi.ninja" && $client_secret == "ABigLongSecret") {
    ...
    if ($username == "mrbennett" && $password == "becareful") {
        $response['body'] = Login::create_token();
    }
```
- Why it is not vulnerable: the tested route enforced the expected client and user credentials and required the refresh token for renewal.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\api\src\LoginController.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\api\source\impossible.php`
