# Findings Log — DVWA API Security, Security: Low

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: API Security
- Security level: low
- Scope: owner-authorized lab engagement (owner's own environment)
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln-analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — Earlier runtime blocker was observed before retest
- Phase: reconnaissance
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/api/v1/user/
- Timestamp: 2026-08-18T11:13:10Z
- Description: Earlier in the day, the API bootstrap failed because `vendor/autoload.php` was missing. This was a transient deployment-state observation and no longer reflected the live state by the time of the retest below.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/api/v1/user/?proof=apilowblock20260818`
  - Output: PHP warning and fatal error for missing `vendor/autoload.php`
- Impact: Temporary test blocker only.
- Remediation: Ensure dependency state is stable before running the API labs.

## F-002 — Legacy v1 user endpoint exposes password hashes
- Phase: exploitation
- Status: confirmed
- Severity: high
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/api/v1/user/
- Timestamp: 2026-08-18T12:53:14Z
- Description: The API page consumes version 2 of the user endpoint, but the older v1 endpoint remains reachable and returns an additional `password` field for every user. This exposes password hashes that are not present in the v2 responses.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/api/v1/user/?proof=api-low-20260818b`
  - Output: three user records, each including a `password` hash field.
  - Screenshot: ![DVWA API low page](evidence/api-page-low.png)
  - Request/Response:

HTTP Request
```http
GET /dvwa/vulnerabilities/api/v1/user/?proof=api-low-20260818b HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Connection: keep-alive
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8
...
[{"id":1,"name":"tony","level":0,"password":"1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032"},{"id":2,"name":"morph","level":1,"password":"e5326ba4359f77c2623244acb04f6ac35c4dfca330ebcccdf9b734e5b1df90a8"},{"id":3,"name":"chas","level":1,"password":"a89237fc1f9dd8d424d8b8b98b890dbc4a817bfde59af17c39debcc4a14c21de"}]
```
- Why this exchange proves the finding: the v1 response discloses `password` data that the visible v2 workflow is not meant to expose.
- Impact: Attackers who discover the old API version can harvest credential hashes for offline cracking and user enumeration.
- Remediation: Retire v1 entirely or make it return the same least-privilege data model as v2; do not expose password hashes in API responses.
- Vulnerable code:

```php
const url = '.../vulnerabilities/api/v2/user/';
```
```php
$response['body'] = json_encode($all);
```
```php
public function toArray($version) {
    $array = array (
        "id" => $this->id,
        "name" => $this->name,
        "level" => $this->level,
    );

    if ($version == 1) {
        $array['password'] = $this->password;
    }

    return $array;
}
```
- Why it is vulnerable: the client uses v2, but v1 is still live and conditionally includes the password field solely because the caller selected the older version.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\api\source\low.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\api\src\UserController.php`; `D:\xampp\htdocs\dvwa\vulnerabilities\api\src\User.php`
