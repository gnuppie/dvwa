# Findings Log — DVWA SQL Injection, Security: Impossible

## F-001 — Parameterized query blocks the UNION dump payload
- Phase: exploitation
- Status: confirmed
- Severity: info
- Target/endpoint: http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/sqli/
- Timestamp: 2026-08-18T13:27:39Z
- Description: IMPOSSIBLE validates the token, requires a numeric id, and binds the query parameter as an integer. Replaying the low-level UNION payload returned no dumped rows.
- Evidence:
  - Command: GET `/dvwa/vulnerabilities/sqli/?id=0'%20UNION%20SELECT%20user,password%20FROM%20users--%20-&Submit=Submit&user_token=761fcfed8709ba24c52376b50f202eb3&proof=sqli-imp-20260818`
  - Screenshot: ![SQLi impossible no dump](evidence/sqli-impossible-no-dump.png)

HTTP Request
```http
GET /dvwa/vulnerabilities/sqli/?id=0'%20UNION%20SELECT%20user,password%20FROM%20users--%20-&Submit=Submit&user_token=761fcfed8709ba24c52376b50f202eb3&proof=sqli-imp-20260818 HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
Cookie: PHPSESSID=9a0h90mr7i7gvv9uhe5q451731; security=impossible
```

HTTP Response
```http
HTTP/1.1 200 OK
Content-Type: text/html;charset=utf-8
...
<input type='hidden' name='user_token' value='12f7d32ff5c544472896248e7e257af1' />
```
- Impact: The tested SQLi dump path was blocked.
- Remediation: n/a
- Relevant code:
```php
if(is_numeric( $id )) {
    $id = intval ($id);
    $data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = (:id) LIMIT 1;' );
    $data->bindParam( ':id', $id, PDO::PARAM_INT );
```
- Why it is not vulnerable: the payload is reduced to numeric input and bound as data, not executable SQL.
- File/path reference: `D:\xampp\htdocs\dvwa\vulnerabilities\sqli\source\impossible.php`
