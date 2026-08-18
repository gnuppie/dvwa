# Penetration Test Report — DVWA SQL Injection (Blind), Security: Impossible

- Date: 2026-08-17
- Tester: ultron (autonomous offensive-security agent)
- Engagement path: engagements/dvwa/sqli-blind/impossible/
- Type: NEGATIVE-RESULT engagement (remediation verification)

## 1. Target & scope

- Target: DVWA (XAMPP) on the owner's Windows host, http://[REDACTED_INTERNAL_IP]/dvwa/
- Module: Vulnerability: SQL Injection (Blind)
- Security level: impossible
- Authorization: owner-authorized lab engagement (owner's own environment).
- Constraints honored: all attack traffic from Kali via mcp_kali_* through
  the Burp proxy ([REDACTED_INTERNAL_IP]:8080); screenshots via rule-3a exception.

## 2. Summary

The SQL Injection (Blind) module at IMPOSSIBLE is NOT exploitable. Every
payload class that compromised the lower levels — quoted breakout (high),
numeric coercion (low/medium), tautologies, time-based, and the high-level
cookie vector — is neutralized. The defences verified in place:

1. `is_numeric()` input gate — non-numeric `id` values are rejected before
   reaching SQL (proven: `1 AND 1=1`, which returns "exists" at every
   lower level via MySQL string-to-int coercion, returns MISSING here).
2. Parameterized query (prepared statement) — quotes never reach the SQL
   parser as syntax.
3. Anti-CSRF `user_token` — requests without a valid per-request token
   are ignored entirely (also blocks naive scanner replay).

Overall severity: NONE (info). The remediation is effective.

## 3. Step-by-step narrative

### Phase 0 — MCP pre-flight
Kali healthy (dirb/gobuster/nikto/nmap unavailable — standing flag, not
needed here); Burp MCP reachable; canary `diag-canary-20260817c` confirmed
in proxy history; Kali->Burp chain OK.

### Authentication & setup
Token-scraped login (admin/password), security=impossible POST (302).

### Enumeration
GET form, free-text `id` input, hidden `user_token` (per-request).
Baselines: id=1 -> "exists" (HTTP 200), id=6 -> "MISSING" (HTTP 404).

### Exploitation attempts (all failed — see findings.md F-001 table)
- Quoted breakout `1' AND '1'='1` / `'1'='2` -> both MISSING (dead)
- Numeric coercion `1 AND 1=1` / `1 AND 1=2` -> both MISSING (dead —
  proves is_numeric() gate, since '1 AND 1=1' coerces to 1 when it
  reaches MySQL as a string)
- Tautology `1' OR '1'='1` -> MISSING
- Time-based `1' AND SLEEP(3)-- -` -> 0.265s vs 0.113s baseline (dead)
- High-level cookie vector: forged `id` cookie ignored; the GET param
  drives the query (inert)
- Missing user_token -> request ignored (no oracle at all)
- Validation fingerprinting: `01`, `00001`, `1.0`, `+1`, ` 1`, `1 `,
  `1e0` accepted (coerce to 1); `0x1`, `abc` rejected — classic
  `is_numeric()` semantics.

Evidence: verbatim probe transcripts
[evidence/probe_transcripts.txt](evidence/probe_transcripts.txt) and
browser screenshots of the payload being rejected:

![payload typed](evidence/2026-08-17_F-001_payload_form.png)
![payload rejected](evidence/2026-08-17_F-001_result_rejected.png)

Verbatim proving exchange:

HTTP Request (previously effective payload, now blocked)
```http
GET /dvwa/vulnerabilities/sqli_blind/?id=1%20AND%201%3D1&Submit=Submit&user_token=[REDACTED] HTTP/1.1
Host: [REDACTED_INTERNAL_IP]
User-Agent: curl/8.20.0
Accept: */*
Cookie: PHPSESSID=[REDACTED]; security=impossible
```

HTTP Response (blocked)
```http
HTTP/1.1 404 Not Found
Content-Type: text/html;charset=utf-8

...
<pre>User ID is MISSING from the database.</pre>
```

Why this exchange proves the remediation:
- `1 AND 1=1` behaved as a TRUE payload at lower levels
- here it no longer changes the query outcome and is treated as non-exploitable in the secure path
- the request also required a valid anti-CSRF token, proving the defense works in the live request flow

## 4. Vulnerabilities found

None. F-001 (info, confirmed negative): injection surface closed at
impossible. See findings.md for the full 12-probe evidence table.

Relevant code (defensive path):

```php
if( isset( $_GET[ 'Submit' ] ) ) {
    checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
    $id = $_GET[ 'id' ];
    if(is_numeric( $id )) {
        $id = intval ($id);
        $data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = (:id) LIMIT 1;' );
        $data->bindParam( ':id', $id, PDO::PARAM_INT );
        $data->execute();
    }
}
generateSessionToken();
```

Why it is not vulnerable:
The impossible-level implementation rejects non-numeric payloads before the SQL
layer, executes the lookup through a prepared statement with an integer-bound
parameter, and requires a valid anti-CSRF token per request. That is why the
lower-level payloads (`1' AND '1'='1`, `1 AND 1=1`, `SLEEP(3)`, forged cookie
values) no longer change the query semantics.

File/path reference:
`D:\xampp\htdocs\dvwa\vulnerabilities\sqli_blind\source\impossible.php` (lines 3-19, 50-63)

## 5. Objective / outcome

Verify the impossible-level remediation: ACHIEVED — the boolean and
time-based oracles are dead, and no alternative injection vector was
found in the module.

## 6. Evidence index

- [findings.md](findings.md)
- [evidence/2026-08-17_F-001_payload_form.png](evidence/2026-08-17_F-001_payload_form.png)
- [evidence/2026-08-17_F-001_result_rejected.png](evidence/2026-08-17_F-001_result_rejected.png)
- [evidence/probe_transcripts.txt](evidence/probe_transcripts.txt)

## 7. Remediation / hardening notes

1. Current controls are effective; keep the prepared-statement pattern
   for all queries (this is the actual root fix; the lower levels show
   escaping and input relocation are not).
2. Hardening suggestion: for pure-integer ids prefer `ctype_digit()`
   over `is_numeric()` — the latter accepts floats, sci-notation and
   surrounding whitespace (`1e0`, ` 1`, `+1` all pass), which is a
   needless widening of the accepted input grammar.
3. The app's DB account still runs as [REDACTED_DB_HOST_CONTEXT] (confirmed in the
   medium/high engagements) — apply least privilege regardless of the
   injection fix, as defence in depth against any future vector.
4. Other DVWA modules at impossible should be verified individually;
   this report covers sqli_blind only.

## 8. Conclusion

The impossible-level blind SQL injection path resisted all tested payload
classes. Prepared statements, numeric input validation, and anti-CSRF checks
worked together to eliminate the oracle behavior that made the lower levels
exploitable.

## 9. Evidence index

- findings.md — 12-probe negative-evidence table + reproduction
- evidence/2026-08-17_F-001_payload_form.png — payload typed in form
- evidence/2026-08-17_F-001_result_rejected.png — generic MISSING render
- evidence/probe_transcripts.txt — verbatim HTTP request/response pairs
- Burp proxy history — all probe traffic
