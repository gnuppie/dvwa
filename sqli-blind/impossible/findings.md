# Findings Log — DVWA SQL Injection (Blind), Security: Impossible

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/sqli_blind/
- Scope: owner-authorized lab engagement (owner's own environment)
- Security level: impossible
- Date: 2026-08-17
- Objective: verify the impossible-level remediation holds (negative-result
  engagement — document all bypass attempts)
- Traffic routing: all HTTP via Burp proxy (Kali [REDACTED_INTERNAL_IP]:8080)
- Pre-flight note: Kali healthy; dirb/gobuster/nikto/nmap still unavailable
  (carried over from earlier flag); curl/python3 sufficient.

---

## F-001 — SQLi (Blind) NOT exploitable at impossible — remediation verified
- Phase: vuln-analysis / exploitation (attempted)
- Status: confirmed (negative result)
- Severity: info
- Target/endpoint: GET http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/sqli_blind/
  (param `id`, GET form + anti-CSRF `user_token`)
- Timestamp: 2026-08-17T16:15:00Z
- Description: At IMPOSSIBLE the module reverts to a GET form (free-text
  `id`) but adds two real defences: (1) an `is_numeric()` input gate —
  non-numeric values are rejected before the query; (2) a parameterized
  query (prepared statement). The classic boolean oracle is dead: every
  injection payload returns the same "User ID is MISSING from the
  database." as a non-existent id, including payloads that are
  SQL-numeric-coercible (`1 AND 1=1` — which returned "exists" at ALL
  lower levels — returns MISSING here, proving the value never reaches
  SQL as an expression). An anti-CSRF `user_token` is also required per
  request (missing token -> request ignored entirely).
- Evidence — verbatim probes (each with fresh user_token, from Kali via
  Burp proxy):
  | # | `id` value | Result | Interpretation |
  |---|-----------|--------|----------------|
  | 1 | `1` | exists | baseline TRUE |
  | 2 | `6` | MISSING | baseline FALSE |
  | 3 | `1'` | MISSING | quote rejected (no error differential) |
  | 4 | `1' AND '1'='1` | MISSING | quoted breakout DEAD (was TRUE at high) |
  | 5 | `1' AND '1'='2` | MISSING | quoted breakout DEAD |
  | 6 | `1 AND 1=1` | MISSING | numeric-coercion path DEAD (was TRUE at low/medium) |
  | 7 | `1' OR '1'='1` | MISSING | tautology DEAD |
  | 8 | `01`,`00001`,`1.0`,`+1`,` 1`,`1 `,`1e0` | exists | is_numeric() accepts numeric forms (incl. whitespace/float/sci-notation) |
  | 9 | `0x1`,`abc` | MISSING | is_numeric() rejects hex/alpha |
  | 10 | `1' AND SLEEP(3)-- -` | 0.265s (baseline 0.113s) | time-based DEAD — rejected before SQL |
  | 11 | id COOKIE `1' AND '1'='2` + valid GET id=1 | exists | high-level cookie vector INERT at impossible (GET param drives the query) |
  | 12 | valid id=1, NO user_token | (no oracle at all) | anti-CSRF rejects the request |
- Verbatim HTTP transcripts: [evidence/probe_transcripts.txt](evidence/probe_transcripts.txt)

### F-001 reproduction (negative-result demonstration)

1. Log in (admin/password), set Security Level = impossible, open
   Vulnerability: SQL Injection (Blind). The form is a plain free-text
   `id` field (GET) plus a hidden anti-CSRF `user_token`.
2. Type the payload that fully compromised the high level,
   `1' AND '1'='1`, into the field:

![F-001 breakout payload typed into the impossible-level form](evidence/2026-08-17_F-001_payload_form.png)

3. Submit. The response is the same generic negative as a non-existent
   id — "User ID is MISSING from the database." (HTTP 404). No oracle
   differential, no error, no injection:

![F-001 payload rejected — generic MISSING response](evidence/2026-08-17_F-001_result_rejected.png)

4. Cross-check with the verbatim curl transcripts (fresh user_token per
   request) in [evidence/probe_transcripts.txt](evidence/probe_transcripts.txt):
   every payload class (quoted breakout, numeric coercion, tautology,
   time-based, cookie vector) is rejected; only genuinely numeric values
   return "exists".

- Relevant code (defensive path):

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
- Why it is not vulnerable: the impossible-level code blocks the exploit chain in
  three places: non-numeric payloads fail the `is_numeric()` gate, the query is
  parameterized with `PDO::PARAM_INT` so attacker input never becomes SQL syntax,
  and each request must carry a fresh anti-CSRF token. That combination explains
  why all lower-level payloads collapsed to the same generic negative result.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\sqli_blind\source\impossible.php` (lines 3-19, 50-63)

- Impact: none — the injection surface is closed at this level.
  Residual notes for defense-in-depth: the is_numeric() gate is what
  actually kills numeric-context injection here; the prepared statement
  alone would also suffice, but is_numeric(' 1')/is_numeric('1e0')
  quirks show why validation should be `ctype_digit` for pure-int ids.
- Remediation: none required for SQLi. (Hardening suggestion: use
  ctype_digit() instead of is_numeric() to reject floats/sci-notation.)

