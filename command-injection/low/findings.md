# Findings Log — DVWA Command Injection, Security: Low

- Target: DVWA (XAMPP) at http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/exec/
- Scope: owner-authorized lab engagement (owner's own environment)
- Security level: low
- Date: 2026-08-18
- Methodology: scope -> recon -> enumeration -> vuln analysis -> exploitation -> evidence -> report
- Traffic routing: all HTTP via Burp proxy (host 127.0.0.1:8080, Kali [REDACTED_INTERNAL_IP]:8080)

---

## F-001 — MCP/Burp pre-flight validated for the command-injection engagement
- Phase: scope-and-authorization / recon
- Status: confirmed
- Severity: info
- Target/endpoint: Kali MCP server, Burp MCP, Burp proxy listener
- Timestamp: 2026-08-18T08:03:08Z
- Description: Pre-flight completed before touching the DVWA command-injection target. Kali API server is healthy, Burp MCP is reachable, and a canary request sent from Kali through the Burp proxy reached Burp proxy history successfully. Kali health still reports dirb/gobuster/nikto/nmap unavailable, but curl-based web testing remains available for this engagement.
- Evidence:
  - Command: mcp__kali__server_health
  - Output: status=healthy; all_essential_tools_available=false; tools_status dirb=false gobuster=false nikto=false nmap=false
  - Command: mcp__burp__get_proxy_http_history(count=1, offset=0)
  - Output: successful response from proxy history API (Burp MCP reachable)
  - Command: mcp__kali__execute_command: curl -m 12 -s -x http://[REDACTED_INTERNAL_IP]:8080 -o /dev/null -w 'diag-canary-cmdi-lowmed:%{http_code}' http://example.com/diag-canary-cmdi-lowmed
  - Output: diag-canary-cmdi-lowmed:404
  - Command: mcp__burp__get_proxy_http_history_regex(count=5, offset=0, regex=diag-canary-cmdi-lowmed)
  - Output: request GET /diag-canary-cmdi-lowmed HTTP/1.1 present in Burp history with HTTP/1.1 404 Not Found response
- Impact: establishes trustworthy logging and proxy visibility for the engagement.
- Remediation: n/a

## F-002 — OS command injection in the `ip` POST parameter (security: low)
- Phase: vuln-analysis / exploitation
- Status: confirmed
- Severity: critical
- Target/endpoint: POST http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/exec/ (param `ip`)
- Timestamp: 2026-08-18T08:07:47Z
- Description: At security level LOW the application copies the attacker-controlled
  `ip` value directly into a `ping` shell command and executes it with
  `shell_exec()`. On the Windows host, appending `& whoami` to the IP value runs
  a second operating-system command. The response rendered both the expected ping
  output and the host identity `[REDACTED_HOST\REDACTED_USER]`, proving arbitrary command
  execution in the web-server context.
- Evidence:
  - Command (Kali, via Burp proxy):
    `curl -sS -i -x http://[REDACTED_INTERNAL_IP]:8080 -b dvwa_cmdi_low.jar -X POST http://[REDACTED_INTERNAL_IP]/dvwa/vulnerabilities/exec/ --data-urlencode "ip=127.0.0.1 & whoami" --data-urlencode "Submit=Submit"`
  - Output: HTTP/1.1 200 OK; response body `<pre>` contains normal ping output for
    127.0.0.1 followed by `[REDACTED_HOST\REDACTED_USER]`
  - Request/Response: the full successful transcript is embedded below and recorded
    in Burp proxy history.
  - Screenshots:

    ![Low command injection payload in the IP field](evidence/2026-08-18_F-002_payload_form.png)

    ![Low command injection result showing whoami output](evidence/2026-08-18_F-002_result.png)
- Reproduction (step-by-step):
  1. Log in to DVWA as `admin/password`.
  2. Set the security level to `low`.
  3. Open Vulnerability: Command Injection.
  4. In the IP field enter the exact payload: `127.0.0.1 & whoami`
  5. Click Submit.
  6. Observe the output block: it shows the normal ping output and then the extra
     command output `[REDACTED_HOST\REDACTED_USER]`, proving that the application executed a
     second OS command.
- Vulnerable code:

  ```php
  if( isset( $_POST[ 'Submit' ]  ) ) {
      $target = $_REQUEST[ 'ip' ];
      if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
          $cmd = shell_exec( 'ping  ' . $target );
      }
      else {
          $cmd = shell_exec( 'ping  -c 4 ' . $target );
      }
      $html .= "<pre>{$cmd}</pre>";
  }
  ```
- Why it is vulnerable: the application builds a shell command by concatenating raw
  user input into the command string and then executes it. The Windows command
  separator `&` allows an attacker to append any additional command.
- File/path reference:
  `D:\xampp\htdocs\dvwa\vulnerabilities\exec\source\low.php` (lines 3-18)
- Impact: remote code execution in the web-server context. An attacker can run OS
  commands, enumerate the host, access files available to that user, and potentially
  pivot to persistence or further compromise.
- Remediation: never pass user input into shell commands. Replace shell-based ping
  helpers with safe library calls where possible. If an external command is truly
  required, validate against a strict allowlist, reject shell metacharacters, and use
  an execution API that does not invoke a shell.
