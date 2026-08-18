# Penetration Test Report — DVWA XSS Labs, All Security Levels

Date: 2026-08-18
Tester: ultron (autonomous offensive-security agent)
Engagement path: engagements/dvwa/xss/

## 1. Target & scope

- Target: DVWA (Damn Vulnerable Web Application) on the owner’s Windows host
- Base URL: http://[REDACTED_INTERNAL_IP]/dvwa/
- Modules tested:
  - /dvwa/vulnerabilities/xss_d/
  - /dvwa/vulnerabilities/xss_r/
  - /dvwa/vulnerabilities/xss_s/
- Difficulty levels tested: low, medium, high, impossible
- Authorization: owner-directed testing against the owner’s DVWA lab in this repo’s established scope
- Traffic routing: all HTTP requests sent through the Burp proxy from Kali; browser-only traffic used for screenshot evidence and DOM execution confirmation
- Evidence method: proxied HTTP snippets, browser-rendered screenshots, and exact source-code excerpts from the live DVWA tree

## 2. Summary

DVWA’s XSS labs were fully re-verified end-to-end against the live instance. All vulnerable levels executed attacker-controlled JavaScript through the real application flow, and every impossible level blocked the same attack with a demonstrable defensive path.

Result by module and level:
- Reflected XSS: vulnerable at low, medium, high; blocked at impossible
- Stored XSS: vulnerable at low, medium, high; blocked at impossible
- DOM XSS: vulnerable at low, medium, high; blocked at impossible

Overall severity / risk:
- Stored XSS: high
- Reflected XSS: medium
- DOM XSS: medium
- Overall: high because the application contains multiple reliable browser-code-execution paths, including persistent stored XSS

## 3. Step-by-step narrative

1. Confirmed scope and ran the mandatory MCP/Burp pre-flight.
2. Verified Kali MCP reachability, Burp MCP reachability, live proxy capture, and DVWA base-url availability.
3. Read the live DVWA source files for xss_r, xss_s, and xss_d at every security level before exploiting them.
4. Logged into DVWA via proxied Kali requests using the real CSRF-token flow and default lab credentials (`admin/password`).
5. For reflected XSS, replayed the exact same `<img ... onerror=...>` payload at each level, confirmed raw reflection on low/medium/high, and saw encoded output at impossible.
6. For stored XSS, submitted the payload through the guestbook, confirmed persistent rendering and execution on low/medium/high, and saw encoded inert storage at impossible.
7. For DOM XSS, validated the client-side sink in `xss_d/index.php`, then used level-specific URL payloads:
   - low: query-string script execution
   - medium: select-breakout plus `img onerror`
   - high: fragment-based script that bypasses the server whitelist
   - impossible: same fragment remained inert because `decodeURI()` was removed
8. Saved screenshot evidence under each module/level evidence directory and wrote the findings into the per-level findings logs immediately.

## 4. Cross-level comparison

| Module | Low | Medium | High | Impossible |
|---|---|---|---|---|
| Reflected XSS | raw reflection, executes | lowercase `<script>` stripping bypassed | regex `<script>` stripping bypassed | encoded, no execution |
| Stored XSS | persistent execution from guestbook | name-field blacklist bypassed | regex `<script>` stripping bypassed | encoded on input/output, no execution |
| DOM XSS | `default` query script executes | breakout bypasses `<script` check | fragment bypasses server whitelist | no `decodeURI()`, fragment stays inert |

## 5. Detailed findings by module

- Reflected findings:
  - [low](xss-reflected/low/findings.md)
  - [medium](xss-reflected/medium/findings.md)
  - [high](xss-reflected/high/findings.md)
  - [impossible](xss-reflected/impossible/findings.md)
- Stored findings:
  - [low](xss-stored/low/findings.md)
  - [medium](xss-stored/medium/findings.md)
  - [high](xss-stored/high/findings.md)
  - [impossible](xss-stored/impossible/findings.md)
- DOM findings:
  - [low](xss-dom/low/findings.md)
  - [medium](xss-dom/medium/findings.md)
  - [high](xss-dom/high/findings.md)
  - [impossible](xss-dom/impossible/findings.md)

## 6. Root cause across the vulnerable levels

Across all vulnerable levels, DVWA trusts attacker-controlled browser input too late in the rendering path:
- Reflected XSS inserts input straight into HTML output
- Stored XSS persists attacker HTML and renders it later without output encoding
- DOM XSS builds HTML from `location.href` with `document.write()`

The recurring failure is reliance on blacklist-style filtering rather than context-appropriate output encoding and removal of dangerous client-side sinks.

## 7. Remediation plan

### Priority 1 — encode on output everywhere
Apply context-appropriate output encoding to every untrusted value before it reaches the browser. HTML text, attributes, URLs, and JavaScript contexts each need the correct encoder.

### Priority 2 — remove blacklist-based XSS filters
Do not rely on `str_replace('<script>', ...)`, regexes for script tags, or partial tag stripping. Those controls are bypass-prone and should not be treated as primary XSS defenses.

### Priority 3 — eliminate dangerous DOM sinks
Stop building HTML from `location.href` with `document.write()`, `innerHTML`, or similar sinks. Use safe DOM APIs, treat URL fragments/queries as untrusted, and avoid decoding then injecting attacker-controlled markup.

### Priority 4 — keep defense-in-depth controls
Retain the impossible-level patterns that worked during testing:
- `htmlspecialchars()` or equivalent encoding before output
- strict token checks on state-changing flows
- inert rendering of URL-derived values in DOM code

## 8. Evidence index

- [xss-reflected/low/findings.md](xss-reflected/low/findings.md)
- [xss-reflected/medium/findings.md](xss-reflected/medium/findings.md)
- [xss-reflected/high/findings.md](xss-reflected/high/findings.md)
- [xss-reflected/impossible/findings.md](xss-reflected/impossible/findings.md)
- [xss-stored/low/findings.md](xss-stored/low/findings.md)
- [xss-stored/medium/findings.md](xss-stored/medium/findings.md)
- [xss-stored/high/findings.md](xss-stored/high/findings.md)
- [xss-stored/impossible/findings.md](xss-stored/impossible/findings.md)
- [xss-dom/low/findings.md](xss-dom/low/findings.md)
- [xss-dom/medium/findings.md](xss-dom/medium/findings.md)
- [xss-dom/high/findings.md](xss-dom/high/findings.md)
- [xss-dom/impossible/findings.md](xss-dom/impossible/findings.md)

## 9. Conclusion

The live DVWA instance demonstrates reliable XSS exploitation across all three XSS classes at low, medium, and high. The impossible implementations blocked the same payload families in ways that are directly visible in both the source code and the browser evidence. The strongest practical lesson from this engagement is that blacklist filtering is not a reliable XSS defense; output encoding and safe DOM construction are.
