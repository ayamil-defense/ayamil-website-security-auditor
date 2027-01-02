# Ayamil Website Security Auditor
**AYAMIL DEFENSE / LOCAL WEBSITE POSTURE CONSOLE** · v1.0.3

A native Python desktop application for repeatable, evidence-led review of **your own or explicitly authorized public HTTPS site**. The V7-inspired four-pane interface brings the live event console, reviewed checks, command panel, remediation and coverage together with optional real CPU/RAM telemetry.

This is not an exploit scanner, penetration test or backend-code recovery tool. A website's delivered HTML and frontend configuration are normally public. Public responses do not establish whether private backend code, credentials, databases, or authenticated controls are protected.

## Quick start

Python 3.11+ with Tkinter. Live CPU/RAM telemetry uses `psutil` if present, or aggregate Windows/Linux system counters; unavailable values show N/A. No external API, browser, model, account, or server is required.
```bash
python -m pip install -r requirements.txt
python run.py
```
On Linux, install your distribution's Tkinter package if it is unavailable. On Windows use Python with Tcl/Tk selected.

- **Synthetic fixture** is the default, never makes a network request, and shows an illustrative report.
- **Owned / authorized HTTPS website:** enter your public HTTPS document URL and explicitly confirm authorization. Start review, watch real progress, cancel if needed, then export redacted JSON or standalone HTML locally.
- **Compare reports:** compares aggregate check-state counts across two completed reports from the same origin and review mode; differing document samples can account for changes. Comparison validates the local report structure, not authenticity or prior actions.
- F11 toggles fullscreen; Escape exits fullscreen. The console separators are draggable.

## Native Windows GUI screenshots

Captured from the v1.0.0 working application using the built-in synthetic fixture, not a mockup. v1.0.3 retains the same interface and normal fixture counts. No real website was scanned.

![Ready console](docs/screenshots/console-ready.png)

![Completed synthetic report](docs/screenshots/console-report.png)

## Included checks

| Family | Review |
|---|---|
| Connection | Verified HTTPS handshake, negotiated protocol, certificate expiry, same-origin redirect count |
| Browser response | HSTS, MIME sniffing declaration, referrer policy, framing and CSP enforcement, script-policy indicators, selected CSP directives |
| Privacy | Cookie attributes (no names or values), cache policy presence, Permissions-Policy, observed CORS declarations only |
| Isolation | COOP, COEP, CORP and iframe sandbox indicators |
| Delivered document | Mixed-content references, form destinations, third-party script integrity, inline client configuration/state indicators, technology metadata |
| Public-code hygiene | Source-map declarations (presence only), inline service-worker references and cross-window messaging indicators; no source code or values exported |
| Evidence & coverage | UTC timestamps, body SHA-256 for complete responses, byte counts, confidence, sampling scope, cross-page header consistency, offline report export and aggregate comparison |

**Observed** means a declaration or lack of a selected indicator was observed, not that an application is secure. **Review** prompts a maintainer to check applicability; it is not proof of exploitation. **Not verified** explicitly excludes conclusions lacking enough evidence.

## Live scope and design safeguards

- Only a specific owner-authorized public DNS hostname over HTTPS port 443; no URL credentials, query parameters, fragments, IP literals, private/reserved DNS addresses, or action/authentication/admin-style paths.
- DNS answers are validated and pinned to a public address; TLS hostname and certificate verification remain enabled. No proxy, cookies, browser execution or external-origin navigation.
- Only ordinary GET for the supplied public document, at most two directly observed same-origin informational page links from the first document, and at most two same-origin redirects per request. No path guessing, hidden route discovery, asset fetching, form submission, active CORS probes, payloads or exploitation.
- At most three documents/five requests, 512 KiB per document, 25 seconds overall, conservative serial pacing. Partial/failed/cancelled coverage is labeled. Transport-complete and markup-complete evidence are recorded separately in JSON/HTML reports.
- No HTML/JS body, secret values, raw cookie data, arbitrary route names, source-map links, version header values, or private response content is exported. Reports are local and contain redacted summaries. No third-party requests or uploads.
- Markup is decoded strictly with a small supported HTTP charset set (UTF-8, ASCII and common Western single-byte declarations). Undecodable, conflicting or unsupported encodings and parser failures are marked unverified, not interpreted as absence of an indicator. Header evidence is retained; follow-up links are not selected from incomplete markup. This is a limited static interpretation, not browser-equivalent HTML validation.
- Client-side metadata is only an indicator; actual sensitive data exposure, backend source, authenticated controls, dependency exploitation and runtime behavior are not verified.

**No exposure observed** is limited to explicitly checked sampled evidence. It does not mean a site is fully secure.

## CLI
```bash
python -m auditor --json posture.json --html posture.html
python -m auditor --compare previous.json posture.json
python -m auditor --gui
```
The comparison input is bounded to 2 MiB per file (UTF-8 JSON); duplicate object field names, non-finite numbers, invalid document metadata, incomplete check inventories and inconsistent sample counts are rejected. Schema-1 complete exports made before the markup completeness field was introduced remain eligible, if the other evidence fields are structurally valid. The report hashes describe complete sampled body bytes; comparison does not access or recompute those original documents and does not authenticate the supplied files.

Fixture mode is default. For an owned/public explicitly authorized target only, `--url` and `--authorized` enable the bounded live review. Reports are never uploaded by this application.

## Verification

```bash
python -m unittest discover -s tests -p "test_*.py" -v
python -m tests.gui_smoke
```
Unit tests and native GUI smoke tests use only synthetic fixtures or mocked readers, never real third-party websites. CI covers Windows and Linux with Python 3.11/3.13; GUI smoke runs on Linux virtual display.

## Changelog

### v1.0.3

- Share a bounded, strict local JSON loader between CLI and GUI comparison. Invalid UTF-8, oversized files, duplicate keys, non-finite numbers and ambiguous report objects are rejected without echoing imported text.
- Require the complete baseline check inventory for each document, exactly one CSP inventory branch, the correct cross-page consistency row, well-formed SHA-256 and byte counts, and a known review mode/origin. Earlier schema-1 reports without markup completeness remain supported.
- Comparisons are structural and aggregate-only, never evidence authentication or fresh website requests. Existing review workflow and GUI layout remain unchanged.

### v1.0.2

- Reject inconsistent complete-report coverage, duplicate checks, unknown labels and inconsistent status totals during offline comparison. Untrusted imported text cannot become a comparison label. Older schema-1 reports without the markup completeness field remain supported.
- Existing review workflow and GUI layout are unchanged.

### v1.0.1

- Distinguish transport completeness from markup interpretation completeness.
- Never emit false negative markup observations after decoding or parser failure; retain qualified header evidence and suppress follow-up links.
- Report incomplete markup as partial coverage; complete synthetic reviews and report comparison remain compatible.

## Maintainer references

- [OWASP Secure Headers Project](https://owasp.org/projects/secure-headers-project)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)

These references explain configuration controls; this tool implements a limited observation workflow, not the full OWASP testing methodology.
