# Ayamil Website Security Auditor
**AYAMIL DEFENSE / LOCAL WEBSITE POSTURE CONSOLE**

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
- **Compare reports:** compares aggregate check-state counts across two completed reports from the same origin and review mode; differing document samples can account for changes.
- F11 toggles fullscreen; Escape exits fullscreen. The console separators are draggable.

## Native Windows GUI screenshots

Captured from the working application using the built-in synthetic fixture, not a mockup. No real website was scanned.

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
- At most three documents/five requests, 512 KiB per document, 25 seconds overall, conservative serial pacing. Partial/failed/cancelled coverage is labeled.
- No HTML/JS body, secret values, raw cookie data, arbitrary route names, source-map links, version header values, or private response content is exported. Reports are local and contain redacted summaries. No third-party requests or uploads.
- Client-side metadata is only an indicator; actual sensitive data exposure, backend source, authenticated controls, dependency exploitation and runtime behavior are not verified.

**No exposure observed** is limited to explicitly checked sampled evidence. It does not mean a site is fully secure.

## CLI
```bash
python -m auditor --json posture.json --html posture.html
python -m auditor --compare previous.json posture.json
python -m auditor --gui
```
Fixture mode is default. For an owned/public explicitly authorized target only, `--url` and `--authorized` enable the bounded live review. Reports are never uploaded by this application.

## Verification

```bash
python -m unittest discover -s tests -p "test_*.py" -v
python -m tests.gui_smoke
```
Unit tests and native GUI smoke tests use only synthetic fixtures or mocked readers, never real third-party websites. CI covers Windows and Linux with Python 3.11/3.13; GUI smoke runs on Linux virtual display.

## Maintainer references

- [OWASP Secure Headers Project](https://owasp.org/projects/secure-headers-project)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)

These references explain configuration controls; this tool implements a limited observation workflow, not the full OWASP testing methodology.
