# Defensive Local Vulnerability & Configuration Auditor (Mini Project)

A beginner-friendly, **zero-dependency** Python script built to learn the core concepts of vulnerability assessment and defensive security auditing.

> **Scope & Safety Notice:** This tool is strictly read-only and **enforces loopback-only targeting** (`127.0.0.1`, `::1`, or `localhost`)—it refuses to scan external hosts or follow redirects outside localhost. It does **not** send exploit payloads, fuzz inputs, or perform brute-force attacks.

## Files

| File | Purpose |
| :--- | :--- |
| `web_app.py` | Local web dashboard server (strictly bound to `127.0.0.1`). |
| `web/` | Frontend dashboard (`index.html`, `styles.css`, `app.js`). |
| `vuln_scanner.py` | Main assessment script (TCP port checks, HTTP/TLS config checks, version checks, report writer). |
| `known_outdated.json` | Educational baseline of minimum recommended software versions and remediation advice. |
| `sample_inventory.json` | Example offline software inventory for testing version audits without a running server. |

## Features

1. **Localhost Port & Service Audit (`--host 127.0.0.1`)**
   - Checks a curated list of common TCP ports on localhost.
   - Highlights risky or unencrypted services (e.g., Telnet, FTP, plaintext HTTP, exposed DB ports).
   - Reads passive greeting banners on text protocols when available.
2. **Web Configuration Audit (`--url http://127.0.0.1:PORT`)**
   - Checks recommended HTTP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`).
   - Flags version disclosure headers (`Server`, `X-Powered-By`, `X-AspNet-Version`).
   - Checks cookie flags (`HttpOnly`, `Secure`, `SameSite`), permissive CORS policies, advertised HTTP methods (`OPTIONS`), and HTTPS TLS protocol/certificate expiry.
3. **Outdated Software Detection (`--inventory` or headers/banners)**
   - Compares detected versions against `known_outdated.json` using `(major, minor, patch)` version comparison.
4. **Structured Reports**
   - Prints a summary to the console and writes `report.json`, `report.md`, and `report.html` to `reports/`.

## How to Run

Requires Python 3.8+ (uses only the Python standard library).

### Web Dashboard (Recommended)
```powershell
python web_app.py
```
Then open `http://127.0.0.1:8080` in your browser.

### Command Line
```powershell
# 1. Offline demo mode (no server or network needed)
python vuln_scanner.py --demo

# 2. Audit an offline software inventory JSON file
python vuln_scanner.py --inventory sample_inventory.json

# 3. Check open ports on your local machine
python vuln_scanner.py --host 127.0.0.1

# 4. Audit a local web app you are running on localhost
python vuln_scanner.py --url http://127.0.0.1:8000

# 5. Combine checks in one run
python vuln_scanner.py --host 127.0.0.1 --url http://127.0.0.1:8000 --inventory sample_inventory.json
```

## What This Teaches About Vulnerability Assessment

1. **Scoping & Authorization:** Good assessments start with strict boundaries (here enforced in code via loopback validation).
2. **Attack Surface Discovery:** Identifying listening services and exposed software versions.
3. **Configuration Review:** Catching missing defensive controls (security headers, cookie flags, TLS posture) before attackers can take advantage of them.
4. **Risk Prioritization & Reporting:** Categorizing findings (Critical → Info) with clear evidence, impact, and remediation steps.

## Ideas to Extend Safely

- Compare local `requirements.txt` or `package.json` dependencies against the public **OSV API** (`https://api.osv.dev/`).
- Add a check that fails CI/CD builds if `Critical` or `High` configuration issues are detected.
- Parse local web server config files (e.g., `nginx.conf` or `httpd.conf`) statically for insecure directives.
