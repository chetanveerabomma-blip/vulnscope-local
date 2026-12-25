#!/usr/bin/env python3
"""
Defensive Local Vulnerability & Configuration Auditor (Mini Project)

A safe, read-only, standard-library Python script designed for learning
vulnerability assessment fundamentals on localhost or offline software
inventories. It does NOT send exploit payloads, fuzz inputs, brute-force
paths, or scan external hosts.

Features:
  1. Localhost TCP open-port & exposed-service check (loopback only).
  2. Read-only HTTP/HTTPS security header, cookie, CORS, and TLS checks.
  3. Outdated software version detection using a local baseline JSON file.
  4. Report generation in console, JSON, Markdown, and HTML formats.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import html
import ipaddress
import json
import pathlib
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple


SEVERITY_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}

COMMON_PORTS: Dict[int, Dict[str, str]] = {
    21: {
        "service": "FTP",
        "severity": "High",
        "issue": "Unencrypted file transfer service (FTP) is listening.",
        "impact": "Credentials and transferred files may be sent in plaintext.",
        "remediation": "Replace FTP with SFTP/FTPS or disable the service if unused.",
    },
    22: {
        "service": "SSH",
        "severity": "Info",
        "issue": "SSH remote administration service is listening.",
        "impact": "Common remote admin entry point; risky if weakly configured.",
        "remediation": "Use key-based authentication, disable root login, and keep OpenSSH patched.",
    },
    23: {
        "service": "Telnet",
        "severity": "Critical",
        "issue": "Insecure Telnet service is listening.",
        "impact": "All traffic including passwords is transmitted in cleartext.",
        "remediation": "Disable Telnet immediately and migrate to SSH.",
    },
    25: {
        "service": "SMTP",
        "severity": "Low",
        "issue": "SMTP mail service is listening.",
        "impact": "Misconfigured relays can be abused for spoofing or spam.",
        "remediation": "Enforce TLS and authentication; restrict relay access.",
    },
    53: {
        "service": "DNS",
        "severity": "Info",
        "issue": "DNS service is listening.",
        "impact": "Verify recursion is restricted to trusted local clients.",
        "remediation": "Disable open recursion and keep DNS software updated.",
    },
    80: {
        "service": "HTTP",
        "severity": "Low",
        "issue": "Unencrypted HTTP service is listening.",
        "impact": "Traffic without HTTPS lacks confidentiality and integrity.",
        "remediation": "Redirect HTTP traffic to HTTPS (TLS 1.2+).",
    },
    110: {
        "service": "POP3",
        "severity": "Medium",
        "issue": "Unencrypted POP3 mail service is listening.",
        "impact": "Mail credentials and messages may travel in plaintext.",
        "remediation": "Use POP3S (port 995) with TLS or disable POP3.",
    },
    143: {
        "service": "IMAP",
        "severity": "Medium",
        "issue": "Unencrypted IMAP mail service is listening.",
        "impact": "Mail credentials and messages may travel in plaintext.",
        "remediation": "Use IMAPS (port 993) with TLS or disable IMAP.",
    },
    443: {
        "service": "HTTPS",
        "severity": "Info",
        "issue": "HTTPS web service is listening.",
        "impact": "Standard encrypted web port; verify TLS version and headers.",
        "remediation": "Ensure TLS 1.2+ is enforced and security headers are present.",
    },
    445: {
        "service": "SMB",
        "severity": "High",
        "issue": "SMB file-sharing port is listening.",
        "impact": "Exposed SMB services are frequent targets for lateral movement.",
        "remediation": "Restrict SMB via firewall, disable SMBv1, and keep OS patched.",
    },
    3306: {
        "service": "MySQL",
        "severity": "Medium",
        "issue": "MySQL database port is listening.",
        "impact": "Databases should not be reachable outside trusted app hosts.",
        "remediation": "Bind MySQL to 127.0.0.1 or a private network and enforce strong auth.",
    },
    3389: {
        "service": "RDP",
        "severity": "High",
        "issue": "Remote Desktop Protocol (RDP) port is listening.",
        "impact": "High-value target for unauthorized remote access if exposed.",
        "remediation": "Require VPN/NLA, strong credentials, MFA, and keep OS updated.",
    },
    5432: {
        "service": "PostgreSQL",
        "severity": "Medium",
        "issue": "PostgreSQL database port is listening.",
        "impact": "Databases should not be reachable outside trusted app hosts.",
        "remediation": "Restrict listen_addresses/pg_hba.conf and require TLS.",
    },
    6379: {
        "service": "Redis",
        "severity": "High",
        "issue": "Redis data store port is listening.",
        "impact": "Default Redis installs historically lacked auth; exposure risks data access.",
        "remediation": "Enable requirepass/ACLs and keep Redis bound to localhost only.",
    },
    8000: {
        "service": "HTTP-Alt",
        "severity": "Info",
        "issue": "Alternate web/development server port (8000) is listening.",
        "impact": "Often used for dev servers that should not run in production.",
        "remediation": "Verify this is intended and avoid exposing debug servers externally.",
    },
    8080: {
        "service": "HTTP-Proxy/Alt",
        "severity": "Info",
        "issue": "Alternate web/proxy port (8080) is listening.",
        "impact": "Check that authentication and TLS are properly enforced.",
        "remediation": "Place behind HTTPS reverse proxy and disable unused admin panels.",
    },
    8443: {
        "service": "HTTPS-Alt",
        "severity": "Info",
        "issue": "Alternate HTTPS port (8443) is listening.",
        "impact": "Confirm valid certificate, TLS 1.2+, and security headers.",
        "remediation": "Keep the TLS configuration and web server up to date.",
    },
    27017: {
        "service": "MongoDB",
        "severity": "High",
        "issue": "MongoDB database port is listening.",
        "impact": "Exposed database instances without auth risk full data exposure.",
        "remediation": "Enable authentication, bind to localhost, and restrict via firewall.",
    },
}

REQUIRED_SECURITY_HEADERS: Dict[str, Tuple[str, str, str]] = {
    "strict-transport-security": (
        "Medium",
        "Browsers may fall back to unencrypted HTTP, enabling downgrade risks.",
        "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains (HTTPS only).",
    ),
    "content-security-policy": (
        "Medium",
        "Lack of a CSP increases impact if a cross-site scripting (XSS) flaw exists.",
        "Define a restrictive Content-Security-Policy tailored to your trusted sources.",
    ),
    "x-content-type-options": (
        "Low",
        "Browsers may MIME-sniff responses and execute unexpected content types.",
        "Add header: X-Content-Type-Options: nosniff",
    ),
    "x-frame-options": (
        "Low",
        "Missing clickjacking protection allows pages to be framed by untrusted sites.",
        "Add header: X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
    ),
    "referrer-policy": (
        "Low",
        "Full URLs (possibly containing tokens) may leak in Referer headers.",
        "Add header: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "permissions-policy": (
        "Info",
        "Browser features (camera, microphone, geolocation) are not explicitly restricted.",
        "Add a Permissions-Policy header disabling unneeded browser APIs.",
    ),
}

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version")


@dataclasses.dataclass
class Finding:
    finding_id: str
    category: str
    title: str
    severity: str
    target: str
    evidence: str
    impact: str
    remediation: str
    reference: str = ""


class LoopbackOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent HTTP redirects from leaving localhost scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise urllib.error.URLError(f"Blocked redirect to unsupported URL: {newurl}")
        ensure_loopback(parsed.hostname)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def ensure_loopback(host: str) -> str:
    """Validate that a hostname strictly resolves to a loopback address."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host '{host}': {exc}") from exc

    ips = {info[4][0] for info in infos}
    if not ips:
        raise ValueError(f"No IP addresses resolved for host '{host}'.")

    for raw_ip in ips:
        # Handle IPv6 zone IDs if present (e.g., fe80::1%eth0)
        clean_ip = raw_ip.split("%", 1)[0]
        if not ipaddress.ip_address(clean_ip).is_loopback:
            raise ValueError(
                f"Scope violation: '{host}' resolves to non-loopback address {raw_ip}. "
                "This educational tool only audits localhost (127.0.0.1 / ::1)."
            )
    return next(iter(ips))


def parse_version(version_str: str) -> Optional[Tuple[int, int, int]]:
    """Extract a (major, minor, patch) tuple from a version string."""
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", version_str)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def load_version_baseline(path: pathlib.Path) -> Dict[str, dict]:
    """Load local outdated-software baseline definitions from JSON."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("software", {})


def extract_products_from_text(text: str) -> List[Tuple[str, str]]:
    """Extract product/version pairs like 'Apache/2.4.49' or 'PHP/7.4.33'."""
    matches = re.findall(r"([A-Za-z][A-Za-z0-9._-]{1,30})[/\s:v]+(\d+\.\d+(?:\.\d+)?[A-Za-z0-9.-]*)", text)
    return [(name.strip(), version.strip()) for name, version in matches]


def check_software_version(
    product_name: str,
    version_str: str,
    target: str,
    baseline: Dict[str, dict],
    findings: List[Finding],
    counter: List[int],
    source_label: str,
) -> None:
    """Compare a detected software version against the local baseline."""
    normalized = product_name.lower()
    matched_entry = None
    for _, entry in baseline.items():
        aliases = [a.lower() for a in entry.get("aliases", [])]
        if normalized in aliases:
            matched_entry = entry
            break

    if not matched_entry:
        return

    detected = parse_version(version_str)
    min_safe = parse_version(matched_entry["min_safe_version"])
    if detected is None or min_safe is None:
        return

    if detected < min_safe:
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"VER-{counter[0]:03d}",
                category="Outdated Software",
                title=f"Outdated {matched_entry['display_name']} version ({version_str})",
                severity=matched_entry["severity"],
                target=target,
                evidence=f"{source_label}: {product_name}/{version_str} (baseline >= {matched_entry['min_safe_version']})",
                impact="Older software releases may lack security fixes for publicly documented vulnerabilities.",
                remediation=matched_entry["remediation"],
                reference=matched_entry.get("reference", ""),
            )
        )


def scan_localhost_ports(
    host: str,
    ports: List[int],
    timeout: float,
    baseline: Dict[str, dict],
    findings: List[Finding],
    counter: List[int],
) -> List[int]:
    """Perform a simple TCP connect check on localhost ports."""
    resolved_ip = ensure_loopback(host)
    family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
    open_ports: List[int] = []

    for port in ports:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            try:
                result = sock.connect_ex((resolved_ip, port))
            except OSError:
                continue

            if result == 0:
                open_ports.append(port)
                info = COMMON_PORTS.get(
                    port,
                    {
                        "service": "Unknown",
                        "severity": "Info",
                        "issue": f"TCP port {port} is listening on localhost.",
                        "impact": "Every listening service increases the local attack surface.",
                        "remediation": "Confirm the service is needed and keep it updated and access-controlled.",
                    },
                )
                banner = _read_passive_banner(sock, port)
                evidence = f"{host}:{port} ({info['service']}) is open."
                if banner:
                    evidence += f" Banner: {banner}"

                counter[0] += 1
                findings.append(
                    Finding(
                        finding_id=f"PORT-{counter[0]:03d}",
                        category="Open Port / Service",
                        title=f"Open port {port} ({info['service']}): {info['issue']}",
                        severity=info["severity"],
                        target=f"{host}:{port}",
                        evidence=evidence,
                        impact=info["impact"],
                        remediation=info["remediation"],
                    )
                )

                if banner:
                    for name, version in extract_products_from_text(banner):
                        check_software_version(
                            name, version, f"{host}:{port}", baseline, findings, counter, "Service banner"
                        )

    return open_ports


def _read_passive_banner(sock: socket.socket, port: int) -> str:
    """Read an initial greeting banner on text protocols without sending commands."""
    if port not in (21, 22, 23, 25, 110, 143):
        return ""
    try:
        sock.settimeout(0.5)
        data = sock.recv(256)
        return data.decode("utf-8", errors="ignore").strip().splitlines()[0][:120]
    except OSError:
        return ""
    except IndexError:
        return ""


def audit_web_url(
    url: str,
    timeout: float,
    baseline: Dict[str, dict],
    findings: List[Finding],
    counter: List[int],
    verify_tls: bool = True,
) -> Dict[str, str]:
    """Perform read-only HTTP/HTTPS configuration and header checks on localhost."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid URL '{url}'. Use http://127.0.0.1:PORT or https://localhost:PORT.")

    ensure_loopback(parsed.hostname)

    metadata: Dict[str, str] = {"url": url, "status": "unreachable"}

    if parsed.scheme == "https":
        _check_tls_config(parsed.hostname, parsed.port or 443, timeout, url, findings, counter)
    else:
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"CFG-{counter[0]:03d}",
                category="Transport Security",
                title="Web application is served over plain HTTP (no TLS)",
                severity="Medium",
                target=url,
                evidence=f"Scheme is '{parsed.scheme}' instead of 'https'.",
                impact="Unencrypted HTTP exposes cookies, sessions, and data in transit on untrusted networks.",
                remediation="Enable HTTPS with TLS 1.2+ in staging and production environments.",
            )
        )

    ssl_ctx = ssl.create_default_context()
    if not verify_tls:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(
        LoopbackOnlyRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )

    request = urllib.request.Request(url, method="GET", headers={"User-Agent": "LocalDefensiveAuditor/1.0"})
    try:
        with opener.open(request, timeout=timeout) as response:
            headers = response.headers
            metadata["status"] = str(response.status)
    except urllib.error.HTTPError as err:
        headers = err.headers
        metadata["status"] = str(err.code)
    except Exception as exc:
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"INFO-{counter[0]:03d}",
                category="Connectivity",
                title="Could not fetch HTTP response",
                severity="Info",
                target=url,
                evidence=str(exc),
                impact="Web header checks could not be completed for this endpoint.",
                remediation="Confirm the local web server is running and reachable on the specified URL.",
            )
        )
        return metadata

    lower_headers = {k.lower(): v for k, v in headers.items()}

    # 1. Missing security headers
    for header_name, (severity, impact, remediation) in REQUIRED_SECURITY_HEADERS.items():
        if header_name == "strict-transport-security" and parsed.scheme != "https":
            continue
        if header_name not in lower_headers:
            counter[0] += 1
            findings.append(
                Finding(
                    finding_id=f"HDR-{counter[0]:03d}",
                    category="HTTP Security Headers",
                    title=f"Missing '{header_name}' header",
                    severity=severity,
                    target=url,
                    evidence=f"Response status {metadata['status']} did not include '{header_name}'.",
                    impact=impact,
                    remediation=remediation,
                    reference="https://owasp.org/www-project-secure-headers/",
                )
            )

    # 2. Information disclosure & outdated versions in headers
    for header_name in DISCLOSURE_HEADERS:
        val = lower_headers.get(header_name)
        if not val:
            continue
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"HDR-{counter[0]:03d}",
                category="Information Disclosure",
                title=f"Response exposes '{header_name}' header",
                severity="Low",
                target=url,
                evidence=f"{header_name}: {val}",
                impact="Revealing exact server/framework versions makes targeted research easier.",
                remediation=f"Remove or obscure the '{header_name}' header in server configuration.",
            )
        )
        for name, version in extract_products_from_text(val):
            check_software_version(
                name, version, url, baseline, findings, counter, f"HTTP header '{header_name}'"
            )

    # 3. CORS check (read-only inspection of response headers)
    acao = lower_headers.get("access-control-allow-origin", "").strip()
    acac = lower_headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"CFG-{counter[0]:03d}",
                category="CORS Configuration",
                title="Overly permissive CORS with credentials enabled",
                severity="High",
                target=url,
                evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                impact="Combining wildcard origins with credentials violates CORS best practices and risks data leakage if reflected.",
                remediation="Allowlist specific trusted origins instead of '*' when credentials are enabled.",
            )
        )
    elif acao == "*":
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"CFG-{counter[0]:03d}",
                category="CORS Configuration",
                title="Wildcard CORS policy (Access-Control-Allow-Origin: *)",
                severity="Low",
                target=url,
                evidence="Access-Control-Allow-Origin: *",
                impact="Any website can read non-credentialed responses from this endpoint.",
                remediation="Keep '*' only for intentionally public resources; restrict private APIs to explicit origins.",
            )
        )

    # 4. Cookie attribute checks
    set_cookies = headers.get_all("Set-Cookie") or []
    for raw_cookie in set_cookies:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        flags = raw_cookie.lower()
        missing_flags = []
        if "httponly" not in flags:
            missing_flags.append("HttpOnly")
        if parsed.scheme == "https" and "secure" not in flags:
            missing_flags.append("Secure")
        if "samesite" not in flags:
            missing_flags.append("SameSite")
        if missing_flags:
            counter[0] += 1
            findings.append(
                Finding(
                    finding_id=f"CK-{counter[0]:03d}",
                    category="Cookie Security",
                    title=f"Cookie '{cookie_name}' missing recommended attributes",
                    severity="Medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "Low",
                    target=url,
                    evidence=f"Missing flags: {', '.join(missing_flags)}",
                    impact="Missing cookie flags increase exposure to XSS theft, plaintext interception, or CSRF.",
                    remediation="Set HttpOnly, Secure (over HTTPS), and SameSite=Lax or Strict on session cookies.",
                )
            )

    # 5. Check advertised HTTP methods via OPTIONS (non-destructive)
    try:
        opt_req = urllib.request.Request(url, method="OPTIONS", headers={"User-Agent": "LocalDefensiveAuditor/1.0"})
        with opener.open(opt_req, timeout=timeout) as opt_resp:
            allow_hdr = opt_resp.headers.get("Allow", "")
            risky_methods = [m for m in ("TRACE", "TRACK", "PUT", "DELETE") if m in allow_hdr.upper()]
            if risky_methods:
                counter[0] += 1
                findings.append(
                    Finding(
                        finding_id=f"CFG-{counter[0]:03d}",
                        category="HTTP Methods",
                        title=f"Potentially risky HTTP methods advertised: {', '.join(risky_methods)}",
                        severity="Low",
                        target=url,
                        evidence=f"Allow: {allow_hdr}",
                        impact="Unnecessary HTTP methods expand attack surface (e.g., TRACE can aid header exposure).",
                        remediation="Disable unneeded HTTP methods at the web server or application routing layer.",
                    )
                )
    except Exception:
        pass

    return metadata


def _check_tls_config(
    host: str,
    port: int,
    timeout: float,
    url: str,
    findings: List[Finding],
    counter: List[int],
) -> None:
    """Inspect TLS protocol version and certificate expiration on localhost."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                proto = tls_sock.version() or "Unknown"
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"TLS-{counter[0]:03d}",
                category="TLS Configuration",
                title="TLS certificate verification failed",
                severity="Medium",
                target=url,
                evidence=str(exc),
                impact="Untrusted or self-signed certificates prevent clients from verifying server identity.",
                remediation="Use a certificate signed by a trusted CA in staging/production environments.",
            )
        )
        return
    except OSError as exc:
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"TLS-{counter[0]:03d}",
                category="TLS Configuration",
                title="Could not inspect TLS handshake",
                severity="Info",
                target=url,
                evidence=str(exc),
                impact="TLS version and certificate checks could not be completed.",
                remediation="Verify HTTPS is enabled and listening on the specified port.",
            )
        )
        return

    if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"TLS-{counter[0]:03d}",
                category="TLS Configuration",
                title=f"Deprecated TLS protocol negotiated: {proto}",
                severity="High",
                target=url,
                evidence=f"Server negotiated {proto} on {host}:{port}.",
                impact="Legacy TLS/SSL versions suffer from known cryptographic weaknesses.",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 or TLS 1.3.",
            )
        )

    not_after = cert.get("notAfter") if cert else None
    if not_after:
        expiry = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
        days_left = (expiry - dt.datetime.now(dt.timezone.utc)).days
        if days_left < 0:
            counter[0] += 1
            findings.append(
                Finding(
                    finding_id=f"TLS-{counter[0]:03d}",
                    category="TLS Configuration",
                    title="TLS certificate has expired",
                    severity="High",
                    target=url,
                    evidence=f"Certificate expired on {not_after}.",
                    impact="Clients will reject connections or warn users against trusting the site.",
                    remediation="Renew and install a valid TLS certificate immediately.",
                )
            )
        elif days_left < 30:
            counter[0] += 1
            findings.append(
                Finding(
                    finding_id=f"TLS-{counter[0]:03d}",
                    category="TLS Configuration",
                    title=f"TLS certificate expires soon ({days_left} days left)",
                    severity="Low",
                    target=url,
                    evidence=f"Certificate notAfter: {not_after}",
                    impact="An expired certificate causes service outages and trust warnings.",
                    remediation="Renew the certificate and automate renewal (e.g., ACME).",
                )
            )


def audit_inventory_file(
    inventory_path: pathlib.Path,
    baseline: Dict[str, dict],
    findings: List[Finding],
    counter: List[int],
) -> int:
    """Audit an offline JSON software inventory for outdated versions."""
    items = json.loads(inventory_path.read_text(encoding="utf-8"))
    if not isinstance(items, list):
        raise ValueError("Inventory file must contain a JSON array of {name, version} objects.")
    checked = 0
    for item in items:
        name = str(item.get("name", "")).strip()
        version = str(item.get("version", "")).strip()
        if not name or not version:
            continue
        checked += 1
        check_software_version(
            name,
            version,
            f"inventory:{inventory_path.name}",
            baseline,
            findings,
            counter,
            "Software inventory",
        )
    return checked


def build_demo_findings(baseline: Dict[str, dict]) -> Tuple[List[Finding], Dict[str, object]]:
    """Generate a realistic offline sample assessment for learning/demo purposes."""
    findings: List[Finding] = []
    counter = [0]

    # Simulated localhost open port findings
    for port in (21, 80, 3306, 8080):
        info = COMMON_PORTS[port]
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"PORT-{counter[0]:03d}",
                category="Open Port / Service",
                title=f"Open port {port} ({info['service']}): {info['issue']}",
                severity=info["severity"],
                target=f"127.0.0.1:{port}",
                evidence=f"127.0.0.1:{port} ({info['service']}) is simulated as open.",
                impact=info["impact"],
                remediation=info["remediation"],
            )
        )

    # Simulated missing headers & weak configs
    for hdr in ("content-security-policy", "x-content-type-options", "x-frame-options"):
        sev, impact, remediation = REQUIRED_SECURITY_HEADERS[hdr]
        counter[0] += 1
        findings.append(
            Finding(
                finding_id=f"HDR-{counter[0]:03d}",
                category="HTTP Security Headers",
                title=f"Missing '{hdr}' header",
                severity=sev,
                target="http://127.0.0.1:8080",
                evidence=f"Simulated response lacked '{hdr}'.",
                impact=impact,
                remediation=remediation,
                reference="https://owasp.org/www-project-secure-headers/",
            )
        )

    # Simulated outdated software checks against the real baseline file
    for name, version in [("Apache", "2.4.49"), ("PHP", "7.4.33"), ("jQuery", "3.3.1"), ("Redis", "6.2.1")]:
        check_software_version(
            name, version, "http://127.0.0.1:8080 (demo)", baseline, findings, counter, "Demo banner"
        )

    metadata = {
        "mode": "demo (simulated offline dataset — no network traffic sent)",
        "open_ports": [21, 80, 3306, 8080],
    }
    return findings, metadata


def summarize_findings(findings: List[Finding]) -> Dict[str, object]:
    """Compute counts by severity and an overall risk posture label."""
    counts = {level: 0 for level in ("Critical", "High", "Medium", "Low", "Info")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    if counts["Critical"] > 0:
        posture = "Critical Risk"
    elif counts["High"] > 0:
        posture = "High Risk"
    elif counts["Medium"] > 0:
        posture = "Moderate Risk"
    elif counts["Low"] > 0:
        posture = "Low Risk"
    else:
        posture = "Clean / Informational"

    return {
        "total_findings": len(findings),
        "severity_counts": counts,
        "overall_posture": posture,
    }


def write_reports(
    out_dir: pathlib.Path,
    target_label: str,
    findings: List[Finding],
    metadata: Dict[str, object],
) -> Dict[str, pathlib.Path]:
    """Write JSON, Markdown, and HTML assessment reports."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    summary = summarize_findings(sorted_findings)
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    report_data = {
        "tool": "Defensive Local Vulnerability & Configuration Auditor",
        "generated_at_utc": timestamp,
        "target": target_label,
        "metadata": metadata,
        "summary": summary,
        "findings": [dataclasses.asdict(f) for f in sorted_findings],
    }

    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    html_path = out_dir / "report.html"

    json_path.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
    md_path.write_text(_render_markdown(report_data), encoding="utf-8")
    html_path.write_text(_render_html(report_data), encoding="utf-8")

    return {"json": json_path, "markdown": md_path, "html": html_path}


def _render_markdown(report: dict) -> str:
    counts = report["summary"]["severity_counts"]
    lines = [
        "# Vulnerability Assessment Report",
        "",
        f"- **Generated (UTC):** {report['generated_at_utc']}",
        f"- **Target:** `{report['target']}`",
        f"- **Overall Posture:** **{report['summary']['overall_posture']}**",
        f"- **Total Findings:** {report['summary']['total_findings']}",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['Critical']} | {counts['High']} | {counts['Medium']} | {counts['Low']} | {counts['Info']} |",
        "",
        "## Detailed Findings",
        "",
    ]

    if not report["findings"]:
        lines.append("No issues were detected by the checks performed.")
    else:
        for f in report["findings"]:
            lines.extend(
                [
                    f"### [{f['severity']}] {f['finding_id']} — {f['title']}",
                    f"- **Category:** {f['category']}",
                    f"- **Target:** `{f['target']}`",
                    f"- **Evidence:** {f['evidence']}",
                    f"- **Impact:** {f['impact']}",
                    f"- **Remediation:** {f['remediation']}",
                ]
            )
            if f.get("reference"):
                lines.append(f"- **Reference:** {f['reference']}")
            lines.append("")

    return "\n".join(lines) + "\n"


def _render_html(report: dict) -> str:
    counts = report["summary"]["severity_counts"]
    colors = {
        "Critical": "#b91c1c",
        "High": "#dc2626",
        "Medium": "#d97706",
        "Low": "#2563eb",
        "Info": "#4b5563",
    }

    rows = []
    for f in report["findings"]:
        sev = f["severity"]
        badge_color = colors.get(sev, "#4b5563")
        ref_html = (
            f'<br><a href="{html.escape(f["reference"])}" target="_blank" rel="noopener">Reference</a>'
            if f.get("reference")
            else ""
        )
        rows.append(
            f"""
            <tr>
              <td><code>{html.escape(f['finding_id'])}</code></td>
              <td><span class="badge" style="background:{badge_color}">{html.escape(sev)}</span></td>
              <td><strong>{html.escape(f['title'])}</strong><br><small>{html.escape(f['category'])} &bull; {html.escape(f['target'])}</small></td>
              <td>{html.escape(f['evidence'])}</td>
              <td>{html.escape(f['remediation'])}{ref_html}</td>
            </tr>"""
        )

    table_body = "\n".join(rows) if rows else '<tr><td colspan="5">No findings detected.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Vulnerability Assessment Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #1f2937; background: #f9fafb; }}
    h1 {{ margin-bottom: 0.25rem; }}
    .meta {{ color: #4b5563; margin-bottom: 1.5rem; }}
    .cards {{ display: flex; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 1.5rem; }}
    .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 0.75rem 1.25rem; min-width: 100px; }}
    .card .num {{ font-size: 1.5rem; font-weight: 700; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; overflow: hidden; }}
    th, td {{ text-align: left; padding: 0.75rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; font-size: 0.92rem; }}
    th {{ background: #f3f4f6; }}
    .badge {{ color: #fff; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.78rem; font-weight: 600; display: inline-block; }}
    .note {{ margin-top: 1.5rem; font-size: 0.85rem; color: #6b7280; }}
  </style>
</head>
<body>
  <h1>Vulnerability Assessment Report</h1>
  <div class="meta">
    Generated: {html.escape(report['generated_at_utc'])} &bull;
    Target: <code>{html.escape(report['target'])}</code> &bull;
    Posture: <strong>{html.escape(report['summary']['overall_posture'])}</strong>
  </div>
  <div class="cards">
    <div class="card"><div>Critical</div><div class="num" style="color:{colors['Critical']}">{counts['Critical']}</div></div>
    <div class="card"><div>High</div><div class="num" style="color:{colors['High']}">{counts['High']}</div></div>
    <div class="card"><div>Medium</div><div class="num" style="color:{colors['Medium']}">{counts['Medium']}</div></div>
    <div class="card"><div>Low</div><div class="num" style="color:{colors['Low']}">{counts['Low']}</div></div>
    <div class="card"><div>Info</div><div class="num" style="color:{colors['Info']}">{counts['Info']}</div></div>
  </div>
  <table>
    <thead>
      <tr><th>ID</th><th>Severity</th><th>Finding</th><th>Evidence</th><th>Remediation</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
  <p class="note">Educational defensive audit only — read-only checks performed against localhost or offline data. Always verify software advisories against official vendor sources or NVD/OSV.</p>
</body>
</html>
"""


def print_console_summary(findings: List[Finding], target_label: str, paths: Dict[str, pathlib.Path]) -> None:
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    summary = summarize_findings(sorted_findings)
    counts = summary["severity_counts"]

    print("=" * 68)
    print("  Defensive Local Vulnerability & Configuration Auditor")
    print("=" * 68)
    print(f"  Target  : {target_label}")
    print(f"  Posture : {summary['overall_posture']} ({summary['total_findings']} findings)")
    print(
        f"  Counts  : Critical={counts['Critical']}  High={counts['High']}  "
        f"Medium={counts['Medium']}  Low={counts['Low']}  Info={counts['Info']}"
    )
    print("-" * 68)

    for f in sorted_findings:
        print(f"  [{f.severity:<8}] {f.finding_id:<9} {f.title}")
        print(f"             Fix: {f.remediation}")

    print("-" * 68)
    print("  Reports written:")
    for fmt, p in paths.items():
        print(f"    - {fmt.upper():<8}: {p}")
    print("=" * 68)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Safe, loopback-only defensive vulnerability & configuration auditor."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run an offline simulated audit (no network calls) to explore report output.",
    )
    parser.add_argument(
        "--host",
        help="Localhost address to check common TCP ports (must resolve to loopback: 127.0.0.1 / ::1).",
    )
    parser.add_argument(
        "--ports",
        help="Comma-separated list of ports to check (default: common service ports).",
    )
    parser.add_argument(
        "--url",
        help="Local web app URL to audit (e.g., http://127.0.0.1:8000). Must resolve to loopback.",
    )
    parser.add_argument(
        "--inventory",
        type=pathlib.Path,
        help="Path to a JSON file listing [{'name': '...', 'version': '...'}] for offline version auditing.",
    )
    parser.add_argument(
        "--baseline",
        type=pathlib.Path,
        default=pathlib.Path(__file__).with_name("known_outdated.json"),
        help="Path to the outdated-software baseline JSON file.",
    )
    parser.add_argument(
        "--output-dir",
        type=pathlib.Path,
        default=pathlib.Path(__file__).with_name("reports"),
        help="Directory where JSON, Markdown, and HTML reports are saved.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Socket/HTTP timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--insecure-local-tls",
        action="store_true",
        help="Allow self-signed TLS certificates when auditing local https://localhost dev servers.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    baseline = load_version_baseline(args.baseline)

    if not any([args.demo, args.host, args.url, args.inventory]):
        print("No target specified. Run with --demo, --host 127.0.0.1, --url http://127.0.0.1:8000, or --inventory sample_inventory.json.")
        return 1

    findings: List[Finding] = []
    counter = [0]
    metadata: Dict[str, object] = {}
    target_parts: List[str] = []

    try:
        if args.demo:
            findings, metadata = build_demo_findings(baseline)
            target_parts.append("demo-localhost")
        else:
            if args.host:
                ports = (
                    [int(p.strip()) for p in args.ports.split(",") if p.strip().isdigit()]
                    if args.ports
                    else sorted(COMMON_PORTS.keys())
                )
                ports = [p for p in ports if 1 <= p <= 65535]
                open_ports = scan_localhost_ports(args.host, ports, args.timeout, baseline, findings, counter)
                metadata["open_ports"] = open_ports
                target_parts.append(f"host:{args.host}")

            if args.url:
                web_meta = audit_web_url(
                    args.url,
                    args.timeout,
                    baseline,
                    findings,
                    counter,
                    verify_tls=not args.insecure_local_tls,
                )
                metadata["web"] = web_meta
                target_parts.append(args.url)

            if args.inventory:
                checked_count = audit_inventory_file(args.inventory, baseline, findings, counter)
                metadata["inventory_items_checked"] = checked_count
                target_parts.append(f"inventory:{args.inventory.name}")

    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    target_label = " | ".join(target_parts)
    paths = write_reports(args.output_dir, target_label, findings, metadata)
    print_console_summary(findings, target_label, paths)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
