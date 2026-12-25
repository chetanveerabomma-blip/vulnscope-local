#!/usr/bin/env python3
"""
Local Web Dashboard for the Defensive Vulnerability & Configuration Auditor.

Serves a zero-dependency web UI strictly bound to 127.0.0.1 and exposes
JSON API endpoints that reuse the read-only, loopback-only checks from
vuln_scanner.py.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import http.server
import json
import mimetypes
import pathlib
import sys
from typing import Dict, List

import vuln_scanner as scanner


BASE_DIR = pathlib.Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
BASELINE_PATH = BASE_DIR / "known_outdated.json"
REPORTS_DIR = BASE_DIR / "reports"
MAX_BODY_BYTES = 256 * 1024

# Note: Self-auditing security headers for the dashboard itself.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


def run_scan_request(payload: dict) -> dict:
    """Execute a safe, loopback-only audit based on a JSON request payload."""
    mode = str(payload.get("mode", "demo")).strip().lower()
    baseline = scanner.load_version_baseline(BASELINE_PATH)

    findings: List[scanner.Finding] = []
    counter = [0]
    metadata: Dict[str, object] = {}
    target_parts: List[str] = []

    if mode == "demo":
        findings, metadata = scanner.build_demo_findings(baseline)
        target_parts.append("demo-localhost")

    elif mode == "ports":
        host = str(payload.get("host", "127.0.0.1")).strip() or "127.0.0.1"
        raw_ports = str(payload.get("ports", "")).strip()
        timeout = _clamp_timeout(payload.get("timeout", 0.5))

        if raw_ports:
            ports = []
            for item in raw_ports.split(","):
                item = item.strip()
                if not item.isdigit():
                    raise ValueError(f"Invalid port value: '{item}'. Use comma-separated numbers (1-65535).")
                port_num = int(item)
                if not (1 <= port_num <= 65535):
                    raise ValueError(f"Port {port_num} is out of range (1-65535).")
                ports.append(port_num)
            if len(ports) > 64:
                raise ValueError("Please limit custom port checks to 64 ports per run.")
            ports = sorted(set(ports))
        else:
            ports = sorted(scanner.COMMON_PORTS.keys())

        open_ports = scanner.scan_localhost_ports(host, ports, timeout, baseline, findings, counter)
        metadata["open_ports"] = open_ports
        metadata["ports_checked"] = len(ports)
        target_parts.append(f"host:{host}")

    elif mode == "web":
        url = str(payload.get("url", "")).strip()
        if not url:
            raise ValueError("Please enter a localhost URL such as http://127.0.0.1:8000.")
        timeout = _clamp_timeout(payload.get("timeout", 2.0))
        insecure_local_tls = bool(payload.get("insecure_local_tls", False))
        web_meta = scanner.audit_web_url(
            url,
            timeout,
            baseline,
            findings,
            counter,
            verify_tls=not insecure_local_tls,
        )
        metadata["web"] = web_meta
        target_parts.append(url)

    elif mode == "inventory":
        items = payload.get("items", [])
        if not isinstance(items, list):
            raise ValueError("Inventory items must be a JSON array of {name, version} objects.")
        if len(items) > 200:
            raise ValueError("Please limit inventory checks to 200 items per run.")
        checked = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            version = str(item.get("version", "")).strip()
            if not name or not version:
                continue
            checked += 1
            scanner.check_software_version(
                name,
                version,
                "software-inventory",
                baseline,
                findings,
                counter,
                "Submitted inventory",
            )
        if checked == 0:
            raise ValueError("Add at least one software item with both a name and version.")
        metadata["inventory_items_checked"] = checked
        target_parts.append(f"inventory ({checked} items)")

    else:
        raise ValueError(f"Unsupported scan mode: '{mode}'. Use demo, ports, web, or inventory.")

    target_label = " | ".join(target_parts)
    sorted_findings = sorted(
        findings,
        key=lambda f: scanner.SEVERITY_ORDER.get(f.severity, 0),
        reverse=True,
    )
    summary = scanner.summarize_findings(sorted_findings)
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    report_data = {
        "tool": "Defensive Local Vulnerability & Configuration Auditor",
        "mode": mode,
        "generated_at_utc": timestamp,
        "target": target_label,
        "metadata": metadata,
        "summary": summary,
        "findings": [dataclasses.asdict(f) for f in sorted_findings],
    }

    # Also persist the latest report files in reports/
    scanner.write_reports(REPORTS_DIR, target_label, sorted_findings, metadata)

    return {
        "report": report_data,
        "exports": {
            "markdown": scanner._render_markdown(report_data),
            "html": scanner._render_html(report_data),
        },
    }


def _clamp_timeout(raw_value: object) -> float:
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return 1.0
    return max(0.2, min(val, 5.0))


class AuditorRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving static dashboard assets and local audit APIs."""

    server_version = "LocalAuditor"
    sys_version = ""

    def end_headers(self) -> None:
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        super().end_headers()

    def _send_json(self, status_code: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/") or "index.html"
        file_path = (WEB_DIR / clean).resolve()

        # Prevent path traversal outside web/
        if not str(file_path).startswith(str(WEB_DIR.resolve())) or not file_path.is_file():
            self._send_json(404, {"error": "Not found"})
            return

        mime_type, _ = mimetypes.guess_type(str(file_path))
        if not mime_type:
            mime_type = "application/octet-stream"
        if mime_type.startswith("text/") or mime_type in ("application/javascript", "application/json"):
            mime_type += "; charset=utf-8"

        content = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "scope": "loopback-only (127.0.0.1 / ::1 / localhost)",
                    "common_ports": sorted(scanner.COMMON_PORTS.keys()),
                },
            )
            return

        if path == "/api/baseline":
            baseline = scanner.load_version_baseline(BASELINE_PATH)
            items = [
                {
                    "key": key,
                    "display_name": entry["display_name"],
                    "min_safe_version": entry["min_safe_version"],
                    "severity": entry["severity"],
                    "reference": entry.get("reference", ""),
                }
                for key, entry in sorted(baseline.items())
            ]
            self._send_json(200, {"software": items})
            return

        if path == "/":
            self._serve_static("index.html")
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/api/scan":
            self._send_json(404, {"error": "Unknown API endpoint"})
            return

        raw_len = self.headers.get("Content-Length")
        if not raw_len or not raw_len.isdigit():
            self._send_json(400, {"error": "Missing or invalid Content-Length header."})
            return

        length = int(raw_len)
        if length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "Request body too large."})
            return

        try:
            body = self.rfile.read(length).decode("utf-8")
            payload = json.loads(body) if body else {}
            if not isinstance(payload, dict):
                raise ValueError("Request body must be a JSON object.")
            result = run_scan_request(payload)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON payload."})
            return
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        except Exception as exc:
            self._send_json(500, {"error": f"Internal error while running audit: {exc}"})
            return

        self._send_json(200, result)

    def log_message(self, fmt: str, *args) -> None:
        # Concise console logging without cluttering output
        sys.stdout.write(f"[web] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description="Start the local Vulnerability Auditor web dashboard.")
    parser.add_argument("--port", type=int, default=8080, help="Local port to bind on 127.0.0.1 (default: 8080).")
    args = parser.parse_args()

    if not WEB_DIR.is_dir():
        print(f"Error: web directory not found at {WEB_DIR}", file=sys.stderr)
        return 1

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), AuditorRequestHandler)
    print("=" * 64)
    print("  Defensive Vulnerability & Configuration Auditor — Web UI")
    print("=" * 64)
    print(f"  Open in browser : http://127.0.0.1:{args.port}")
    print("  Scope           : Loopback only (127.0.0.1 / ::1 / localhost)")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 64)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
