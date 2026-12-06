# waf_proxy.py — Multi-threaded HTTP Reverse Proxy & WAF Core (Stage 2)

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib import error, request
import uuid

import config
from core.rules import InspectionResult, inspect_request

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

THREAT_LOG_PATH = os.path.join("logs", "threats.jsonl")


def log_threat(client_ip: str, method: str, path: str, user_agent: str, verdict: InspectionResult) -> str:
    """Append a structured JSON threat event to logs/threats.jsonl and return an incident ID."""
    os.makedirs("logs", exist_ok=True)
    incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "incident_id": incident_id,
        "client_ip": client_ip,
        "method": method,
        "path": path,
        "user_agent": user_agent,
        "rule_id": verdict.rule_id,
        "category": verdict.category,
        "severity": verdict.severity,
        "location": verdict.location,
        "matched": verdict.matched,
        "action": "BLOCKED",
    }

    with open(THREAT_LOG_PATH, "a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event) + "\n")

    print(
        f"[BLOCKED] {incident_id} | {verdict.severity} | {verdict.rule_id} "
        f"({verdict.category}) | {client_ip} -> {method} {path}"
    )
    return incident_id


class SentinelProxyHandler(BaseHTTPRequestHandler):
    server_version = "Sentinel-WAF/1.0"
    sys_version = ""

    def do_GET(self):
        self._handle_request("GET")

    def do_HEAD(self):
        self._handle_request("HEAD")

    def do_POST(self):
        self._handle_request("POST")

    def _handle_request(self, method: str):
        client_ip = self.client_address[0]
        user_agent = self.headers.get("User-Agent", "")

        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else None

        # Stage 2: Deep signature inspection before touching upstream
        verdict = inspect_request(self.path, self.headers, body)
        if verdict.blocked:
            incident_id = log_threat(client_ip, method, self.path, user_agent, verdict)
            self._send_block_response(incident_id, verdict)
            return

        # Stage 3 rate limiter & IP jail will hook in right here

        target_url = f"{config.UPSTREAM_URL.rstrip('/')}{self.path}"

        forward_headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in HOP_BY_HOP
            and k.lower() not in {"host", "accept-encoding"}
        }
        forward_headers["Accept-Encoding"] = "identity"
        forward_headers["X-Forwarded-For"] = client_ip
        forward_headers.setdefault("User-Agent", "Sentinel-WAF-Proxy/1.0")

        req = request.Request(
            target_url, data=body, headers=forward_headers, method=method
        )

        try:
            with request.urlopen(req, timeout=10) as upstream_resp:
                self._relay_response(
                    upstream_resp.status,
                    upstream_resp.getheaders(),
                    upstream_resp.read() if method != "HEAD" else b"",
                )
        except error.HTTPError as http_err:
            self._relay_response(
                http_err.code,
                http_err.headers.items(),
                http_err.read() if method != "HEAD" else b"",
            )
        except error.URLError as conn_err:
            self.send_error(
                502, f"Sentinel-WAF Bad Gateway: Upstream unreachable ({conn_err.reason})"
            )

    def _send_block_response(self, incident_id: str, verdict: InspectionResult):
        payload = json.dumps(
            {
                "status": 403,
                "firewall": "Sentinel-WAF/1.0",
                "incident_id": incident_id,
                "rule_id": verdict.rule_id,
                "category": verdict.category,
                "severity": verdict.severity,
                "message": "Request blocked by Sentinel-WAF security policy.",
            },
            indent=2,
        ).encode("utf-8")

        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        for sec_key, sec_val in config.SECURITY_HEADERS.items():
            self.send_header(sec_key, sec_val)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _relay_response(self, status_code: int, headers, payload: bytes):
        self.send_response(status_code)

        skip = HOP_BY_HOP | {"server", "date", "content-length", "content-encoding"}
        for key, value in headers:
            if key.lower() not in skip:
                self.send_header(key, value)

        for sec_key, sec_val in config.SECURITY_HEADERS.items():
            self.send_header(sec_key, sec_val)

        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()

        if payload:
            self.wfile.write(payload)


def run():
    server = ThreadingHTTPServer(
        (config.LISTEN_HOST, config.LISTEN_PORT), SentinelProxyHandler
    )
    print(f"[+] Sentinel-WAF listening on http://{config.LISTEN_HOST}:{config.LISTEN_PORT}")
    print(f"[+] Protecting live upstream: {config.UPSTREAM_URL}")
    print("[+] Deep Inspection Engine: ACTIVE (SQLi, XSS, Traversal, CmdInj, Recon, Scanners)")
    print("[*] Press Ctrl+C to shut down.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Sentinel-WAF stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run()