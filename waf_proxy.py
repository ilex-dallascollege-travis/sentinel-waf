# waf_proxy.py — Multi-threaded HTTP Reverse Proxy & WAF Core (Stage 3)

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib import error, request
import uuid

import config
from core.limiter import RateLimiter
from core.rules import inspect_request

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

# Shared thread-safe rate limiter & IP jail instance across all proxy threads
rate_limiter = RateLimiter(
    burst=config.RATE_LIMIT_BURST,
    refill_per_sec=config.RATE_LIMIT_REFILL_PER_SEC,
    strike_window_sec=config.STRIKE_WINDOW_SEC,
    jail_threshold=config.JAIL_THRESHOLD,
    jail_duration_sec=config.JAIL_DURATION_SEC,
)


def log_threat(
    client_ip: str,
    method: str,
    path: str,
    user_agent: str,
    rule_id: str,
    category: str,
    severity: str,
    location: str,
    matched: str,
    action: str = "BLOCKED",
) -> str:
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
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "location": location,
        "matched": matched,
        "action": action,
    }

    with open(THREAT_LOG_PATH, "a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event) + "\n")

    print(
        f"[{action}] {incident_id} | {severity} | {rule_id} "
        f"({category}) | {client_ip} -> {method} {path}"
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

        # Stage 3: Check IP Jail & Token-Bucket Rate Limiter first
        limit = rate_limiter.check_request(client_ip)
        if not limit.allowed:
            action = "JAILED" if limit.status_code == 403 else "THROTTLED"
            detail = (
                f"Auto-banned for {limit.retry_after}s"
                if limit.status_code == 403
                else f"Strike {limit.strikes}/{config.JAIL_THRESHOLD}"
            )
            incident_id = log_threat(
                client_ip,
                method,
                self.path,
                user_agent,
                rule_id=limit.rule_id,
                category=limit.category,
                severity=limit.severity,
                location="rate-limiter",
                matched=detail,
                action=action,
            )
            message = (
                f"IP temporarily jailed by Sentinel-WAF. Retry after {limit.retry_after}s."
                if limit.status_code == 403
                else f"Rate limit exceeded. Retry after {limit.retry_after}s."
            )
            self._send_waf_json(
                status_code=limit.status_code,
                incident_id=incident_id,
                rule_id=limit.rule_id,
                category=limit.category,
                severity=limit.severity,
                message=message,
                retry_after=limit.retry_after,
            )
            return

        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else None

        # Stage 2: Deep signature inspection before touching upstream
        verdict = inspect_request(self.path, self.headers, body)
        if verdict.blocked:
            strikes, newly_jailed = rate_limiter.record_strike(client_ip)
            action = "JAILED" if newly_jailed else "BLOCKED"
            incident_id = log_threat(
                client_ip,
                method,
                self.path,
                user_agent,
                rule_id=verdict.rule_id,
                category=verdict.category,
                severity=verdict.severity,
                location=verdict.location,
                matched=verdict.matched,
                action=action,
            )
            msg = (
                f"Request blocked and IP jailed for {config.JAIL_DURATION_SEC}s due to repeated attacks."
                if newly_jailed
                else f"Request blocked by Sentinel-WAF security policy (strike {strikes}/{config.JAIL_THRESHOLD})."
            )
            self._send_waf_json(
                status_code=403,
                incident_id=incident_id,
                rule_id=verdict.rule_id,
                category=verdict.category,
                severity=verdict.severity,
                message=msg,
                retry_after=config.JAIL_DURATION_SEC if newly_jailed else None,
            )
            return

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

    def _send_waf_json(
        self,
        status_code: int,
        incident_id: str,
        rule_id: str,
        category: str,
        severity: str,
        message: str,
        retry_after: int | None = None,
    ):
        body_dict = {
            "status": status_code,
            "firewall": "Sentinel-WAF/1.0",
            "incident_id": incident_id,
            "rule_id": rule_id,
            "category": category,
            "severity": severity,
            "message": message,
        }
        if retry_after is not None:
            body_dict["retry_after_seconds"] = retry_after

        payload = json.dumps(body_dict, indent=2).encode("utf-8")

        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        for sec_key, sec_val in config.SECURITY_HEADERS.items():
            self.send_header(sec_key, sec_val)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _relay_response(self, status_code: int, headers, payload: bytes):
        self.send_response(status_code)

        # Deduplicate headers we control so Cloudflare's defaults never double up
        managed_headers = {k.lower() for k in config.SECURITY_HEADERS}
        skip = (
            HOP_BY_HOP
            | {"server", "date", "content-length", "content-encoding"}
            | managed_headers
        )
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
    print("[+] Deep Inspection Engine: ACTIVE")
    print(
        f"[+] Rate Limiter & IP Jail: ACTIVE "
        f"(burst={config.RATE_LIMIT_BURST}, refill={config.RATE_LIMIT_REFILL_PER_SEC}/s, "
        f"jail={config.JAIL_THRESHOLD} strikes -> {config.JAIL_DURATION_SEC}s ban)"
    )
    print("[*] Press Ctrl+C to shut down.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Sentinel-WAF stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run()