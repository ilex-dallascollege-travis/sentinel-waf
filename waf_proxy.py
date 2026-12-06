# waf_proxy.py — Multi-threaded HTTP Reverse Proxy & WAF Core

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, request
import config

# Hop-by-hop headers that must not be forwarded across a proxy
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
        target_url = f"{config.UPSTREAM_URL.rstrip('/')}{self.path}"

        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else None

        # Stage 2 & 3 security inspection hooks will plug in right here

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

    def _relay_response(self, status_code: int, headers, payload: bytes):
        self.send_response(status_code)

        # Forward upstream headers without server banner leaks or duplicate lengths
        skip = HOP_BY_HOP | {"server", "date", "content-length", "content-encoding"}
        for key, value in headers:
            if key.lower() not in skip:
                self.send_header(key, value)

        # Inject hardened security headers on every response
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
    print("[*] Press Ctrl+C to shut down.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Sentinel-WAF stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run()