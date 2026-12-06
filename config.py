# config.py — Central configuration for Sentinel-WAF

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8080

# Live upstream target protected by Sentinel-WAF
UPSTREAM_URL = "https://ilextravis.pages.dev"

# Hardened security headers injected onto every proxied response
SECURITY_HEADERS = {
    "X-Protected-By": "Sentinel-WAF/1.0",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}