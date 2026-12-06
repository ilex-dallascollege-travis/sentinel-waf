# config.py — Central configuration for Sentinel-WAF

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8080

# Live upstream target protected by Sentinel-WAF
UPSTREAM_URL = "https://ilextravis.pages.dev"

# Stage 3: Token-bucket rate limiting & automatic IP Jail
RATE_LIMIT_BURST = 10            # Max rapid requests allowed in a single burst
RATE_LIMIT_REFILL_PER_SEC = 0.5  # Refill speed (1 token every 2 seconds)
STRIKE_WINDOW_SEC = 60           # Rolling window for counting repeat offenses
JAIL_THRESHOLD = 4               # Violations inside window before auto-ban
JAIL_DURATION_SEC = 30           # Auto-ban duration in seconds

# Hardened security headers injected onto every proxied response
SECURITY_HEADERS = {
    "X-Protected-By": "Sentinel-WAF/1.0",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}