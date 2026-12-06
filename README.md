\# Sentinel-WAF



A zero-dependency Python \*\*Web Application Firewall (WAF)\*\* reverse proxy paired with an automated 5-phase \*\*Red-Team Exploit Suite\*\*. Built to inspect, rate-limit, and harden live HTTP traffic in front of \[ilextravis.pages.dev](https://ilextravis.pages.dev).



\## Architecture



```text

Client / Attacker

│

▼

Sentinel-WAF Proxy (127.0.0.1:8080)

├── 1. IP Jail \& Token-Bucket Rate Limiter (core/limiter.py)

├── 2. Double-URL-Decode + Deep Signature Engine (core/rules.py)

├── 3. Structured JSONL Threat Telemetry (logs/threats.jsonl)

└── 4. Security Header Injection \& Deduplication (waf\_proxy.py)

│

▼ (Allowed traffic only)

Upstream Origin (https://ilextravis.pages.dev)



\## Security Rule Catalog



| Rule ID | Category | Severity | Enforcement |

| :--- | :--- | :--- | :--- |

| `WAF-101` | Path Traversal (single \& double-encoded) | HIGH | `403 Forbidden` + Strike |

| `WAF-201` | SQL Injection (query \& POST body) | CRITICAL | `403 Forbidden` + Strike |

| `WAF-301` | Reflected XSS Payloads | HIGH | `403 Forbidden` + Strike |

| `WAF-401` | OS Command Injection | CRITICAL | `403 Forbidden` + Strike |

| `WAF-501` | Sensitive Recon (`/.env`, `/.git`, `/wp-admin`) | MEDIUM | `403 Forbidden` + Strike |

| `WAF-601` | Offensive Scanners (`sqlmap`, `nikto`, `nmap`) | HIGH | `403 Forbidden` + Strike |

| `WAF-701` | Token-Bucket Rate Limit Exceeded | MEDIUM | `429 Too Many Requests` + Strike |

| `WAF-801` | Automatic IP Jail (4 strikes in 60s → 30s ban) | CRITICAL | `403 Forbidden` + `Retry-After` |



\## Quick Start \& Automated Red-Team Verification



1\. \*\*Start the WAF proxy\*\* (Terminal 1):

powershell

python waf\_proxy.py



2\. \*\*Run the 5-phase offensive test harness\*\* (Terminal 2):

powershell

python redteam\\red\_team\_suite.py



3\. \*\*Verified Result:\*\* `10/10 (100.0%) -> PASS` across header deduplication, SQLi, double-encoded path traversal, XSS, POST-body command injection, IP jail enforcement, 30-second auto-unjail recovery, recon/scanner blocks, and volumetric HTTP flood escalation.

