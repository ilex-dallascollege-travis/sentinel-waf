# Sentinel-WAF
### Lightweight Web Application Firewall | Reverse Proxy | Automated Red-Team Testing

<p align="center">
  <strong>Application Security • Threat Detection • Traffic Inspection • Adversarial Testing</strong>
</p>

---

## Project Overview

**Sentinel-WAF** is a lightweight, zero-third-party-dependency Web Application Firewall (WAF) implemented in Python. It operates as a reverse proxy, inspecting incoming HTTP traffic before forwarding permitted requests to an upstream web application.

The project combines a defensive traffic-inspection engine with an automated five-phase Red-Team testing suite designed to evaluate detection accuracy, enforcement behavior, and recovery mechanisms under simulated adversarial conditions.

The system is designed to identify and mitigate common web application threats, enforce request-rate policies, temporarily isolate abusive IP addresses, and generate structured security telemetry for subsequent analysis.

**Primary Objective:** Demonstrate how a self-contained Python security gateway can provide an additional defensive layer between an internet-facing application and incoming HTTP traffic.

**Protected Application:** [ilextravis.pages.dev](https://ilextravis.pages.dev)

---

## System Architecture

Sentinel-WAF uses a reverse-proxy architecture to inspect incoming requests before they reach the upstream application.

```text
                  CLIENT / REQUEST SOURCE
                           |
                           v
              +---------------------------+
              |       SENTINEL-WAF        |
              |     Reverse Proxy         |
              |    127.0.0.1:8080         |
              +---------------------------+
                           |
             +-------------+-------------+
             |             |             |
             v             v             v
       IP Jail &      Deep Signature   Security
       Rate Limiter   Inspection       Headers
             |             |             |
             +-------------+-------------+
                           |
                           v
                  Request Evaluation
                           |
                 +---------+---------+
                 |                   |
                 v                   v
              BLOCKED              ALLOWED
                 |                   |
                 v                   v
           HTTP 403 / 429      Upstream Origin
           Threat Logging     ilextravis.pages.dev
                                     |
                                     v
                              HTTP Response
                                     |
                                     v
                              Client Response
```

### Core Components

| Component | Responsibility |
|---|---|
| `waf_proxy.py` | Main reverse-proxy engine, request inspection, response handling, and security-header management |
| `core/limiter.py` | IP-based request tracking, token-bucket rate limiting, and temporary IP isolation |
| `core/rules.py` | Request normalization, signature inspection, and threat classification |
| `logs/threats.jsonl` | Structured JSON Lines security telemetry |
| `redteam/red_team_suite.py` | Automated adversarial testing and defensive validation |

---

## Security Rule Catalog

Sentinel-WAF implements a rule-based inspection engine covering several common web application attack categories.

| Rule ID | Threat Category | Severity | Enforcement |
|---|---|---|---|
| `WAF-101` | Path Traversal (single and double encoded) | HIGH | `403 Forbidden` + Strike |
| `WAF-201` | SQL Injection (query parameters and POST bodies) | CRITICAL | `403 Forbidden` + Strike |
| `WAF-301` | Reflected Cross-Site Scripting (XSS) | HIGH | `403 Forbidden` + Strike |
| `WAF-401` | Operating System Command Injection | CRITICAL | `403 Forbidden` + Strike |
| `WAF-501` | Sensitive Resource Reconnaissance | MEDIUM | `403 Forbidden` + Strike |
| `WAF-601` | Offensive Scanner Detection | HIGH | `403 Forbidden` + Strike |
| `WAF-701` | Token-Bucket Rate Limit Violation | MEDIUM | `429 Too Many Requests` + Strike |
| `WAF-801` | Automatic IP Jail Enforcement | CRITICAL | `403 Forbidden` + `Retry-After` |

### Detection Capabilities

**1. Path Traversal Detection**

Identifies suspicious directory traversal attempts, including single-encoded and double-encoded path representations.

**2. SQL Injection Detection**

Inspects query parameters and POST request bodies for signatures associated with SQL injection attempts.

**3. Cross-Site Scripting Detection**

Identifies suspicious reflected XSS payload patterns within incoming requests.

**4. Command Injection Detection**

Inspects request data for patterns associated with operating system command injection.

**5. Sensitive Resource Reconnaissance**

Detects requests targeting sensitive application resources and administrative paths, including:

- `/.env`
- `/.git`
- `/wp-admin`

**6. Offensive Scanner Identification**

Recognizes configured scanner signatures associated with tools such as:

- `sqlmap`
- `nikto`
- `nmap`

**7. Rate Limiting & IP Jail**

Uses token-bucket rate limiting and strike-based enforcement to manage abusive request sources.

Configured automatic isolation policy:

- Four strikes within 60 seconds.
- Temporary IP ban lasting 30 seconds.
- Automatic recovery following expiration.

---

## Automated Red-Team Verification

Sentinel-WAF includes an automated five-phase adversarial testing suite designed to validate its defensive controls.

The testing framework evaluates the WAF against representative malicious request patterns and verifies whether the expected security responses are enforced.

### Test Coverage

| Test Category | Validation Objective |
|---|---|
| Security Headers | Verify security-header injection and deduplication |
| SQL Injection | Validate malicious query detection and blocking |
| Path Traversal | Test double-encoded traversal detection |
| Cross-Site Scripting | Validate XSS signature enforcement |
| Command Injection | Test malicious POST-body detection |
| IP Jail | Verify strike accumulation and temporary isolation |
| Recovery Mechanism | Validate automatic unjailing after expiration |
| Reconnaissance | Verify sensitive-resource request blocking |
| Scanner Detection | Validate configured scanner signature detection |
| HTTP Flood | Evaluate rate limiting and escalation behavior |

### Running the Verification Suite

**Terminal 1 — Start Sentinel-WAF**

```powershell
python waf_proxy.py
```

**Terminal 2 — Execute the Red-Team Suite**

```powershell
python redteam\red_team_suite.py
```

### Recorded Verification Result

<pre>
10/10 (100.0%) -> PASS
</pre>

The recorded test run passed all ten reported validation categories, including:

- Security-header deduplication.
- SQL injection detection.
- Double-encoded path traversal.
- XSS detection.
- POST-body command injection.
- IP jail enforcement.
- Automatic 30-second recovery.
- Reconnaissance and scanner blocking.
- HTTP flood escalation.

*Results represent the documented test run and should not be interpreted as proof of complete protection against all attack techniques or production environments.*

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and security logic |
| Python Standard Library | HTTP handling, networking, data processing, and logging |
| HTTP / HTTPS | Reverse-proxy communication |
| JSONL | Structured threat-event logging |
| PowerShell | Local development and test execution |
| Automated Red-Team Suite | Security validation and regression testing |

**Dependency Philosophy:** The core implementation is designed to operate without third-party Python package dependencies.

---

## Project Objectives

Sentinel-WAF demonstrates several important areas of practical cybersecurity engineering:

1. **Defensive Architecture:** Building a reverse-proxy security layer between clients and an upstream application.
2. **Threat Detection:** Implementing signature-based request inspection and normalization.
3. **Traffic Management:** Developing token-bucket rate limiting and automated IP isolation.
4. **Security Telemetry:** Recording structured threat events for monitoring and analysis.
5. **Adversarial Validation:** Developing automated tests to evaluate defensive behavior.
6. **System Reliability:** Testing enforcement, recovery, and response-handling mechanisms.

---

## Future Development

Potential areas for continued development include:

- Expanded request-normalization and inspection coverage.
- Configurable security policies and rule severity levels.
- Enhanced threat telemetry and event analytics.
- Persistent IP reputation and enforcement records.
- Improved HTTP protocol compatibility.
- TLS termination and secure upstream communication.
- Performance benchmarking under concurrent traffic.
- Interactive security monitoring dashboard.
- Expanded automated regression and adversarial testing.

---

## Disclaimer

Sentinel-WAF is an independent cybersecurity engineering and research project developed for educational, defensive, and experimental purposes.

The automated Red-Team suite is intended for authorized testing within controlled environments. Testing against external systems should only be performed with appropriate authorization.

This project is not a guarantee of complete protection against web application vulnerabilities. Its security capabilities should be independently evaluated before any production deployment.

---

**Project:** Sentinel-WAF  
**Category:** Cybersecurity / Application Security  
**Implementation:** Python  
**Status:** Functional Prototype / Continued Development  
**Author:** Ilex Travis
