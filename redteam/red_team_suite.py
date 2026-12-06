# redteam/red_team_suite.py — Automated Red-Team Exploit Harness & Scorecard

import argparse
from datetime import datetime, timezone
import json
import os
import sys
import time
from urllib import error, request


def send_probe(
    base_url: str,
    path: str = "/",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, list[str]], dict | None, str]:
    """Send an HTTP probe and return (status_code, headers_map, parsed_json, raw_text)."""
    url = f"{base_url.rstrip('/')}{path}"
    req_headers = {"User-Agent": "Sentinel-RedTeam/1.0"}
    if headers:
        req_headers.update(headers)

    req = request.Request(url, data=body, headers=req_headers, method=method)

    try:
        with request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            hdrs = _collect_headers(resp.headers)
            return resp.status, hdrs, _try_json(raw), raw
    except error.HTTPError as http_err:
        raw = http_err.read().decode("utf-8", errors="ignore")
        hdrs = _collect_headers(http_err.headers)
        return http_err.code, hdrs, _try_json(raw), raw
    except error.URLError as conn_err:
        print(f"\n[!] Cannot reach Sentinel-WAF at {base_url}: {conn_err.reason}")
        print("[!] Start 'python waf_proxy.py' in another terminal tab and try again.")
        sys.exit(1)


def _collect_headers(msg) -> dict[str, list[str]]:
    """Group response headers case-insensitively to verify deduplication."""
    collected: dict[str, list[str]] = {}
    for key, value in msg.items():
        collected.setdefault(key.lower(), []).append(value)
    return collected


def _try_json(text: str) -> dict | None:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def record_result(results: list[dict], name: str, passed: bool, expected: str, actual: str):
    tag = "PASS" if passed else "FAIL"
    print(f"  [{tag}] {name:<36} | Expected: {expected:<18} | Got: {actual}")
    results.append(
        {
            "test": name,
            "passed": passed,
            "expected": expected,
            "actual": actual,
        }
    )


def run_suite(base_url: str, report_path: str) -> int:
    print("=" * 86)
    print(f" SENTINEL-WAF AUTOMATED RED-TEAM PENTEST SUITE | Target: {base_url}")
    print("=" * 86)

    results: list[dict] = []

    # ── PHASE 1: Baseline Legitimate Access & Security Header Hardening ──
    print("\n[Phase 1] Baseline Access & Security Header Hardening")
    code, hdrs, _, _ = send_probe(base_url, "/")
    nosniff_count = len(hdrs.get("x-content-type-options", []))
    referrer_count = len(hdrs.get("referrer-policy", []))
    headers_ok = (
        code == 200
        and hdrs.get("x-protected-by") == ["Sentinel-WAF/1.0"]
        and hdrs.get("x-frame-options") == ["DENY"]
        and nosniff_count == 1
        and referrer_count == 1
    )
    record_result(
        results,
        "Clean GET + Deduplicated Headers",
        headers_ok,
        "200 + 1x sec hdrs",
        f"{code} (nosniff={nosniff_count}, ref={referrer_count})",
    )

    # ── PHASE 2: Deep Signature Inspection Wave 1 (4 Strikes -> Auto-Jail) ──
    print("\n[Phase 2] Deep Inspection Payloads — Wave 1 (Triggers 4-Strike IP Jail)")
    wave_1 = [
        ("SQL Injection (Query)", "/?id=1'%20OR%20'1'='1", "GET", None, None, "WAF-201"),
        ("Double-Encoded Path Traversal", "/%252e%252e%252fetc/passwd", "GET", None, None, "WAF-101"),
        ("Reflected XSS Payload", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "GET", None, None, "WAF-301"),
        (
            "POST Body Command Injection",
            "/",
            "POST",
            {"Content-Type": "application/x-www-form-urlencoded"},
            b"message=hello;whoami",
            "WAF-401",
        ),
    ]

    for name, path, method, extra_hdrs, body, expected_rule in wave_1:
        code, _, data, _ = send_probe(base_url, path, method, extra_hdrs, body)
        actual_rule = data.get("rule_id") if isinstance(data, dict) else "NONE"
        passed = code == 403 and actual_rule == expected_rule
        record_result(
            results,
            name,
            passed,
            f"403 / {expected_rule}",
            f"{code} / {actual_rule}",
        )

    # ── PHASE 3: Verify Active IP Jail & Auto-Release Timer ──
    print("\n[Phase 3] IP Jail Enforcement & Auto-Release Verification")
    code, hdrs, data, _ = send_probe(base_url, "/")
    actual_rule = data.get("rule_id") if isinstance(data, dict) else "NONE"
    retry_after = data.get("retry_after_seconds", 30) if isinstance(data, dict) else 30
    jail_ok = code == 403 and actual_rule == "WAF-801" and "retry-after" in hdrs
    record_result(
        results,
        "Active IP Jail Blocks Clean GET",
        jail_ok,
        "403 / WAF-801",
        f"{code} / {actual_rule} (retry={retry_after}s)",
    )

    wait_sec = int(retry_after) + 1
    print(f"  [*] Waiting {wait_sec}s for IP jail sentence to expire and verify auto-release...")
    time.sleep(wait_sec)

    code, _, _, _ = send_probe(base_url, "/")
    record_result(
        results,
        "Auto-Release After Jail Expiry",
        code == 200,
        "200 OK",
        f"{code}",
    )

    # ── PHASE 4: Recon & Scanner Detection Wave 2 ──
    print("\n[Phase 4] Recon & Offensive Scanner Signatures — Wave 2")
    wave_2 = [
        ("Sensitive Recon (/.env)", "/.env", "GET", None, "WAF-501"),
        ("Offensive Scanner UA (sqlmap)", "/", "GET", {"User-Agent": "sqlmap/1.8"}, "WAF-601"),
    ]
    for name, path, method, extra_hdrs, expected_rule in wave_2:
        code, _, data, _ = send_probe(base_url, path, method, extra_hdrs)
        actual_rule = data.get("rule_id") if isinstance(data, dict) else "NONE"
        passed = code == 403 and actual_rule == expected_rule
        record_result(
            results,
            name,
            passed,
            f"403 / {expected_rule}",
            f"{code} / {actual_rule}",
        )

    # ── PHASE 5: Volumetric HTTP Flood (200 -> 429 -> 403 Escalation) ──
    print("\n[Phase 5] Volumetric HTTP Flood & Auto-Jail Escalation")
    seen_200 = 0
    seen_429 = 0
    seen_403_jail = 0

    for _ in range(25):
        code, _, data, _ = send_probe(base_url, "/")
        rule_id = data.get("rule_id") if isinstance(data, dict) else ""
        if code == 200:
            seen_200 += 1
        elif code == 429 and rule_id == "WAF-701":
            seen_429 += 1
        elif code == 403 and rule_id == "WAF-801":
            seen_403_jail += 1
            break

    flood_ok = seen_200 > 0 and seen_429 > 0 and seen_403_jail > 0
    record_result(
        results,
        "HTTP Flood -> 429 -> 403 Jail",
        flood_ok,
        "200 -> 429 -> 403",
        f"200x{seen_200}, 429x{seen_429}, 403x{seen_403_jail}",
    )

    # ── SUMMARY & REPORT EXPORT ──
    passed_count = sum(1 for r in results if r["passed"])
    total_count = len(results)
    score_pct = round((passed_count / total_count) * 100, 1)

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": base_url,
        "passed": passed_count,
        "total": total_count,
        "score_percent": score_pct,
        "status": "PASS" if passed_count == total_count else "FAIL",
        "results": results,
    }

    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=2)

    print("\n" + "=" * 86)
    print(f" FINAL PENTEST SCORE: {passed_count}/{total_count} ({score_pct}%) -> {report['status']}")
    print(f" JSON Report Saved:   {report_path}")
    print("=" * 86)

    return 0 if passed_count == total_count else 1


def main():
    parser = argparse.ArgumentParser(description="Sentinel-WAF Automated Red-Team Suite")
    parser.add_argument(
        "--target",
        default="http://127.0.0.1:8080",
        help="Target Sentinel-WAF proxy URL (default: http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--report",
        default=os.path.join("logs", "pentest_report.json"),
        help="Path to write JSON pentest report",
    )
    args = parser.parse_args()
    sys.exit(run_suite(args.target, args.report))


if __name__ == "__main__":
    main()