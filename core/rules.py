# core/rules.py — Deep Signature Inspection & Normalization Engine

from dataclasses import dataclass
import re
from urllib.parse import unquote


@dataclass
class InspectionResult:
    blocked: bool
    rule_id: str = "ALLOW"
    category: str = "NONE"
    severity: str = "INFO"
    location: str = ""
    matched: str = ""


# Rules checked against decoded URL path, query string, and POST body
PAYLOAD_RULES = [
    (
        "WAF-101",
        "PATH_TRAVERSAL",
        "HIGH",
        re.compile(
            r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|\x00)",
            re.IGNORECASE,
        ),
    ),
    (
        "WAF-201",
        "SQL_INJECTION",
        "CRITICAL",
        re.compile(
            r"(\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|\bdrop\b\s+\btable\b|"
            r"\binsert\b\s+\binto\b|'\s*(\bor\b|\band\b)\s*['\d]+\s*=\s*['\d]+|"
            r"'\s*--|;\s*--|\bsleep\s*\(|\bbenchmark\s*\(|\binformation_schema\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WAF-301",
        "XSS_PAYLOAD",
        "HIGH",
        re.compile(
            r"(<\s*script\b|javascript\s*:|on(error|load|click|mouseover)\s*=|"
            r"document\.cookie|<\s*iframe\b|<\s*svg\b[^>]*on)",
            re.IGNORECASE,
        ),
    ),
    (
        "WAF-401",
        "CMD_INJECTION",
        "CRITICAL",
        re.compile(
            r"(;\s*(cat|ls|whoami|id|bash|sh|curl|wget)\b|\|\s*(whoami|id|cat|bash|sh)\b|"
            r"\$\([^)]+\)|`[^`]+`|cmd\.exe|powershell\s+-[a-z]*e)",
            re.IGNORECASE,
        ),
    ),
]

# Rules checked specifically against sensitive recon endpoints
RECON_RULE = (
    "WAF-501",
    "SENSITIVE_RECON",
    "MEDIUM",
    re.compile(
        r"^/(\.env|\.git|\.aws|\.htaccess|wp-admin|wp-login\.php|"
        r"phpmyadmin|xmlrpc\.php|server-status|config\.php|admin\.php)",
        re.IGNORECASE,
    ),
)

# Rules checked specifically against automated attack tool User-Agents
SCANNER_RULE = (
    "WAF-601",
    "MALICIOUS_SCANNER",
    "HIGH",
    re.compile(
        r"\b(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|ffuf|"
        r"hydra|nuclei|acunetix|zgrab|nessus)\b",
        re.IGNORECASE,
    ),
)


def normalize(value: str) -> str:
    """Decode twice to catch single- and double-URL-encoded evasion attempts."""
    if not value:
        return ""
    return unquote(unquote(value))


def inspect_request(path: str, headers, body: bytes | None = None) -> InspectionResult:
    """Run all WAF signatures against the incoming HTTP request."""
    decoded_path = normalize(path)
    user_agent = headers.get("User-Agent", "") if headers else ""

    # 1. Block known offensive scanning tools by User-Agent
    rule_id, category, severity, pattern = SCANNER_RULE
    match = pattern.search(user_agent)
    if match:
        return InspectionResult(
            blocked=True,
            rule_id=rule_id,
            category=category,
            severity=severity,
            location="user-agent",
            matched=match.group(0),
        )

    # 2. Block automated vulnerability recon probes (/.env, /wp-admin, /.git, etc.)
    rule_id, category, severity, pattern = RECON_RULE
    match = pattern.search(decoded_path)
    if match:
        return InspectionResult(
            blocked=True,
            rule_id=rule_id,
            category=category,
            severity=severity,
            location="path",
            matched=match.group(0),
        )

    # 3. Inspect normalized path + query string for exploit payloads
    for rule_id, category, severity, pattern in PAYLOAD_RULES:
        match = pattern.search(decoded_path)
        if match:
            return InspectionResult(
                blocked=True,
                rule_id=rule_id,
                category=category,
                severity=severity,
                location="path/query",
                matched=match.group(0),
            )

    # 4. Inspect decoded POST body if present
    if body:
        decoded_body = normalize(body.decode("utf-8", errors="ignore"))
        for rule_id, category, severity, pattern in PAYLOAD_RULES:
            match = pattern.search(decoded_body)
            if match:
                return InspectionResult(
                    blocked=True,
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    location="body",
                    matched=match.group(0),
                )

    return InspectionResult(blocked=False)