"""
honeypot.py — Core honeypot logic for the Honeypot System.
Handles input sanitization, metadata extraction, and event classification.
"""

from datetime import datetime, timezone, timedelta

IST = timezone(timedelta(hours=5, minutes=30))


def sanitize_input(value, max_length=256):
    """
    Clean and truncate user-supplied input.
    Removes null bytes and enforces a maximum length.
    """
    if value is None:
        return "N/A"

    value = str(value).strip()

    # remove null bytes (can cause issues in storage/display)
    value = value.replace('\x00', '')

    # truncate if too long
    if len(value) > max_length:
        value = value[:max_length] + "..."

    return value if value else "N/A"


def extract_metadata(request):
    """
    Pull the relevant metadata fields from a Flask request object.
    Only captures what we need — nothing extra.
    """
    metadata = {
        'event_time': datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S IST'),
        'source_ip': sanitize_input(request.remote_addr, max_length=45),
        'http_method': sanitize_input(request.method, max_length=10),
        'request_path': sanitize_input(request.path, max_length=512),
        'user_agent': sanitize_input(
            request.headers.get('User-Agent', 'N/A'), max_length=512
        ),
    }
    return metadata


def classify_event(path, method, user_agent="", body=""):
    """
    Assign a category to the event based on simple rule-based checks.
    Returns a tuple of (event_type, description).

    NOTE: These are observations, not proof of malicious intent.
    """

    path_lower = path.lower() if path else ""
    method_upper = method.upper() if method else ""
    ua_lower = user_agent.lower() if user_agent else ""
    body_lower = body.lower() if body else ""

    # combine all input for pattern matching
    all_input = f"{path_lower} {ua_lower} {body_lower}"

    # ── 1. Check for suspicious input patterns ──────────────────
    suspicious_patterns = [
        # XSS-related
        "<script", "javascript:", "onerror=", "onload=",
        # SQL injection
        "' or ", "\" or ", "1=1", "drop table", "union select",
        # path traversal
        "../", "..\\", "/etc/passwd", "/etc/shadow",
        # code injection
        "<?php", "<%", "cmd=", "exec(", "system(",
    ]

    for pattern in suspicious_patterns:
        if pattern in all_input:
            return (
                "Suspicious input",
                f"Input contains suspicious pattern: {pattern}"
            )

    # ── 2. Check for unusual HTTP methods ───────────────────────
    normal_methods = ['GET', 'POST', 'HEAD']
    if method_upper not in normal_methods:
        return (
            "Method anomaly",
            f"Unusual HTTP method used: {method_upper}"
        )

    # ── 3. Check for known scanner/bot user-agents ──────────────
    bot_signatures = [
        'sqlmap', 'nikto', 'nmap', 'masscan', 'dirbuster',
        'gobuster', 'wfuzz', 'burpsuite', 'zap', 'hydra',
        'scrapy', 'python-requests', 'curl', 'wget',
    ]

    for bot in bot_signatures:
        if bot in ua_lower:
            return (
                "Bot/Scanner",
                f"Known tool signature detected in user-agent: {bot}"
            )

    # ── 4. Route probe (default for hits on decoy paths) ────────
    decoy_keywords = [
        'admin', 'login', 'api', 'config', 'backup',
        'debug', 'test', 'secret', '.env', 'wp-',
    ]

    for keyword in decoy_keywords:
        if keyword in path_lower:
            return (
                "Route probe",
                f"Request to monitored decoy path containing: {keyword}"
            )

    # ── 5. Default — just record it ─────────────────────────────
    return (
        "General observation",
        "Request recorded at monitored endpoint"
    )
