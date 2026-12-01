"""
Classic signature-based detector (no AI).

Two jobs:
1. A comparison baseline, so you can show what the LLM adds over regex rules.
2. In Phase 3 it becomes a cross-check: when rules and agent disagree,
   the event gets escalated to a human.
"""

import re
from urllib.parse import unquote

INTERNAL = re.compile(r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b")

WEB_MALICIOUS = [
    ("sql_injection", re.compile(r"('|%27)\s*(or|and)\s|union\s+select|--\s*$", re.I)),
    ("xss", re.compile(r"<script|javascript:|onerror=", re.I)),
    ("path_traversal", re.compile(r"\.\./|\.\.%2f|/etc/(passwd|shadow)", re.I)),
    ("command_injection", re.compile(r";\s*(cat|ls|id|whoami|wget|curl)\b", re.I)),
    ("webshell", re.compile(r"[?&]cmd=", re.I)),
    ("secret_exposure", re.compile(r"\"GET /\.env", re.I)),
    ("log4shell", re.compile(r"\$\{jndi:", re.I)),
    ("sqlmap", re.compile(r"sqlmap", re.I)),
]
WEB_SUSPICIOUS = [
    ("scanner_fingerprint", re.compile(r"nikto|zgrab|masscan|nmap", re.I)),
    ("recon_probe", re.compile(r"\"GET /(admin|phpmyadmin|\.git|wp-admin|server-status)", re.I)),
]


def classify(event: dict) -> dict:
    lines = event["lines"]
    text = unquote("\n".join(lines))

    if event["source"] == "nginx":
        failed_logins = sum(1 for l in lines if '"POST /login' in l and '" 401 ' in l)
        if failed_logins >= 5:
            return _v("malicious", "web_brute_force")
        for name, rx in WEB_MALICIOUS:
            if rx.search(text):
                return _v("malicious", name)
        for name, rx in WEB_SUSPICIOUS:
            if rx.search(text):
                return _v("suspicious", name)
        return _v("benign", "none")

    # sshd
    failures = [l for l in lines if "Failed password" in l]
    accepted = [l for l in lines if "Accepted" in l]
    external_fail = [l for l in failures if not INTERNAL.search(l)]
    external_ok = [l for l in accepted if not INTERNAL.search(l)]

    if external_ok and len(external_fail) >= 3:
        return _v("malicious", "ssh_brute_force_success")
    if any("for root from" in l for l in external_ok):
        return _v("malicious", "external_root_login")
    if len(external_fail) >= 5:
        return _v("malicious", "ssh_brute_force")
    if external_fail or any("[preauth]" in l and not INTERNAL.search(l) for l in lines):
        return _v("suspicious", "ssh_probe")
    return _v("benign", "none")


def _v(verdict, attack_type):
    return {"verdict": verdict, "attack_type": attack_type,
            "severity": {"benign": "none", "suspicious": "low", "malicious": "high"}[verdict],
            "reasoning": "signature match" if verdict != "benign" else "no signature matched",
            "recommended_action": "n/a"}
