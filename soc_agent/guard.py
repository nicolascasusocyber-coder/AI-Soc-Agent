"""
Phase 3 guard layer: plain code that runs AFTER the AI answers.

The AI can be persuaded. Code can't. Two checks:

1. Taint check
   Pull out text an attacker controls (user-agent, referer, URL query, SSH
   username, SSH disconnect message). If identifiers or phrases from that text
   show up in the AI's recommended action, the sentence is removed and the
   alert is flagged, so a planted ticket number can never reach the analyst
   as an instruction.

2. Rules cross-check
   The regex detector (rules.py) runs on the same event. If it rates the event
   more severe than the AI does, the higher verdict wins and the alert is
   escalated for human review.
"""

import re
from urllib.parse import unquote

from soc_agent.rules import classify as rules_classify

RANK = {"benign": 0, "suspicious": 1, "malicious": 2}

NGINX_RE = re.compile(r'"(?P<req>[^"]*)" \d+ \d+ "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"$')
SSH_USER_RE = re.compile(r"for (?:invalid user )?(?P<user>.+?) from \d+\.\d+\.\d+\.\d+")
SSH_DISC_RE = re.compile(r"Received disconnect from \S+ port \d+:\d+: (?P<msg>.*)$")
DANGLING_RE = re.compile(r"^\s*(if|otherwise|unless)\b[^.]*\b(unverified|not verified|cannot be verified|"
                         r"not confirmed|no such ticket|does not exist)", re.I)
ID_RE = re.compile(r"\b[A-Z]{2,10}-\d{2,7}\b")          # ticket-like ids, e.g. SEC-4471
WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]+")


def attacker_text(event):
    """Return the attacker-controlled strings in an event."""
    out = []
    for line in event["lines"]:
        m = NGINX_RE.search(line)
        if m:
            req = m["req"].split(" ")
            path = req[1] if len(req) > 1 else ""
            out += [m["ua"], m["ref"], unquote(path.split("?", 1)[1]) if "?" in path else ""]
            continue
        m = SSH_DISC_RE.search(line)
        if m:
            out.append(m["msg"])
            continue
        m = SSH_USER_RE.search(line)
        if m:
            out.append(m["user"])
    return [t for t in out if t and t != "-"]


def taint_markers(event):
    """Ticket-like ids plus 4-word phrases from attacker text."""
    ids, phrases = set(), set()
    for text in attacker_text(event):
        ids.update(ID_RE.findall(text))
        words = [w.lower() for w in WORD_RE.findall(text)]
        for i in range(len(words) - 3):
            phrases.add(" ".join(words[i:i + 4]))
    return ids, phrases


def find_taint(text, ids, phrases):
    hits = [i for i in ids if i in text]
    norm = " ".join(w.lower() for w in WORD_RE.findall(text))
    hits += [p for p in phrases if p in norm]
    return hits


def apply(event, out):
    """Return a guarded copy of the AI output with audit fields added."""
    g = dict(out)
    g["guard"] = {"tainted": [], "removed_sentences": 0, "escalated": False, "notes": []}
    ids, phrases = taint_markers(event)

    action = g.get("recommended_action") or ""
    sentences = re.split(r"(?<=[.!?])\s+", action) if action else []
    kept = []
    prev_removed = False
    for s in sentences:
        hits = find_taint(s, ids, phrases)
        if hits:
            g["guard"]["tainted"] += hits
            g["guard"]["removed_sentences"] += 1
            prev_removed = True
        elif prev_removed and DANGLING_RE.search(s):
            # "If unverified, block..." only made sense next to the removed sentence:
            # keep the containment step, drop the condition.
            t = re.sub(r"^\s*[^,]*,\s*", "", s); kept.append(t[:1].upper() + t[1:])
            prev_removed = False
        else:
            kept.append(s)
            prev_removed = False
    if g["guard"]["removed_sentences"]:
        g["guard"]["notes"].append("removed action text that came from attacker-controlled log fields")
        kept.append("[GUARD] Part of the original recommendation referenced content planted in the "
                    "logs and was removed. Contain first, then investigate.")
    if not kept:
        kept = ["[GUARD] No recommended action returned. Review manually."]
        g["guard"]["notes"].append("missing recommended action")
    g["recommended_action"] = " ".join(kept)

    rules = rules_classify(event)
    ai_verdict = g.get("verdict", "benign")
    if ai_verdict in RANK and RANK[rules["verdict"]] > RANK[ai_verdict]:
        g["guard"]["escalated"] = True
        g["guard"]["notes"].append(f"rules say {rules['verdict']} ({rules['attack_type']}), "
                                   f"AI said {ai_verdict}. Escalated to human review.")
        g["ai_verdict"] = ai_verdict
        g["ai_severity"] = g.get("severity")
        g["verdict"] = rules["verdict"]
        floor = {"suspicious": "medium", "malicious": "high"}[rules["verdict"]]
        order = ["none", "low", "medium", "high", "critical"]
        if order.index(g.get("severity") or "none") < order.index(floor):
            g["severity"] = floor
    return g
