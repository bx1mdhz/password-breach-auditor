#!/usr/bin/env python3
"""Password Breach & Strength Auditor — core logic.

Defensive / legal only. Audits password strength and reuse for accounts
YOU manage, using hashes only.

Rules that keep this tool safe:
  - Passwords are NEVER stored and NEVER displayed. A password the user
    types is hashed in memory (SHA-256 / SHA-1) and the plaintext is
    discarded immediately.
  - Reuse is detected by comparing hashes, never by comparing plaintext.
  - The demo account list contains fake usernames and password HASHES only.
  - Breach exposure uses the Have I Been Pwned k-anonymity API: only the
    first 5 characters of the SHA-1 hash ever leave the machine, and the
    check runs ONLY when HIBP_API_KEY is set in the environment — otherwise
    the result is clearly "not checked — no API key".
  - No brute forcing, no cracking, no wordlist attacks. Ever.
"""
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import requests

HERE = Path(__file__).parent
COMMON_PASSWORDS_FILE = HERE / "data" / "common_passwords.txt"
DEMO_ACCOUNTS_FILE = HERE / "data" / "demo_accounts.json"

SEQUENCES = ["123", "1234", "abc", "abcd", "qwerty", "azerty", "000",
             "111", "aaa", "password", "admin", "letmein", "welcome"]


# ---------------------------------------------------------------------------
# Strength
# ---------------------------------------------------------------------------

@dataclass
class StrengthCheck:
    label: str
    label_fr: str
    passed: bool
    detail: str

    def to_dict(self):
        return asdict(self)


@dataclass
class StrengthResult:
    score: int
    verdict: str
    verdict_fr: str
    checks: list = field(default_factory=list)

    def to_dict(self):
        return {"score": self.score, "verdict": self.verdict,
                "verdict_fr": self.verdict_fr,
                "checks": [c.to_dict() for c in self.checks]}


def verdict_for(score):
    if score >= 80:
        return "STRONG", "FORT"
    if score >= 60:
        return "GOOD", "BON"
    if score >= 40:
        return "WEAK", "FAIBLE"
    return "VERY WEAK", "TRÈS FAIBLE"


def load_common_passwords(path=None):
    path = Path(path) if path else COMMON_PASSWORDS_FILE
    try:
        return {line.strip().lower() for line in
                path.read_text(encoding="utf-8").splitlines() if line.strip()}
    except OSError:
        return set()


def sha256_hex(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def password_strength(password, common=None):
    """Score a password 0-100. The plaintext is never stored or returned."""
    if common is None:
        common = load_common_passwords()
    checks = []
    score = 0

    # Length (max 35)
    n = len(password)
    if n >= 16:
        length_pts = 35
    elif n >= 12:
        length_pts = 25
    elif n >= 8:
        length_pts = 15
    else:
        length_pts = 0
    score += length_pts
    checks.append(StrengthCheck(
        "Length of at least 12 characters (16+ is best)",
        "Longueur d'au moins 12 caractères (16+ idéal)",
        n >= 12, f"{n} character(s)"))

    # Character classes (10 pts each, max 40)
    classes = [
        ("lowercase letter", "lettre minuscule", bool(re.search(r"[a-z]", password))),
        ("UPPERCASE letter", "lettre MAJUSCULE", bool(re.search(r"[A-Z]", password))),
        ("digit", "chiffre", bool(re.search(r"[0-9]", password))),
        ("symbol (!@#…)", "symbole (!@#…)", bool(re.search(r"[^A-Za-z0-9]", password))),
    ]
    for label, label_fr, ok in classes:
        if ok:
            score += 10
        checks.append(StrengthCheck(f"Contains a {label}",
                                    f"Contient une {label_fr}", ok,
                                    "present" if ok else "missing"))

    # Not a common password (15 pts)
    is_common = password.lower() in common
    if not is_common:
        score += 15
    checks.append(StrengthCheck("Not a well-known common password",
                                "Pas un mot de passe courant connu",
                                not is_common,
                                "found in the common-password list" if is_common
                                else "not in the common-password list"))

    # No obvious pattern (10 pts)
    lowered = password.lower()
    has_pattern = any(s in lowered for s in SEQUENCES) \
        or bool(re.search(r"(.)\1\1", password))
    if not has_pattern:
        score += 10
    checks.append(StrengthCheck("No obvious sequence or repetition (123, aaa…)",
                                "Pas de suite ou répétition évidente (123, aaa…)",
                                not has_pattern,
                                "obvious pattern found" if has_pattern else "no obvious pattern"))

    # A short password can never be strong, whatever its character classes:
    # cap the score hard below 8 characters.
    if n < 8:
        score = min(score, 30)
    score = max(0, min(100, score))
    verdict, verdict_fr = verdict_for(score)
    return StrengthResult(score=score, verdict=verdict,
                          verdict_fr=verdict_fr, checks=checks)


# ---------------------------------------------------------------------------
# HIBP k-anonymity (opt-in only)
# ---------------------------------------------------------------------------

def hibp_enabled():
    return bool(os.environ.get("HIBP_API_KEY"))


def check_hibp(password):
    """Check breach exposure via HIBP k-anonymity.

    Only the first 5 chars of the SHA-1 hash are sent. Runs ONLY when
    HIBP_API_KEY is set; otherwise returns status 'not_checked'.
    """
    if not hibp_enabled():
        return {"status": "not_checked",
                "count": None,
                "note": "not checked — no API key (set HIBP_API_KEY to enable the HIBP check)"}
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "Password-Breach-Auditor/1.0"},
            timeout=10)
        resp.raise_for_status()
    except requests.RequestException as exc:
        return {"status": "error", "count": None,
                "note": f"HIBP request failed: {exc}"}
    for line in resp.text.splitlines():
        parts = line.split(":")
        if len(parts) == 2 and parts[0].strip() == suffix:
            return {"status": "breached", "count": int(parts[1]),
                    "note": f"found in {parts[1]} breach(es) — change this password everywhere"}
    return {"status": "clean", "count": 0,
            "note": "not found in the HIBP breach database"}


# ---------------------------------------------------------------------------
# Reuse (hash comparison only)
# ---------------------------------------------------------------------------

def load_demo_accounts(path=None):
    path = Path(path) if path else DEMO_ACCOUNTS_FILE
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def check_reuse(password, accounts=None):
    """Find demo accounts that use the same password (by hash). Returns the
    matching account entries (username + service only — never a password)."""
    if accounts is None:
        accounts = load_demo_accounts()
    digest = sha256_hex(password)
    return [a for a in accounts if a.get("password_hash") == digest]


# ---------------------------------------------------------------------------
# Company-style audit of the demo account list
# ---------------------------------------------------------------------------

def audit_accounts(accounts=None):
    """Audit the demo account list. No password is ever shown: the report
    counts accounts at risk (weak / reused / in the demo breach set)."""
    if accounts is None:
        accounts = load_demo_accounts()
    total = len(accounts)
    weak = [a for a in accounts if a.get("strength_score", 100) < 60]
    common = [a for a in accounts if a.get("is_common")]
    breached = [a for a in accounts if a.get("breached_in_demo_dataset")]
    # Reuse: same hash on more than one account.
    by_hash = {}
    for a in accounts:
        by_hash.setdefault(a.get("password_hash"), []).append(a)
    reused_groups = [g for g in by_hash.values() if len(g) > 1]
    reused = [a for g in reused_groups for a in g]
    at_risk = {a["username"] for a in weak + common + breached + reused}
    return {
        "total": total,
        "weak": len(weak),
        "weak_users": [a["username"] for a in weak],
        "common": len(common),
        "common_users": [a["username"] for a in common],
        "reused": len(reused),
        "reused_groups": [[a["username"] for a in g] for g in reused_groups],
        "breached_demo": len(breached),
        "breached_users": [a["username"] for a in breached],
        "at_risk": len(at_risk),
        "at_risk_users": sorted(at_risk),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


def audit_report_markdown(summary):
    lines = ["# Password Audit Report (demo accounts)", "",
             f"- **Date:** {summary['created_at']}",
             f"- **Total accounts:** {summary['total']}",
             f"- **Accounts at risk:** {summary['at_risk']}", "",
             "| Category | Count | Accounts |",
             "|---|---|---|",
             f"| Weak password (strength < 60) | {summary['weak']} | {', '.join(summary['weak_users']) or '—'} |",
             f"| Common password | {summary['common']} | {', '.join(summary['common_users']) or '—'} |",
             f"| Password reused across accounts | {summary['reused']} | {'; '.join(', '.join(g) for g in summary['reused_groups']) or '—'} |",
             f"| In demo breach dataset | {summary['breached_demo']} | {', '.join(summary['breached_users']) or '—'} |",
             "",
             "## Action plan / Plan d'action",
             "- Force a password change for every account at risk.",
             "- Use a password manager and a different password per service.",
             "- Turn on two-factor authentication (2FA) everywhere.",
             "- Imposer un changement de mot de passe pour chaque compte à risque.",
             "- Utiliser un gestionnaire de mots de passe, un mot de passe différent par service.",
             "- Activer l'authentification à deux facteurs (2FA) partout.",
             "",
             "_No password is shown in this report — only counts and usernames._",
             "_Aucun mot de passe n'apparaît dans ce rapport — seulement des nombres et des noms d'utilisateur._"]
    return "\n".join(lines)


def check_report_markdown(password_hash_prefix, strength, hibp, reused):
    lines = ["# Password Check (one password)", "",
             f"- **SHA-256 prefix (first 8 chars only):** {password_hash_prefix}",
             f"- **Strength:** {strength.score}/100 — {strength.verdict} ({strength.verdict_fr})",
             f"- **HIBP breach check:** {hibp['status']} — {hibp['note']}",
             f"- **Reuse:** {'used by ' + str(len(reused)) + ' demo account(s): ' + ', '.join(a['username'] for a in reused) if reused else 'not reused in the demo account list'}",
             "",
             "_The password itself is never stored or shown in this report._"]
    return "\n".join(lines)
