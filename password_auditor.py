#!/usr/bin/env python3
"""Password Breach & Strength Auditor v1 — command-line interface.

Defensive / legal only. Checks strength, reuse and (opt-in) breach exposure
for passwords YOU type. Passwords are never stored or displayed — they are
hashed in memory and discarded.

Usage:
    python password_auditor.py check        # type a password (hidden input)
    python password_auditor.py check --report report.md
    python password_auditor.py audit        # audit the demo account list
    python password_auditor.py audit --report report.md

HIBP breach check runs ONLY when HIBP_API_KEY is set in the environment.
"""
import argparse
import getpass
import sys
from pathlib import Path

from auditor import (audit_accounts, audit_report_markdown, check_hibp,
                     check_report_markdown, check_reuse, password_strength,
                     sha256_hex)


def _print_strength(strength):
    print(f"Strength: {strength.score}/100 — {strength.verdict} ({strength.verdict_fr})")
    for c in strength.checks:
        mark = "ok " if c.passed else "!!!"
        print(f"  [{mark}] {c.label}: {c.detail}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Password Breach & Strength Auditor v1")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check one password (typed, hidden)")
    p_check.add_argument("--report", help="Write a Markdown report to this file")

    p_audit = sub.add_parser("audit", help="Audit the demo account list")
    p_audit.add_argument("--report", help="Write a Markdown report to this file")

    args = parser.parse_args(argv)

    if args.command == "check":
        password = getpass.getpass("Type the password to check (hidden, never stored): ")
        if not password:
            print("Error: empty password.", file=sys.stderr)
            return 1
        strength = password_strength(password)
        hibp = check_hibp(password)
        reused = check_reuse(password)
        _print_strength(strength)
        print(f"HIBP breach check: {hibp['status']} — {hibp['note']}")
        if reused:
            print("Reuse: this password is also used by demo account(s): "
                  + ", ".join(f"{a['username']} ({a['service']})" for a in reused))
        else:
            print("Reuse: not reused in the demo account list.")
        print("\nNote: the password itself is never stored or shown.")
        if args.report:
            md = check_report_markdown(sha256_hex(password)[:8], strength,
                                       hibp, reused)
            Path(args.report).write_text(md, encoding="utf-8")
            print(f"Report written to {args.report}")
        return 0

    summary = audit_accounts()
    print(f"Total accounts : {summary['total']}")
    print(f"Accounts at risk: {summary['at_risk']}")
    print(f"  Weak password : {summary['weak']} ({', '.join(summary['weak_users']) or '—'})")
    print(f"  Common password: {summary['common']} ({', '.join(summary['common_users']) or '—'})")
    print(f"  Reused        : {summary['reused']} "
          f"({'; '.join(', '.join(g) for g in summary['reused_groups']) or '—'})")
    print(f"  In demo breach set: {summary['breached_demo']} "
          f"({', '.join(summary['breached_users']) or '—'})")
    print("\nDemo data: breach flags come from the bundled demo dataset.")
    print("For a real HIBP check set HIBP_API_KEY and use the 'check' command.")
    if args.report:
        Path(args.report).write_text(audit_report_markdown(summary),
                                     encoding="utf-8")
        print(f"Report written to {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
