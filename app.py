#!/usr/bin/env python3
"""Password Breach & Strength Auditor v1 — Flask web UI.

Defensive / legal only. Check a password's strength and reuse, or audit
the demo account list. Passwords are NEVER stored or displayed: anything
typed is hashed in memory and discarded.
"""
from flask import Flask, render_template, request

import db as dbmod
from auditor import (audit_accounts, audit_report_markdown, check_hibp,
                     check_report_markdown, check_reuse, password_strength,
                     sha256_hex)

app = Flask(__name__)
app.secret_key = "password-auditor-local-only-change-me"


@app.route("/", methods=["GET"])
def index():
    history = dbmod.list_audits()
    return render_template("index.html", history=history, result=None,
                           summary=None, message=None)


@app.route("/check", methods=["POST"])
def do_check():
    password = request.form.get("password", "")
    message = None
    result = None
    if not password:
        message = "Type a password to check."
    else:
        strength = password_strength(password)
        hibp = check_hibp(password)
        reused = check_reuse(password)
        result = {
            "hash_prefix": sha256_hex(password)[:8],
            "strength": strength.to_dict(),
            "hibp": hibp,
            "reused": [{"username": a["username"], "service": a["service"]}
                       for a in reused],
        }
        dbmod.save_audit("check", {
            "created_at": "",
            "strength_score": strength.score,
            "verdict": strength.verdict,
            "hibp_status": hibp["status"],
            "reused_count": len(reused),
        })
        # The plaintext password is discarded here — it is never stored.
        password = None
    history = dbmod.list_audits()
    return render_template("index.html", history=history, result=result,
                           summary=None, message=message)


@app.route("/audit", methods=["POST"])
def do_audit():
    summary = audit_accounts()
    dbmod.save_audit("audit", summary)
    history = dbmod.list_audits()
    return render_template("index.html", history=history, result=None,
                           summary=summary, message=None)


@app.route("/report/audit", methods=["GET"])
def report_audit():
    summary = audit_accounts()
    return audit_report_markdown(summary), 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": "attachment; filename=password-audit-report.md",
    }


if __name__ == "__main__":
    print("Password Breach & Strength Auditor v1 — http://127.0.0.1:3131")
    print("Defensive use only: passwords are never stored or displayed.")
    app.run(host="127.0.0.1", port=3131, debug=False)
