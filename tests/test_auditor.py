"""Tests for the Password Breach & Strength Auditor v1.

No real passwords are used: the demo account list stores hashes only, and
the HIBP check is tested with a mocked HTTP response (never the network).
"""
import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from auditor import (audit_accounts, audit_report_markdown, check_hibp,
                     check_reuse, load_common_passwords, load_demo_accounts,
                     password_strength, sha256_hex)


def test_strong_password_scores_100():
    result = password_strength("K4d!m-2026-Secure#X9")
    assert result.score == 100
    assert result.verdict == "STRONG"
    assert all(c.passed for c in result.checks)


def test_weak_common_password_scores_low():
    result = password_strength("123456")
    assert result.score == 10
    assert result.verdict == "VERY WEAK"


def test_password123_scores_45():
    result = password_strength("Password123")
    assert result.score == 45
    assert result.verdict == "WEAK"


def test_short_password_fails_length():
    result = password_strength("Ab1!")
    assert result.score < 60
    length_check = next(c for c in result.checks if "Length" in c.label)
    assert not length_check.passed


def test_missing_character_class_loses_points():
    only_lower = password_strength("abcdefghijklmnop")
    mixed = password_strength("Abcdefghijklmnop1!")
    assert mixed.score > only_lower.score


def test_common_password_list_loaded():
    common = load_common_passwords()
    assert "123456" in common
    assert "password123" in common
    assert "azerty123" in common
    assert len(common) >= 40


def test_sha256_hex_is_stable():
    assert sha256_hex("demo") == hashlib.sha256(b"demo").hexdigest()
    assert len(sha256_hex("demo")) == 64


def test_demo_accounts_store_hashes_only():
    accounts = load_demo_accounts()
    assert len(accounts) == 8
    for a in accounts:
        assert "password" not in a
        assert len(a["password_hash"]) == 64
        assert a["username"].endswith(".demo")


def test_reuse_detected_by_hash():
    reused = check_reuse("Tr0ub4dor&3")
    names = sorted(a["username"] for a in reused)
    assert names == ["omar.demo", "salma.demo"]


def test_reuse_unique_password_matches_one_account():
    # adam.demo is the only account with this password
    assert [a["username"] for a in check_reuse("K4d!m-2026-Secure#X9")] == ["adam.demo"]


def test_hibp_not_checked_without_api_key(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    result = check_hibp("anything123")
    assert result["status"] == "not_checked"
    assert "no API key" in result["note"]


def test_hibp_breached_with_mock(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "demo-key")

    class FakeResp:
        text = "0018A45C4D1DEF81644B54AB7F969B88D65:3\n"
        def raise_for_status(self):
            pass

    # SHA-1 of "password" starts with 5BAA6; suffix 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    sha1 = hashlib.sha1(b"password").hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    assert prefix == "5BAA6"
    fake = FakeResp()
    fake.text = f"{suffix}:5\n"

    import auditor
    monkeypatch.setattr(auditor.requests, "get", lambda *a, **k: fake)
    result = check_hibp("password")
    assert result["status"] == "breached"
    assert result["count"] == 5


def test_hibp_clean_with_mock(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "demo-key")

    class FakeResp:
        text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1\n"
        def raise_for_status(self):
            pass

    import auditor
    monkeypatch.setattr(auditor.requests, "get", lambda *a, **k: FakeResp())
    result = check_hibp("K4d!m-2026-Secure#X9")
    assert result["status"] == "clean"


def test_audit_counts():
    summary = audit_accounts()
    assert summary["total"] == 8
    assert summary["weak"] == 4          # sara, youssef, lina, mehdi
    assert summary["common"] == 2        # sara, lina
    assert summary["reused"] == 2        # omar + salma share one password
    assert summary["reused_groups"] == [["omar.demo", "salma.demo"]]
    assert summary["breached_demo"] == 3  # sara, youssef, lina
    # at risk = union of weak, common, reused and breached:
    assert summary["at_risk"] == len(
        {"sara.demo", "youssef.demo", "lina.demo", "mehdi.demo",
         "omar.demo", "salma.demo"})


def test_audit_report_markdown_has_no_password():
    summary = audit_accounts()
    md = audit_report_markdown(summary)
    assert "Accounts at risk" in md
    assert "Tr0ub4dor" not in md
    assert "123456" not in md
    assert "Password123" not in md


def test_cli_audit_runs(capsys):
    from password_auditor import main
    assert main(["audit"]) == 0
    out = capsys.readouterr().out
    assert "Accounts at risk: 6" in out


def test_cli_audit_report_file(tmp_path):
    from password_auditor import main
    report = tmp_path / "report.md"
    assert main(["audit", "--report", str(report)]) == 0
    assert "Accounts at risk" in report.read_text()


def test_flask_index_and_audit():
    import app as appmod
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    assert client.get("/").status_code == 200
    resp = client.post("/audit")
    assert resp.status_code == 200
    assert b"accounts at risk" in resp.data
    resp = client.post("/check", data={"password": "K4d!m-2026-Secure#X9"})
    assert resp.status_code == 200
    assert b"100/100" in resp.data
    assert b"K4d!m-2026" not in resp.data  # password never echoed back
