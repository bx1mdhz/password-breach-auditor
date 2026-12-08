# Password Breach & Strength Auditor v1

**How strong are your passwords — and are they reused or breached?**

A defensive Python tool that scores a password 0–100, detects reuse across
a (demo) account list, and — only if you opt in with an API key — checks
breach exposure via the Have I Been Pwned k-anonymity API. The company-style
report counts accounts at risk without ever showing a password.

> ⚠️ **Legal warning — read this first.**
> Only check passwords **you own** or accounts **you manage** with written
> permission. Passwords are **never stored and never displayed**: anything
> you type is hashed in memory and discarded. Reuse is detected by comparing
> hashes, never plaintext. This tool contains no exploit code, no password
> cracking and no brute forcing.

## What it checks

| Check | Points | What it looks for |
|---|---|---|
| Length | 35 | 16+ characters is best, 12+ is good, under 8 is weak |
| Character classes | 40 | Lowercase, UPPERCASE, digit, symbol — 10 points each |
| Not a common password | 15 | Compared against a bundled list of well-known passwords |
| No obvious pattern | 10 | Sequences like `123`, `azerty`, or repeated characters like `aaa` |

Plus, separately from the score:

- **Reuse** — the SHA-256 hash of your password is compared with the hashes
  in the demo account list. A match means the same password is used twice.
- **Breach exposure (HIBP)** — k-anonymity: only the first 5 characters of
  the SHA-1 hash are sent to `api.pwnedpasswords.com`. Runs **only** when
  `HIBP_API_KEY` is set in the environment; otherwise the result is clearly
  `not checked — no API key`.

## Run it

```bash
cd password-breach-auditor
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Type a password to check its strength and reuse (hidden input, never stored).
2. Or click **Run demo audit** to audit the 8 demo accounts.
3. Download the Markdown report.

To enable the real HIBP breach check:

```bash
export HIBP_API_KEY=your_key_here   # Windows: set HIBP_API_KEY=your_key_here
python app.py
```

## CLI

```bash
python password_auditor.py check                 # type a password (hidden)
python password_auditor.py check --report report.md
python password_auditor.py audit                 # audit the demo accounts
python password_auditor.py audit --report report.md
```

## Demo data

`data/demo_accounts.json` — 8 fake accounts (`sara.demo`, `youssef.demo`…)
with **password hashes only** (SHA-256), a pre-computed strength score, and
flags for "common" and "in demo breach dataset". No real passwords anywhere.

Expected audit result: **6 of 8 accounts at risk** — 4 weak, 2 common,
2 sharing one password (omar.demo + salma.demo), 3 in the demo breach set.

`data/common_passwords.txt` — bundled list of well-known weak passwords,
used only to warn the user.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (check one password, demo audit, reports) |
| `password_auditor.py` | Command-line interface |
| `auditor.py` | Strength scoring, HIBP k-anonymity, hash-based reuse, audit |
| `db.py` | SQLite audit history (`passwords.db`) — counts only, never passwords |
| `data/` | Common-password list + demo accounts (hashes only) |
| `templates/`, `static/` | Web UI |
| `tests/test_auditor.py` | Unit tests (pytest) |

## Test it

```bash
pip install pytest
pytest -q
python password_auditor.py audit
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
