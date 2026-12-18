# PROGRESS

Session log. Newest first. See `ROADMAP.md` for the plan.

## 2026-12-18 — Phases 1 & 2 (tests, bug fixes, security)

**Starting state:** single `app.py` Flask app, no tests, no docs. A Gmail app password
and the Flask secret key were hard-coded in `app.py` (and are still in git history).

**Done**
- Created `CLAUDE.md`, `ROADMAP.md`, `PROGRESS.md`, `.env.example`, `requirements-dev.txt`.
- Added pytest suite: `tests/` — 46 tests, all passing, also with `-W error`.
- Confirmed against the original code before fixing: weak passwords accepted at sign-up,
  listing with no photo created with blank image, `price="abc"` stored, `.html` uploads
  accepted, item names rendered as raw HTML by live search.
- Phase 1 fixes and Phase 2 hardening — see the checked items in `ROADMAP.md`.
- Checked end-to-end in Chromium: register → login → sell → wishlist heart → live search
  (XSS payload in the item name did not execute) → delete (photo files removed).

**Behaviour changes to know about**
- Production must now set `SECRET_KEY`, `MAIL_USERNAME`, `MAIL_PASSWORD` as environment
  variables; password-reset email fails (with a friendly message) until they are set.
  Changing `SECRET_KEY` logs everyone out once.
- `/favorite/<id>` and `/delete/<id>` accept POST only (GET returns 405). All buttons in the
  templates were updated.
- New sign-ups need a strong password and a valid phone number. Existing accounts are unaffected.
- Phone numbers are stored digits-only (`+971 50-123 4567` → `971501234567`).
- `app.run` no longer forces debug mode; use `flask --app app run --debug` or `FLASK_DEBUG=1`.

**Open items / follow-ups**
- ⚠️ Revoke the Gmail app password that was committed to this public repo and create a new
  one; removing it from the code does not remove it from git history.
- Uploads on Heroku/Render-style hosts are lost on redeploy (Phase 6).
- Next phase: **Phase 3 — Listing management**.
