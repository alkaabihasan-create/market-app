# CLAUDE.md

Guidance for Claude (and other contributors) working in this repository.

## What this is

**eLanat** — a small classifieds marketplace (UAE, prices in AED) built with Flask.
Users register, post items with photos, browse/search, save items to a wishlist,
and contact sellers via WhatsApp. One admin account sees platform totals.

## Layout

| Path | Purpose |
| --- | --- |
| `app.py` | The whole backend: config, models, routes, helpers. Single module, no app factory. |
| `templates/` | Jinja pages. `_flashes.html` is the shared flash-message partial. |
| `static/style.css` | Shared styles (most page styling is inline in templates). |
| `static/uploads/` | User photos. DB stores paths as `static/uploads/<name>`. |
| `tests/` | pytest suite. `conftest.py` sets env vars **before** importing `app`. |
| `ROADMAP.md` | Phased plan. `PROGRESS.md` is the log of what was done each session. |

Models: `User`, `Item`, `ItemImage` (gallery), and the `user_favorites` association table.
Tables are created with `db.create_all()` at import — there are **no migrations yet**,
so adding/changing columns needs a manual `ALTER TABLE` on the production Postgres DB
(see ROADMAP Phase 6). Do not change existing column types/lengths casually.

## Commands

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q                 # full suite (~20s)
python -m pytest -q -W error        # also must pass: no warnings allowed
flask --app app run --debug         # local dev server on :5000 (SQLite elanat.db)
```

Production runs `gunicorn app:app` (see `Procfile`) with `DATABASE_URL` pointing at Postgres.

## Configuration

All secrets come from environment variables — see `.env.example`.
**Never commit credentials.** Required in production: `SECRET_KEY`, `DATABASE_URL`,
`MAIL_USERNAME`, `MAIL_PASSWORD`. `UPLOAD_FOLDER` and `MAIL_SUPPRESS_SEND` exist for tests.

## Rules for changes

- Run the full test suite before and after every change; add tests for new behaviour.
- Every POST form must include `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`.
  A POST without it gets 400 (`csrf_protect` in `app.py`).
- State-changing routes (`/favorite/<id>`, `/delete/<id>`, anything new) are **POST only**.
- Redirects built from user input go through `is_safe_redirect` / `redirect_back`.
- Never build HTML from API data in JS without `esc()` (see `templates/home.html`).
- Uploads: only `ALLOWED_IMAGE_EXTENSIONS`, saved as `<uuid hex>.<ext>`; keep stored paths ≤ 100 chars.
- Keep route URLs and endpoint names stable — templates hard-code paths like `/item/<id>`.
- New pages that can receive a flash should `{% include "_flashes.html" %}`.
- Update `PROGRESS.md` (and `ROADMAP.md` checkboxes) at the end of each work session.
