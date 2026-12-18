# ROADMAP

Phased plan for eLanat. Each phase must leave the full test suite green
(`python -m pytest -q -W error`). Progress per session is logged in `PROGRESS.md`.

## Phase 0 — Baseline marketplace ✅ (existed before this roadmap)
- [x] Register / login / logout, password reset by email
- [x] Post items with multiple photos (gallery), item detail page, WhatsApp contact link
- [x] Home page listing + text search, live search via `/api/search`
- [x] Seller dashboard with delete, wishlist (favorites)
- [x] Admin overview page (users, ads, total value)

## Phase 1 — Test suite & bug fixes ✅
- [x] pytest suite covering every route
- [x] Sign-up enforces the same strong-password rule as password reset
- [x] Email format and phone number validated; phone normalised to digits for wa.me links
- [x] Selling validates required fields and price (whole number ≥ 0) instead of storing junk
- [x] Listing without a photo is rejected; an empty first file no longer leaves a blank thumbnail
- [x] Upload filenames shortened to `<uuid>.<ext>` (long names overflowed the 100-char column on Postgres)
- [x] Login / duplicate-email checks are case-insensitive
- [x] Flash messages shown on every page (previously piled up and appeared on the login page) and styled
- [x] Password-reset email uses the configured sender; removed SQLAlchemy deprecation warnings

## Phase 2 — Security hardening ✅
- [x] Credentials and secret key moved out of code into environment variables (`.env.example`)
- [x] CSRF token on every POST form
- [x] Favorite and delete are POST-only (no more one-click GET links that other sites can trigger)
- [x] Stored XSS fixed in live search (API data escaped in JS; query URL-encoded)
- [x] Only image uploads accepted (blocked HTML/script uploads served from our own domain); upload size limit
- [x] Open redirects closed (`next` after login, wishlist "back" redirect)
- [x] Deleting a listing also deletes its photo files
- [x] Debug mode off unless `FLASK_DEBUG=1`

## Phase 3 — Listing management ⏭ next
- [ ] Edit a listing (text fields, add/remove photos, choose main photo)
- [ ] Mark as sold / reactivate; sold items hidden from home & search
- [ ] Newest-first ordering and pagination on home, dashboard and wishlist
- [ ] Seller sees item count / basic stats on dashboard

## Phase 4 — Search & discovery
- [ ] Category, condition and price-range filters (server + live search)
- [ ] Sort by newest / price
- [ ] Home page `?q=` search also matches tags (like the API does)
- [ ] Escape `%` / `_` in search terms

## Phase 5 — Accounts
- [ ] Profile page: edit phone/username, change password
- [ ] Forgot-password response that does not reveal whether an email is registered
- [ ] Login rate limiting / lockout after repeated failures
- [ ] Email verification on sign-up

## Phase 6 — Production readiness
- [ ] Database migrations (Flask-Migrate / Alembic) instead of `create_all`
- [ ] Persistent image storage (S3/Cloudinary) — host disks such as Heroku/Render are wiped on redeploy
- [ ] GitHub Actions CI running the test suite on every push
- [ ] Pin dependency versions; structured logging; custom 404/500 pages
