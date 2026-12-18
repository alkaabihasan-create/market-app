# eLanat Marketplace

A Flask classifieds marketplace: post items with photos, search, wishlist, and contact sellers on WhatsApp.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
flask --app app run --debug        # http://127.0.0.1:5000
python -m pytest -q                # run tests
```

Configuration is by environment variables — see `.env.example`.
Development notes: `CLAUDE.md` · Plan: `ROADMAP.md` · Status: `PROGRESS.md`.
