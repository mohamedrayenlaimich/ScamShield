# ScamShield Family

ScamShield Family protects parents and grandparents everywhere from scam
messages. A user shares a screenshot, pastes text, a link, or a phone number
from WhatsApp, SMS, Facebook, or email — and gets a verdict in big, simple
words plus voice (Derja / French / English first, more languages later):

- **SCAM / SUSPICIOUS / LOOKS SAFE**
- Three simple reasons
- Exactly what to do next
- One-tap alert to a trusted family member

The project is **$0 forever**: free and open-source tools only, no paid
services, no credit card. It never guarantees a message is safe:
uncertainty means **SUSPICIOUS**, deterministic rules can veto AI, suspicious
links are never opened automatically, screenshots are deleted after analysis,
and codes and card numbers are redacted before storage.

## Current status: Phase 0 — Foundations

What exists right now:

- FastAPI app with `GET /` and `GET /health`
- Environment-only settings in `backend/config.py`
- SQLite schema initialization in `backend/db.py` (8 tables)
- Empty `backend/agents/` and `backend/ai/` packages for later phases
- Tests, requirements, `.env.example`, `.gitignore`, architecture notes

Nothing else is implemented yet: no message checking, OCR, AI calls, link
analysis, family alerts, trainer, or frontend UI.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # optional in dev; defaults work without .env
uvicorn backend.main:app --reload
```

Open http://127.0.0.1:8000/health — it should return:

```json
{"status": "ok", "app": "scamshield-family", "phase": 0}
```

The SQLite database (`scamshield.db` by default) is created on startup.
Copy `.env.example` to `.env` to override settings; never commit `.env` or any
real API keys.

## Tests

```bash
python -m pytest
```

## Configuration

All settings come from environment variables (see `.env.example`):

| Variable | Default | Purpose |
|----------|---------|---------|
| `APP_ENV` | `dev` | Environment name |
| `DATABASE_PATH` | `scamshield.db` | SQLite file path |
| `DEFAULT_LANGUAGE` | `fr` | Default language |
| `GEMINI_API_KEY` | empty | Phase 2 placeholder |
| `GROQ_API_KEY` | empty | Phase 2 placeholder |
| `OPENROUTER_API_KEY` | empty | Phase 2 placeholder |

## Phase list

- **Phase 0 — Foundations** (done): runnable skeleton, config, database schema,
  health check
- **Phase 1 — Extractor**: screenshot (OCR) / text / link / phone intake
- **Phase 2 — AI provider layer + Link Guard**: free-tier providers, safe link
  inspection (links never auto-opened)
- **Phase 3 — Pattern Engine**: deterministic scam rules and signals
- **Phase 4 — AI Judge**: language-aware structured risk analysis
- **Phase 5 — Verdict Composer**: verdict, reasons, next steps, voice, frontend UI
- **Phase 6 — Family Guardian**: trusted contacts, code word, one-tap alerts
- **Phase 7 — Trainer**: spot-the-scam game and streaks

See `docs/ARCHITECTURE.md` for details.
"# ScamShield" 
