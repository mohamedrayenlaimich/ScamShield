# ScamShield Family

ScamShield Family protects parents and grandparents everywhere from scam
messages. Paste or screenshot a suspicious WhatsApp message, SMS, link, or
number and get a verdict — **SCAM / SUSPICIOUS / LOOKS SAFE** — with 3 simple
reasons in Derja, French, or English, clear next steps, a one-tap family alert
with a secret code word, and an emergency checklist for when something was
already clicked or paid. Built elderly-first: big buttons, plain words, and
voice. It never guarantees a message is safe: uncertainty means
**SUSPICIOUS**.

## Status

Phases 0-8 are ready:

- Phase 0 — Foundations: FastAPI app, environment config, SQLite schema, health check
- Phase 1 — Pattern Engine: deterministic scam rules and signals
- Phase 2 — AI Judge: free-tier providers with rules-only fallback
- Phase 3 — Screenshot Extractor: reads message text from screenshots
- Phase 4 — Link Guard: static link inspection, links are never opened
- Phase 5 — Elderly-first PWA frontend: text, photo, and link checking, voice, emergency checklist
- Phase 6 — Family Circle: trusted contact, hashed code word, one-tap alert
- Phase 7 — Training and Community: spot-the-scam game with score and progress, community scam alerts, and a scam-type report form that stores no personal data
- Phase 8 — Free deploy preparation: Neon Postgres support through `DATABASE_URL` (SQLite stays local), `render.yaml`, rate limiting, privacy page, and a wake-up loading screen (prepared, not deployed yet)

189 tests are passing.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # optional in dev; defaults work without .env
uvicorn backend.main:app --reload
```

Open the app at http://127.0.0.1:8000/app/ and check health at
http://127.0.0.1:8000/health — it should return:

```json
{"status": "ok", "app": "scamshield-family", "phase": 8}
```

The SQLite database (`scamshield.db` by default) is created on startup. If
`DATABASE_URL` is empty, the app uses SQLite; if `DATABASE_URL` is set, the
app uses Postgres.

Production-style start command (Render sets `PORT`; locally use any free port):

```bash
uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```

## Tests

```bash
python -m pytest
```

## Environment

All settings come from environment variables (see `.env.example`). Keys go in
`.env` only: copy `.env.example` to `.env` and fill in what you need. Never
commit `.env` or any real API keys. The app works rules-only with no keys; AI
providers are optional free tiers.

| Variable | Default | Purpose |
|----------|---------|---------|
| `APP_ENV` | `dev` | Environment name |
| `DATABASE_PATH` | `scamshield.db` | SQLite file path (used when `DATABASE_URL` is empty) |
| `DATABASE_URL` | empty | Neon Postgres connection string; empty means local SQLite |
| `PORT` | `8000` | Server port (Render sets this automatically) |
| `DEFAULT_LANGUAGE` | `fr` | Default language |
| `GEMINI_API_KEY` | empty | Optional free-tier AI provider |
| `GROQ_API_KEY` | empty | Optional free-tier AI provider |
| `OPENROUTER_API_KEY` | empty | Optional free-tier AI provider |

## Deploy free ($0, no card)

Render Free wipes local files on spin-down, so production data lives in Neon
Free Postgres. Local development still uses SQLite.

1. Create a free Neon project (no card). Copy its Postgres connection string.
   Keep it private: never put it in the repo, a commit, or a chat message.
2. Push this repository to GitHub, then create a Render Web Service from the
   repo and choose the **Free** plan. `render.yaml` sets the build command
   (`pip install -r requirements.txt`), the start command
   (`uvicorn backend.main:app --host 0.0.0.0 --port $PORT`), and the health
   check `/health`.
3. In Render only, set these environment variables: `DATABASE_URL` (the Neon
   connection string) and optionally `GEMINI_API_KEY`, `GROQ_API_KEY`,
   `OPENROUTER_API_KEY`. Set them in the Render dashboard, never in the repo
   and never in chat. For local development, put values only in `.env`
   (copied from `.env.example`).
4. Open the public Render link on a real phone, add it to the home screen,
   and test the WhatsApp family alert for real.
5. If any page asks for a card, stop. This deploy is $0 forever.

Render Free sleeps after 15 minutes idle, so the first visit can wait about a
minute; the app shows a friendly "one moment" loading screen while the server
wakes up. Family data and community alerts persist in Neon across restarts.

## Safety rules

- Never guarantee a message is safe; uncertainty means SUSPICIOUS.
- Rules can veto the AI.
- Never visit suspicious links; links are inspected statically and never opened automatically.
- Screenshots are never stored; raw images are deleted after analysis.
- Codes and card numbers are redacted before anything is stored.

## License

MIT — see `LICENSE`.
