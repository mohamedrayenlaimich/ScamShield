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

Phases 0-11 are ready:

- Phase 0 — Foundations: FastAPI app, environment config, SQLite schema, health check
- Phase 1 — Pattern Engine: deterministic scam rules and signals
- Phase 2 — AI Judge: free-tier providers with rules-only fallback
- Phase 3 — Screenshot Extractor: reads message text from screenshots
- Phase 4 — Link Guard: static link inspection, links are never opened
- Phase 5 — Elderly-first PWA frontend: text, photo, and link checking, voice, emergency checklist
- Phase 6 — Family Circle: trusted contact, hashed code word, one-tap alert
- Phase 7 — Training and Community: spot-the-scam game with score and progress, community scam alerts, and a scam-type report form that stores no personal data
- Phase 8 — Free deploy preparation: Neon Postgres support through `DATABASE_URL` (SQLite stays local), `render.yaml`, rate limiting, privacy page, and a wake-up loading screen (prepared, not deployed yet)
- Phase 9 — Figma design system and responsive cream/green UI
- Phase 10 — Strong link protection: D17 blocklist, Tunisian brand checks, reputation databases, and domain age intelligence
- Phase 11 — Design polish: upgraded landing hero, tappable demo examples, verdict screen polish, micro-interactions, dark mode, toast notifications, inline empty-state illustrations, footer, and PWA install prompt

260 tests are passing.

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
| `GOOGLE_SAFE_BROWSING_API_KEY` | empty | Optional free Safe Browsing reputation lookup |
| `URLHAUS_API_KEY` | empty | Optional free abuse.ch URLhaus reputation lookup |

OpenPhish uses its public feed and needs no key. Reputation keys are optional:
missing keys or lookup errors are skipped silently and the other link layers
still decide the verdict.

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
   `OPENROUTER_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_API_KEY`. Set
   them in the Render dashboard, never in the repo and never in chat. For local
   development, put values only in `.env` (copied from `.env.example`).
4. Open the public Render link on a real phone, add it to the home screen,
   and test the WhatsApp family alert for real.
5. If any page asks for a card, stop. This deploy is $0 forever.

Render Free sleeps after 15 minutes idle, so the first visit can wait about a
minute; the app shows a friendly "one moment" loading screen while the server
wakes up. Family data and community alerts persist in Neon across restarts.

## Link protection layers

Links are inspected without opening the website. The final verdict is the most
severe result from every layer that ran, so no layer can lower another layer's
SCAM:

1. **Confirmed scam blocklist**: `walletedinar.com`, `.org`, `.net`, and
   `.com.tn` and their subdomains are SCAM because they imitate D17 / La Poste
   (the official site is `d17.tn`).
2. **Tunisian brand check**: domains that copy Tunisian banks, telecoms, and
   public companies (D17, e-Dinar, La Poste, BIAT, Attijari, BNA, STB, BH, Amen
   Bank, Ooredoo, Orange, Tunisie Telecom, STEG, SONEDE, CNAM, CNSS) but are
   not on their official domain are SCAM. Leetspeak is normalized. Short brands
   (`tt`, `stb`, `bna`, `bh`) only trigger with a lure word such as `login`,
   `verify`, `secure`, `wallet`, `pay`, `compte`, or `activation`. Official
   `d17.tn` and `poste.tn` over HTTPS stay LOOKS_SAFE. A `.tn` ending alone is
   never treated as proof of safety.
3. **Static link signals**: existing checks for fake brands, IP hosts, short
   links, suspicious endings, login lures, and hidden URL tricks.
4. **Global reputation databases**: Google Safe Browsing (when
   `GOOGLE_SAFE_BROWSING_API_KEY` is set), abuse.ch URLhaus (when
   `URLHAUS_API_KEY` is set), and the OpenPhish public feed (no key, refreshed
   at most every 6 hours). Any known phishing or malware report makes the link
   SCAM. Only the URL or domain being checked is sent. Results are cached per
   domain for 6 hours in the app database. Missing keys, timeouts, and errors
   are skipped silently.
5. **Domain age intelligence**: RDAP registration-date lookup (free, no key,
   3-second timeout, cached 24 hours, cached in the app database, never fetches
   the website). A domain younger than 30 days with another warning signal is
   raised one level; a domain younger than 7 days with a brand name or lure word
   is SCAM. If RDAP fails or has no date, the verdict does not change.

LOOKS_SAFE is returned only when every layer that ran found nothing. Uncertainty
still means SUSPICIOUS.

### Get a free Google Safe Browsing key

1. Open the Google Cloud Console and create a free project (no card needed).
2. Enable the **Google Safe Browsing API** for that project.
3. Create an API key under **Credentials** and copy it.
4. Put it in `.env` locally as `GOOGLE_SAFE_BROWSING_API_KEY=...` or set it in
   the Render dashboard. Never commit the key or paste it in chat.

For URLhaus, create a free Auth-Key at abuse.ch and set `URLHAUS_API_KEY`
the same way. Both keys are optional.

## Safety rules

- Never guarantee a message is safe; uncertainty means SUSPICIOUS.
- Rules can veto the AI.
- Never visit suspicious links; links are inspected statically and never opened automatically.
- Screenshots are never stored; raw images are deleted after analysis.
- Codes and card numbers are redacted before anything is stored.

## License

MIT — see `LICENSE`.
