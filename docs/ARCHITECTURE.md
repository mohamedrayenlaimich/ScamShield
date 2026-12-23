# ScamShield Family — Architecture

## Mission

ScamShield Family protects parents and grandparents everywhere from scam
messages. A user shares a screenshot, pastes text, a link, or a phone number
from WhatsApp, SMS, Facebook, or email. The app answers in big, simple words
and voice (Derja / French / English first, more languages later):

- Verdict: **SCAM**, **SUSPICIOUS**, or **LOOKS SAFE**
- Three simple reasons
- Exactly what to do next
- One-tap alert to a trusted family member

## Non-negotiable rules

- **$0 forever**: free and open-source only. No paid service, no card, ever.
- **No secrets in code**: configuration comes from environment variables only;
  `.env` is gitignored. Never log or print secret values.
- **Never guarantee safety**: no message is ever declared 100% safe.
  Uncertainty defaults to **SUSPICIOUS**.
- **Rules can veto AI**: deterministic checks outrank any AI verdict.
- **Never auto-open suspicious links**: links are inspected, never visited
  automatically.
- **Privacy by default**: screenshots are deleted after analysis; codes and
  card numbers are redacted before anything is stored.
- **Human confirmations for sensitive actions**: family alerts and code words
  are explicit actions, never silent.

## Phases

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Foundations: skeleton, env config, SQLite schema, health check | Done |
| 1 | Extractor: screenshot (OCR) / text / link / phone intake | Done |
| 2 | AI provider layer (free tiers only) + Link Guard | Done |
| 3 | Pattern Engine: deterministic scam rules and signals | Done |
| 4 | AI Judge: language-aware, structured risk analysis | Done |
| 5 | Verdict Composer: SCAM / SUSPICIOUS / LOOKS SAFE + reasons + next steps + voice | Done |
| 6 | Family Guardian: trusted contacts, code word, one-tap alerts | Done |
| 7 | Trainer: spot-the-scam game and streaks | Done |
| 8 | Free deploy preparation: Neon Postgres, Render Free, rate limits, privacy, wake-up loading | Prepared, not deployed |

## Layout

```
docs/ARCHITECTURE.md     this document
frontend/                UI (added in a later phase)
backend/
  main.py                FastAPI app and HTTP routes
  config.py              settings loaded from environment variables
  db.py                  SQLite connection + schema initialization
  agents/                analysis agents (later phases)
  ai/                    model provider layer (Phase 2)
tests/                   pytest suite
```

## Data model (SQLite)

- `users` — people using the app (name, language, country, created_at)
- `family_members` — trusted contacts linked to a user
- `family_settings` — code word hash and alert preferences
- `checks` — redacted analysis records (input kind, signals, risk score, verdict)
- `alerts` — alerts sent to family members
- `scam_patterns` — anonymized, redacted patterns seen across reports
- `training_progress` — trainer streaks and scores
- `ai_usage` — token and cost tracking for free-tier providers

Only redacted content is stored. Raw screenshots are never persisted.

## Configuration

All settings come from environment variables (see `.env.example`):

- `APP_ENV` (default `dev`)
- `DATABASE_PATH` (default `scamshield.db`)
- `DEFAULT_LANGUAGE` (default `fr`)
- `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY` (empty by default;
  unused until Phase 2)

## Verdict pipeline (future phases)

```
Input (screenshot / text / link / phone)
  -> Extractor        (Phase 1)
  -> Link Guard       (Phase 2)
  -> Pattern Engine   (Phase 3)
  -> AI Judge         (Phase 4)
  -> Verdict Composer (Phase 5)   rules can veto AI; uncertainty => SUSPICIOUS
  -> Family Guardian  (Phase 6)   one-tap alert to trusted contact
```

Every stage must degrade gracefully when a provider is unavailable or over
quota: the app still returns a conservative verdict from deterministic rules.
