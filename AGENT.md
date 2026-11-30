# Agent card

- **Job:** watch one consenting person's Gmail inbox, find scam emails, quarantine them, and alert the owner on Telegram.
- **Trigger:** `scamshield run --every 60` polls new inbox mail. No human input is needed between trigger and result.
- **Actions it can take:** add the `ScamShield/Checked`, `ScamShield/Review` or `ScamShield/Quarantine` label (quarantine also removes INBOX), and send a Telegram message to the owner. Nothing else.

## What it uses

- **Model:** `qwen3.8-max` (Qwen 3.8 Max) through an OpenAI-compatible chat API, by default the Bitget hackathon endpoint. JSON mode, validated into a pydantic `Verdict`. The model has no tools. The call goes through ScamShield's guarded HTTP session, so it is inside the kill switch and the egress allowlist. Any other OpenAI-compatible API with JSON mode can be set in `LLM_BASE_URL`; only Qwen 3.8 Max has been tested.
- **Sponsor tools:**
  - akta.pro company search: the brand's real domains.
  - Keenable web search: the brand's official site, and scam reports about the sender.
  - Solari cloud browser: opens the link and takes a screenshot, never on the user's computer.
  - Treg was evaluated and not used, and Graphify is not used (see docs/SPONSORS.md).
- **Other services:** Gmail API (OAuth, `gmail.modify` scope) and the Telegram Bot API.
- **Stack:** Python 3.12, uv, google-api-python-client, google-auth-oauthlib, requests, Playwright (as a CDP client only, no local browser), tldextract, pydantic, python-dotenv, pytest. No agent framework: the loop is plain Python (`agent.py`), and decisions are a pure function (`policy.py`).
- **Website:** one static HTML file in `site/`, no framework, deployed on Vercel.

## What a judge needs to run it

- **No keys at all:** `uv sync`, then `uv run scamshield demo`. It runs the real pipeline, kill switch and trace on three sample emails with replayed service answers, and sends nothing. `uv run pytest -q` runs the 100 tests, also without keys.
- **A real run:** fill in `.env` from `.env.example` with six keys and a Google OAuth client. All have free tiers except the LLM (hackathon credit, or pay as you go) and Solari (Starter, first month free with the Agentware link). Use a **test Gmail account**, added as a test user on the Google OAuth consent screen. The README's setup section has the steps, about 15 minutes.
- **Cost of a test run:** each new email costs one model call, one akta search (0 credits) and up to two Keenable searches (free tier). A suspicious email with a link also opens one Solari browser session, about 10 to 15 seconds. Telegram, Gmail and akta cost nothing.
- **If something is missing,** `scamshield once` and `run` list the missing keys or files and point to `scamshield demo`.

## Traces and safety

- **Traces:** `traces/run-*.jsonl`, one line per step: what it saw, each check's result, the decision, and what it did. Secrets are redacted. `uv run scamshield tail` shows them live.
- **Safety:** what is enforced in code, and the test for each rule, is in SAFETY.md.
