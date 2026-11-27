# Agent card

- **Job:** watch one consenting person's Gmail inbox, find scam emails, quarantine them, and alert the owner on Telegram.
- **Trigger:** `scamshield run --every 60` polls new inbox mail. No human input is needed between trigger and result.
- **Model:** `claude-opus-5-5` through the Anthropic Python SDK, `messages.parse` structured output (`Verdict`), effort `medium`, with no tools.
- **Stack:** Python 3.12, uv, google-api-python-client (Gmail), requests, Playwright (CDP client only), tldextract, pydantic, pytest.
- **Sponsor tools:** akta.pro (company search: the brand's real domain), Keenable (web search for scam reports), Solari (cloud browser to open and screenshot the link). Graphify was used while building. Treg was evaluated and not used (see docs/SPONSORS.md).
- **Actions it can take:** add the `ScamShield/Checked`, `ScamShield/Review` or `ScamShield/Quarantine` label (quarantine also removes INBOX), and send a Telegram message to the owner. Nothing else.
- **Traces:** `traces/run-*.jsonl`, one line per step.
- **Safety:** see SAFETY.md.
