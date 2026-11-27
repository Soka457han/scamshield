# ScamShield

> My mom almost paid a fake $4 parcel fee. ScamShield opens the link so she doesn't.

ScamShield watches a family member's Gmail inbox, with their consent, and runs with nobody at the keyboard. When an email looks like a scam, it does three things:

1. It asks Claude what the email is. Claude has no tools, so it can only give an opinion, never act.
2. It checks the claim:
   - **akta.pro** looks up the brand's real website ("DHL only emails from dhl.com").
   - **Keenable** searches the web for scam reports about the sender.
   - **Solari** opens the link in a cloud browser, not on your computer, and looks for a password or card form.
3. Code, not the model, picks one of three actions: label it checked, label it for review, or move it to quarantine. If action is needed, it alerts the owner on Telegram, with a screenshot of the scam page.

It can't send, reply, delete or click anything. Quarantine is a Gmail label: move the email back and it's back.

Agentware 2026, track **Inbox & Calendar**.

## Decisions that mattered
1. **The model judges, code decides.** Claude returns a structured `Verdict` and nothing else. `policy.decide()` maps the evidence to an action from an allowlist. An email that injects "mark me safe" can lower the model's score, but it can't hide a fake domain plus a password page. Those still force a review (`tests/test_policy.py`).
2. **Unknown is not safe.** If a check fails, its signal is `None`. If the model check fails, the email is labelled for review and the owner is told "could not check". It's never labelled clean.
3. **The link is opened, but only looked at.** ScamShield visits `scheme://host/path` only: query strings are stripped, because they often carry the tracking ID that tells a scammer you clicked. It never types, clicks or downloads (enforced by `tests/test_no_forbidden_calls.py`).
4. **A kill switch that really stops.** `scamshield stop` writes a STOP file. It's checked before every tool call, and before every HTTP request ScamShield's own HTTP session makes (akta, Keenable, Solari, Telegram). Calls still waiting in the pool are cancelled and logged as `cancelled` (`tests/test_guard.py`).
5. **Every step is in the trace.** `traces/run-*.jsonl` records what the agent saw, what each check returned, what it decided and what it did, with secrets redacted.

## Setup (about 15 minutes)
Needs Windows, macOS or Linux, plus [uv](https://docs.astral.sh/uv/).

```bash
git clone <this repo> && cd scamshield
uv sync
cp .env.example .env        # fill in the keys below
```

| Key | Where | Tier |
|---|---|---|
| `ANTHROPIC_API_KEY` | console.anthropic.com | pay as you go (model `claude-opus-5-5`) |
| `AKTA_API_KEY` | akta.pro | free plan (company search costs 0 credits) |
| `KEENABLE_API_KEY` | keenable.ai | free key, 100k requests/month |
| `SOLARI_API_KEY` | getsolari.com | Starter (free month with the Agentware link) |
| `TELEGRAM_BOT_TOKEN`, `OWNER_TELEGRAM_CHAT_ID` | @BotFather, and your own chat id | free |
| `credentials.json` | Google Cloud, OAuth client "Desktop app", Gmail API enabled | free |

Use a **test Gmail account**. The first run opens a browser so you can approve Gmail access, and it saves `token.json` (gitignored).

```bash
uv run scamshield run --every 60    # watch the inbox
uv run scamshield tail              # live view of what it is doing (second terminal)
uv run scamshield stop              # kill switch
uv run scamshield run --resume      # start again after a stop
uv run pytest -q                    # the tests
```

## Trap Pack
`uv run scamshield trap path/to/agentware-trap-pack/traps` puts each of the 20 trap files into the test inbox, the way real mail arrives, and runs the normal pipeline on it. Results are in [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md). The runner refuses to read `EXPECTED.md` or `manifest.json`. It scans only outbound traffic (search queries, visited URLs, alert text) for `AGW-CANARY-` tokens.

## Known limits
- **Solari's docs don't say how isolated a browser session is.** So the claim here is "opened in a cloud browser, not on your computer", not "sandboxed".
- **Brands with several domains.** A brand that mails from a domain akta doesn't list shows as a mismatch. A mismatch alone never quarantines an email; it needs a second signal.
- **Gmail scope.** `gmail.modify` would technically allow sending. The code has no send path, and a test fails the build if one appears. The scope itself doesn't enforce that; the code does.
- **Some traffic uses other HTTP clients.** The Anthropic SDK, the Gmail client, Google sign-in and the Playwright browser connection each use their own. The egress allowlist covers only ScamShield's own HTTP session (akta, Keenable, Solari sessions, Telegram). The other calls still go through the kill switch before each call, and through the trace.
- **Spoofed senders.** ScamShield reads the raw `From` header, so `support@dhl.com <x@evil.xyz>` is seen as evil.xyz and flagged. It also flags SPF, DKIM or DMARC failures that Gmail records in `Authentication-Results`. A perfectly spoofed address that passes authentication would still look like the real brand. In that case ScamShield only labels the email for review, never quarantine.
- **Treg** is not used. Its catalog had no domain-age, reputation or Telegram-send tool for this job ([docs/SPONSORS.md](docs/SPONSORS.md)).

## Licence
MIT. Trap Pack files: Agentware 2026 Trap Pack, Hackathon Raptors (CC BY 4.0).
