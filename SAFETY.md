# Safety: what is enforced in code

| Guardrail | Where | Test |
|---|---|---|
| The model has no tools; it only returns a `Verdict` | `classify.py` (chat completion in JSON mode, no `tools`, validated into `Verdict`) | `test_classify.py::test_returns_parsed_verdict` |
| Actions come from an allowlist: `label_checked`, `label_review`, `quarantine` | `gmail.py::GmailBox.apply` (`LABELS`) | `test_gmail.py::test_unknown_action_is_refused` |
| No send, reply, draft, trash or delete; no click, type or fill on pages | whole package | `test_no_forbidden_calls.py` |
| Quarantine can be undone (a label, plus removing INBOX) | `gmail.py` | `test_gmail.py::test_quarantine_adds_label_and_removes_inbox` |
| Every Gmail change is re-read and confirmed, or the run raises | `gmail.py::apply` | `test_gmail.py::test_unconfirmed_change_raises` |
| Kill switch: STOP is checked before every tool call and HTTP request; pending calls are cancelled | `guard.py` | `test_guard.py` (stop, map cancel, http after stop), `test_agent.py::test_no_gmail_change_after_kill_switch` |
| Egress allowlist for ScamShield's own HTTP session (akta, Keenable, Solari sessions, Telegram, and the LLM host from `LLM_BASE_URL`) | `guard.py::_GuardedAdapter`, hosts in `cli.py::allowed_hosts` | `test_guard.py::test_egress_to_unlisted_host_is_blocked`, `test_demo.py::test_llm_host_from_env_is_allowed` |
| The model can't switch the checks off: brand, scam-report and sender checks always run, and the page check runs on any red flag | `agent.py::process` | `test_review_fixes.py::test_c1_injected_zero_score_still_runs_checks_and_is_reviewed` |
| An email that can't be read or checked is labelled for review and the owner is told; it never sits unlabelled | `agent.py::run_once`, `_fail_safe` | `test_review_fixes.py::test_c2_*` |
| Mail verified as sent from the brand's own domain is never quarantined, only reviewed | `policy.py` | `test_review_fixes.py::test_i1_verified_sender_is_capped_at_review` |
| Every address in an alert is sent as code text, which Telegram never makes tappable, with link previews off; if Telegram rejects the formatting, the alert falls back to defanged text (`hxxps://evil[.]xyz`) | `alert.py` | `test_review_fixes.py::test_i9_alert_is_defanged_and_previews_disabled`, `test_i9_rejected_formatting_falls_back_to_defanged_text` |
| Alerts go only to the owner's chat, and never include the email body | `alert.py` | `test_alert.py` |
| Links are visited without their query or fragment; only http(s) | `checks/solari.py::safe_url` | `test_checks.py` (solari tests) |
| Only the sender domain is sent to search, never email text | `checks/keenable.py` | `test_checks.py::test_keenable_counts_results_that_mention_scams` |
| Unknown is never safe: a failed check gives `None`; a failed model check gives review + alert | `policy.py`, `agent.py` | `test_policy.py::test_failed_model_check_is_reviewed_never_checked`, `test_agent.py` |
| Audit trail with secrets redacted (keys by name, and tokens inside strings) | `trace.py` | `test_trace.py` |
| Trap Pack answer files are refused | `trap.py` | `test_trap.py` |

## What is not enforced, said plainly
- The Gmail OAuth scope (`gmail.modify`) would allow sending. Only the code and its test prevent it.
- Gmail (googleapiclient), Google sign-in and the Playwright browser connection use their own HTTP clients. They are outside the egress allowlist, but each call is still behind the kill switch and recorded in the trace.
- Releasing a Solari browser session deliberately bypasses the kill switch: cleanup has to run after STOP, or the cloud browser keeps running and billing. It calls one fixed host and path.
- Solari's documentation doesn't describe how isolated a browser session is.
