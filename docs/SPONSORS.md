# Sponsor notes

Checked from each sponsor's public docs on 2026-11-28. Live spike results get added once keys are in `.env`.

- **akta.pro:** `GET https://api.akta.pro/api/v1/company/search?query=` with the `x-api-key` header. It costs 0 credits and returns fuzzy matches. Live (2026-11-30): exact-name matching missed DHL, UPS, "Apple Inc." and multi-domain brands, and trusted junk ("Facebook" -> a Shopify store, "DHL Express" -> a Turkish courier). ScamShield now cleans names (suffixes, glued words, parent company), keeps entries with `akta_rank` <= 50,000, and adds a Keenable "<brand> official website" vote (a clear majority of the top 5).
- **Keenable:** `POST https://api.keenable.ai/v1/search` with the `X-API-Key` header and `{query, max_results}` in the body. It returns `results[].title/url/snippet`.
- **Solari:** `POST https://api.getsolari.com/sessions` with Bearer auth returns `cdpEndpoint`, which Playwright opens with `connect_over_cdp`. `DELETE /sessions/{id}` ends the session. The docs don't state how isolated a browser session is.
- **Treg:** one token (`X-Treg-Token`) for many providers. Its catalog had no WHOIS/RDAP domain age, no URL reputation, and no Telegram send. Not used.
