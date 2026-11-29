# NEXORA incident engine

JSM alert → extract (start time, VPLMN, error type) → validate → OpenSearch impacted ICCIDs → severity → AI-picked status page draft → engineer approval. Nothing is published automatically.

## Run

Web: `python app.py`, then open http://127.0.0.1:5000/nexora/incident

CLI:

```
python -m nexora.engine --list
python -m nexora.engine --tiny-id 65928
python -m nexora.engine --vplmn "Tele2 Sverige AB" --iccids 340 --duration 30   # manual mode, no OpenSearch

# Manual mode: you supply the impacted device count and duration, no Chrome/OpenSearch
python -m nexora.engine --vplmn "Tele2 Sverige AB" --start "2026-11-29 09:40" --iccids 340 --duration 45 --country Sweden
python -m nexora.engine --tiny-id 65928 --iccids 340 --duration 45     # alert from JSM, count typed in
```

On the web page, "Impact data: Manual entry" (the default) shows fields for impacted devices, duration and country. "Alert source: Type alert details" lets you enter the VPLMN, error type and start time when JSM can't be reached.

## One-time setup

1. `pip install -r requirements.txt`
2. `.env`:
   - JSM: `JIRA_USER_EMAIL` + `JIRA_API_TOKEN` (email + Atlassian API token), **or** `JSM_ALERT_API_KEY` (JSM Operations API integration key, sent as `GenieKey`).
   - AI: `OPENROUTER_API_KEY`. Models are set in `nexora_config.json -> ai.models` (free Google Gemma first, then another free model). Without a key, a rule-based pick is used.
3. Connect the VPN (the OpenSearch domain is a VPC endpoint).
4. The first live run opens a separate Chrome window with its own profile (`.nexora_chrome_profile/`). Sign in to OpenSearch Dashboards there once; the login is kept. Keep that window open (it can be minimised).

## How the OpenSearch step works

NEXORA attaches to that Chrome window over the DevTools protocol (port 9222) and sends the query through the Dev Tools console proxy (`/_dashboards/api/console/proxy`), which is what the Dev Tools "play" button does. No OpenSearch credentials are stored by NEXORA. The exact query is shown in the page under "Dev Tools query" so you can paste it into Dev Tools yourself.

Count = distinct `doc.iccid` where VPLMN (or roaming partner) and `doc.result_detail` match the alert, between alert start −60 min and +60 min (capped at now). An exact composite-aggregation count is used; the same window on the previous day is shown for comparison.

## Configuration (`nexora/nexora_config.json`)

- `severity_thresholds`: ICCID count → P1–P4 (currently placeholders: 1000 / 200 / 50 / 1).
- `time_window`: minutes before/after the alert start.
- `alert_profiles`: alert scope (`MVNO-EU`, `MVNO-US`, `Diameter/Sigtran`) → indices and `result_detail` values.
- `templates.search_paths`: an `.xlsx` (columns like Product Family / Severity / Generic Name / Generic Body) is used if present, else the Confluence `Sub-Category+Templates.doc` export.

## Files

- `engine/alerts.py` JSM fetch, extraction, validation
- `engine/opensearch.py` query builder, Chrome backend (live OpenSearch), auto-login, active-device count
- `engine/severity.py` thresholds
- `engine/templates.py` template library loader
- `engine/template_ai.py` AI pick + fill (OpenRouter), rule-based fallback
- `engine/pipeline.py` orchestration
- `incident_routes.py`, `templates/incident.html` web page and API
- Approvals are logged to `data/nexora_approvals.jsonl`
