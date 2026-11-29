# NEXORA: move to Qdrant (plan for Claude Code)

Run this from the repo root (`C:\Semetch\OpenSearch-nexora`). Tell Claude Code:
"Read NEXORA_QDRANT_PLAN.md and do it step by step. Commit after each step."

## Background (decided)

- Replace ChromaDB with **Qdrant**, local. Use embedded mode (`./qdrant_data`) for development on Windows.
  Use the Docker server (`QDRANT_URL`) when more than one process needs it.
- Every record has two vectors: **dense** (meaning, `BAAI/bge-base-en-v1.5`) and **BM25** (exact words
  like network names, error codes and IDs). Searches fuse both with RRF inside Qdrant.
- There are three Qdrant collections:
  - `gnoc_tickets`: GNOC JSM tickets from the past year
  - `status_templates`: the two Statuspage template `.doc` files
  - `alert_actions`: `Alert_Action_Mapping-v0.csv`, which says what to do next for each alert pattern
- Remove the Know Your Customers, Cheat Sheet (terminologies) and Status Monitor (status_page) modules.
- No LangChain, LangGraph or GraphRAG. Use plain Python.
- Background research: `docs/ChromaDB alternatives for ticket RAG.md`.

Draft code for steps 1 to 4 is in `_qdrant_draft/`, using the same paths as the repo. It was tested in a sandbox
against the real `jira_tickets.json`, the two `.doc` files and the CSV. The embedding models were stand-ins
there, because HuggingFace was blocked. It indexed 361 tickets (139 SHIFT REPORT tickets skipped), 98 template
and reference entries and 704 alert patterns. Fusion, semantic, keyword, status/date filters and incremental
re-index all worked.

---

## Step 0: Branch and environment

1. `git checkout -b qdrant-migration`
2. Install the packages: `pip install "qdrant-client[fastembed]>=1.14" beautifulsoup4`.
3. In `requirements.txt`, add `qdrant-client[fastembed]>=1.14` and `beautifulsoup4`. Make sure
   `sentence_transformers` stays in the file. Do not add `chromadb`.
4. Add `qdrant_data/` to `.gitignore`.

## Step 1: Remove the three modules

1. Copy these files from `_qdrant_draft/` over the repo versions, after diffing each one against its original:
   - `app.py` (imports and blueprint registrations for kyc, terms and status removed)
   - `templates/base.html` (3 nav items removed)
   - `templates/index.html` (the second row of 3 cards removed)
   - `templates/404.html` and `templates/505.html` (links to kyc and status removed)
   - `nexora/templates/nexora.html` (the "Status page" button removed)
2. `git rm -r know_your_customers terminologies status_page`
3. Remove `scripts/extract_customer_data.py` and `scripts/extract_terms_data.py` only if nothing else imports
   them: `grep -rn "extract_customer_data\|extract_terms_data" --include=*.py .`
4. Run `grep -rn "kyc\.\|terms\.\|status\.status_home\|know_your_customers\|terminologies\|status_page.routes" --include=*.py --include=*.html .`.
   The only hits allowed are the `status_page` JSON keys in `nexora/routes.py`. Those are the status-page
   draft text, not the module, so keep them.
5. Check that the app still starts: `python app.py`, then open `/`, `/nexora/`, `/alerts/` and `/similarity_search/`.

## Step 2: Qdrant store and ticket search

1. Copy these files from `_qdrant_draft/` into the repo:
   - `similarity_search/qdrant_store.py`: the shared client, with dense and BM25 vectors and an RRF `search()`
   - `similarity_search/routes.py`: a full replacement of the ChromaDB engine. It keeps the same routes and the same
     `search_similar_tickets_advanced()` output. It adds a `search_type="fusion"` option, now the default, plus
     `/similarity_search/kb/search` and `/kb/reindex`.
2. Important behaviour:
   - The engine is **lazy**. `get_rag_engine()` creates it on the first request, not at import time.
     Embedded Qdrant allows only one process to open `qdrant_data/`, and Flask's debug reloader starts two.
     If you still see "Storage folder ... is already accessed by another instance",
     run with `app.run(..., use_reloader=False)` or use the Docker server (Step 6).
   - Point IDs are `uuid5(ticket key)`, so re-indexing **upserts**. Only new tickets and tickets whose
     `updated` changed are re-embedded.
   - Tickets whose summary starts with `SHIFT REPORT` are skipped. This is controlled by the `SKIP_SUMMARY_PREFIXES` env variable.
3. In `similarity_search/templates/similarity_search.html`, add `<option value="fusion" selected>Smart (meaning + keyword)</option>`
   as the first search type. The existing non-hybrid result renderer already handles it.
4. Delete `data/raw/indexing_state.json`, which held ChromaDB-era state, and remove `chromadb` imports anywhere else
   (`grep -rn chromadb .`). Keep the old `chroma_db/` folder until Step 7.

## Step 3: Fetch the past year of GNOC tickets from JSM (instead of converting the ChromaDB data)

Edit `similarity_search/get_jira_tickets.py`, `extract_and_save()`:

1. Change the JQL to `project = {PROJECT or "GNOC"} AND created >= -{JIRA_DAYS_BACK}d ORDER BY created DESC`,
   with `JIRA_DAYS_BACK` defaulting to 365.
2. Raise `max_tickets` to the `JIRA_MAX_TICKETS` env variable, defaulting to 20000. The paginator already uses `nextPageToken`.
3. Keep the output at `data/raw/jira_tickets.json` and in the same shape. `ticket_to_item()` in `routes.py` reads it.
4. Add `os.makedirs('logs', exist_ok=True)` **before** `logging.basicConfig`, because it currently runs after.
5. Optional but recommended: the search API returns only the latest ~20 comments. For resolved
   tickets, fetch `/rest/api/3/issue/{key}/comment` so the last comment (usually the resolution) is complete.
6. Run `python similarity_search/get_jira_tickets.py`. It uses `JIRA_BASE_URL`, `JIRA_USER_EMAIL`, `JIRA_API_TOKEN` and `PROJECT`
   from `.env`. Check the date range it prints.
7. Re-index: `python -c "from similarity_search.routes import get_rag_engine as g; print(g().load_and_index_tickets_incremental(force_full_reindex=True))"`

## Step 4: Knowledge base (templates and next-step actions)

1. Copy `_qdrant_draft/similarity_search/knowledge_base.py` into the repo.
2. Build it: `python -m similarity_search.knowledge_base "Interface Status TenGigE syniverse grx down"`
   - The `.doc` files are Confluence exports (MIME/HTML). Each template row becomes one point, with `family`,
     `severity_text`, `severities` (e.g. `["P3"]`), `name` and `body`. The severity, cadence and
     legend tables become `kind=reference`. The free text becomes `kind=guideline`.
   - In the CSV, each `PAT-xxxx` row becomes one point. It holds `verify_diagnose`, `assess_impact`,
     `internal_escalation`, `external_escalation` and `closure_criteria`. The file is cp1252, and the parser
     handles that. **One Pattern ID is duplicated** (705 rows, 704 points). Find it and fix the CSV.
3. Re-run the build whenever the `.doc` or `.csv` files change, or call `POST /similarity_search/kb/reindex`.

## Step 5: Connect it to the GNOC Assistant and incident engine

1. `nexora/routes.py` → `rag_search()`:
   - Replace `from similarity_search.routes import rag_engine` with `from similarity_search.routes import get_rag_engine`
     and `rag_engine = get_rag_engine()`.
   - Change `search_type="semantic"` to `search_type="fusion"`.
   - Optional: `_format_similar_results` can now use `r["url"]` and `r["last_comment"]`. The last comment is usually how the ticket was fixed.
2. `nexora/engine/pipeline.py` → `_finish()`. Wrap each of these in `try/except` so a knowledge-base error only adds a `warn` step:
   - Build `kb_query = " ".join([facts.message, facts.kind, facts.vplmn, facts.error_type, facts.scope])`.
   - **Next steps:** `result["next_steps"] = knowledge_base.search_actions(kb_query, top_k=3)`. Add
     `step("next_steps", "ok", f"Matched {hit['pattern_id']} {hit['category']}")`.
   - **Similar tickets:** `result["similar_tickets"] = get_rag_engine().search_similar_tickets_advanced(kb_query, top_k=5, search_type="fusion")["results"]`.
   - **Template ranking:** right after `cands = templates.candidates(sev["severity"])`, add
     `cands = knowledge_base.rank_candidates(cands, kb_query, sev["severity"])`. The candidates the AI or rule picker sees are then
     ordered by closeness to the alert. Severity still comes only from the ICCID count.
   - Add `next_steps` and `similar_tickets` to the result. Show them in `nexora/templates/incident.html`
     (Verify & diagnose / Escalation / Closure, plus links to the similar tickets) and in `to_markdown()`.
3. Optional: pass the top `next_steps` and `similar_tickets` into the prompt in `template_ai.ai_pick()` as context.
   Keep the rule that it may only pick among the given candidates.

## Step 6: Production mode (when more than one process uses it)

1. `docker run -d -p 6333:6333 -v qdrant_storage:/qdrant/storage qdrant/qdrant`
2. In `.env`, set `QDRANT_URL=http://localhost:6333`. No code change is needed, because `qdrant_store.py` switches automatically.
3. Re-run the Step 3 re-index and the Step 4 knowledge-base build against the server.

## Step 7: Verify and clean up

1. Run 10 to 20 real recent alerts through `/nexora/incident`. For each one, check that the similar tickets and next steps make sense, and note where they don't.
2. Start a small labelled set of 50 or more alerts, each with the tickets an engineer would call similar. It measures
   future changes (embedding model, incident cards, reranker) with Recall@5.
3. Once you're happy with the results, delete `chroma_db/`, `data/raw/indexing_state.json` and `_qdrant_draft/`.
4. Commit, push the branch and open a PR.

## Later improvements (not in this round)

- **Incident cards:** Claude writes symptom / root cause / resolution for each closed ticket before embedding. Research
  shows this gives the largest quality gain.
- A local reranker (`bge-reranker-v2-m3`) over the top 50.
- Trying `BAAI/bge-m3` or `Qwen3-Embedding-0.6B` (`EMBED_MODEL` env variable, then re-index).
