# Move NEXORA's ticket search into OpenSearch

**Recommendation: replace ChromaDB with a hybrid (BM25 + k-NN) ticket index on the OpenSearch cluster NEXORA already uses for ICCID impact analysis. Make Qdrant the runner-up, as a single Docker container in production and in embedded mode on Windows.** Both are local and self-hosted, both run hybrid search on the server, and at NEXORA's size (about 500 tickets now, a few hundred thousand at most) both are fast enough. The database choice is not what limits NEXORA's similar-ticket quality. Quality depends on three other things: what text gets embedded, whether there is a real lexical leg for codes and network names, and whether the results are reranked and decayed by age. So the larger win is to turn each Jira ticket into a cleaned, structured "incident card" (symptom / root cause / resolution plus extracted fields), embed the symptom, and search it with BM25 + vector fusion. LangChain/LangGraph and GraphRAG/knowledge graphs are both the wrong tool for now. "Find tickets like this one" is single-hop similarity, where plain vector or hybrid RAG matches or beats GraphRAG at a fraction of the cost. NEXORA's pipeline is a fixed sequence of steps that plain Python with the Anthropic SDK already handles. The removal of the `know_your_customers`, `terminologies` and `status_page` blueprints is a separate cleanup and does not affect any of this.

## OpenSearch wins on reuse, Qdrant on developer ergonomics

Every serious engine handles this scale, so they differ on four things. Does fusion of lexical and vector results run on the server? Are there aggregations for GNOC-style counts? Is it embedded or a server? Are features locked behind a licence? OpenSearch has had score-normalized hybrid search since 2.10/2.11 and **reciprocal rank fusion (RRF) since 2.19** through a search pipeline ([OpenSearch](https://opensearch.org/blog/introducing-reciprocal-rank-fusion-hybrid-search/)). **3.1 cut hybrid query latency by 22–81% at p50** ([OpenSearch](https://opensearch.org/blog/reducing-hybrid-query-latency-in-opensearch-3-1-with-efficient-score-collection/)). It is Apache-2.0, already in NEXORA's stack and security perimeter, and the only candidate that gives real aggregations and date/term filters together with hybrid search. Qdrant's Query API has offered RRF since 1.10, DBSF since 1.11 and weighted RRF since 1.17, plus BM25 over full-text-indexed payloads and payload filters inside the prefetch stages ([Qdrant](https://qdrant.tech/documentation/search/hybrid-queries.md)). Its Python client runs the same API embedded with `QdrantClient(path=...)`, which the README describes as intended for development and testing ([qdrant-client](https://raw.githubusercontent.com/qdrant/qdrant-client/master/README.md)).

| Option | Hybrid (BM25 + vector) | Filters / aggregations | Local deployment and Windows dev | Fit for NEXORA |
|---|---|---|---|---|
| **OpenSearch (existing cluster)** | Server-side; min-max normalization or RRF (2.19+) | Full filters + **aggregations** | Already running; Windows dev needs Docker Desktop | **Recommended.** No new system; same skills as impact analysis |
| **Qdrant** | Server-side RRF / DBSF / weighted RRF | Payload filters; aggregations not verified | Embedded `path=` mode on Windows, single Docker container in prod | **Runner-up.** Easiest migration from Chroma |
| Postgres + pgvector (+ ParadeDB) | Hand-written SQL RRF; real BM25 needs an extension | SQL filters + GROUP BY | Server (Docker on Windows) | Good only if the team already runs Postgres |
| ChromaDB 1.5.x (stay) | Search API with RRF is GA, but documented under Chroma **Cloud**; local support unconfirmed | Metadata filters, **no aggregations** | Embedded, works on Windows | Viable only if local hybrid works when tested |
| LanceDB | FTS + vector, fusion runs **in the app** | Prefilters, no aggregations | Embedded | Fine for a single process |
| Milvus Lite | BM25 + RRF/Weighted rankers | Filters | Embedded, Windows in CI; "not for production serving", concurrent writers unsafe | Prototype only |
| Elasticsearch (self-hosted) | RRF / linear retriever need an **Enterprise licence** | Full aggregations | Server | Licence gate; OpenSearch does the same job |
| Weaviate | Native hybrid (not verified this round) | Filters + aggregate | **No native Windows support**; embedded mode experimental | Heavier than needed |
| DuckDB vss / sqlite-vec | Hand-made fusion | SQL | Embedded | Not for a primary store (see below) |

The weaker candidates fail on specific documented points. DuckDB's HNSW persistence is **experimental**: the docs warn that a crash can corrupt the index, and they advise against production use ([DuckDB](https://duckdb.org/docs/2.0/core_extensions/vss)). sqlite-vec is pre-v1 and warns users to "expect breaking changes" ([sqlite-vec](https://github.com/asg017/sqlite-vec)). Milvus Lite is a single process per data directory and calls itself unsuitable for "distributed production serving" ([Milvus Lite](https://raw.githubusercontent.com/milvus-io/milvus-lite/main/README.md)). On Basic, Elasticsearch returns a 403 for RRF, so fusion would have to be done in the app ([dev.to/u11d](https://dev.to/u11d/reciprocal-rank-fusion-on-free-elasticsearch-licensing-workarounds-and-the-opensearch-alternative-56jk)). Weaviate states that it does not offer native Windows support ([Weaviate](https://docs.weaviate.io/deploy/installation-guides)). Managed services (Pinecone, turbopuffer, Zilliz Cloud) are out because ticket data must stay local.

Staying on Chroma deserves a fair hearing. Chroma 1.x has a Rust core, and **its Search API with RRF lost its beta label in 1.5.1** ([Chroma Cookbook](https://cookbook.chromadb.dev/)). NEXORA's habit of loading the whole collection with `collection.get()` and matching keywords in Python is an app-design flaw, not a Chroma limit. But the hybrid and sparse docs sit under Chroma Cloud, and the examples use `CloudClient` ([Chroma docs](https://docs.trychroma.com/cloud/search-api/hybrid-search)). No source confirmed that BM25 hybrid search runs in a local `PersistentClient`, and Chroma still has no aggregations. Qdrant beats OpenSearch on one point. If the OpenSearch cluster is older than 2.19, lacks the k-NN/neural-search plugins, or is too loaded to share safely, Qdrant gives the same hybrid design with a Chroma-like Python feel and no Docker requirement for Windows development. Because the store at this scale barely affects relevance, choose OpenSearch for operational reasons (one fewer system, aggregations, and a security review already done) rather than for search quality.

Two risks come with OpenSearch. First, k-NN graphs live in native memory and would compete with the ICCID aggregation workload. At about 300k × 768-dimension vectors that is an estimated 1–2 GB, derived from pgvector sizing figures ([ClickHouse](https://clickhouse.com/resources/engineering/scale-vector-search-postgres)). At today's 500 tickets it is negligible. Second, a reindex can slow impact analysis on a shared cluster, so schedule reindexing off-peak.

## Incident cards, not raw text, drive retrieval quality

The research is consistent: rebuild each ticket as one structured record before indexing. A 2026 resolved-incident study had an LLM extract a **symptom / root_cause / resolution** triple plus a 1–5 quality score from each closed issue and its comment thread. It embedded symptom + root cause and dropped records scoring under 3. **Diagnosis accuracy reached 0.931, against 0.325 for unstructured chunks** and 0.526 for a documentation knowledge graph, at about $0.056 per issue ([arXiv 2607.21911](https://arxiv.org/pdf/2607.21911)). In Microsoft's GPT-4 root-cause work, retrieving whole incidents beat chunked retrieval by about 22% ([arXiv 2401.13810](https://arxiv.org/html/2401.13810v1)). In RCACopilot, summarized input scored **micro-F1 0.766 against 0.689** for raw input, and the authors note that "an excess of information" hurt predictions ([arXiv 2305.15778](https://ar5iv.labs.arxiv.org/html/2305.15778)).

For NEXORA, that means **one card per Jira ticket, with no chunking**. Claude (a Haiku-class model) generates each card once from summary + description + comments + resolution. Each card holds these fields:

- `symptom`, normalized with variable values masked
- `affected_service`
- network / VPLMN / MCC-MNC
- roaming sponsor
- country
- alert rule or signature
- `root_cause`
- `resolution`
- `quality_score`
- the Jira key, status, priority, created date, labels and components
- the raw text, kept for display

Clean before generating: strip Jira wiki markup (`{code}`, `{noformat}`, `[~user]`), signatures and bot comments, as the EasyVista ITSM pipeline does ([arXiv 2512.17916](https://arxiv.org/html/2512.17916v1)). Mask ICCIDs, IMSIs, IPs, hostnames and timestamps in the embedded text using Drain3-style regex masks such as `<:IP:>` and `<:NUM:>`. Drain3 also produces a stable template and cluster ID that can serve as an "alert signature" field ([Drain3](https://github.com/logpai/Drain3)). Extract the masked values into keyword fields at the same time, so that exact matches on the same ICCID range, network or rule stay filterable.

The main vector should cover **symptom only**. A new alert has no resolution yet, and ServiceNow's guidance is that similarity fields "should be a subset of your input fields" ([ServiceNow](https://www.servicenow.com/docs/r/LZHoJyH9VPKmhdIph_6gSw/up7jleK4GPQlczvDxTa48A)). An optional second vector over root cause + resolution supports "how was this fixed" lookups. No ablation in the notes compares one vector against two for incidents, so this choice is reasoned, not measured. PagerDuty and ServiceNow both scope candidates by service and time window ([PagerDuty](https://docs.pagerduty.com/ai-automation/aiops/past-incidents)). In NEXORA terms, filter or boost by network, alert rule or component before ranking.

The query pipeline then runs in this order:

1. Optional metadata pre-filter.
2. Dense top ~50 + BM25 top ~50.
3. Fusion with RRF or min-max normalization, testing both. In OpenSearch's own tests, min-max beat RRF by an average of **3.9% NDCG@10** ([OpenSearch](https://opensearch.org/blog/introducing-reciprocal-rank-fusion-hybrid-search/)).
4. A local cross-encoder reranker.
5. A multiplicative recency decay in place of today's hand-tuned linear blend. RCACopilot uses `e^(−0.3·Δt)` and draws its top-5 neighbours from different root-cause categories ([arXiv 2305.15778](https://ar5iv.labs.arxiv.org/html/2305.15778)).

Anthropic's own test shows how much this stack can add. Contextual embeddings plus BM25 plus reranking **cut top-20 retrieval failures by 67%** ([Anthropic](https://www.anthropic.com/news/contextual-retrieval)). That rationale fits here, but one caution is specific to telecom. In Nokia's ticket study, an untuned MPNet scored **R@10 of 0.000**, and adding BM25 to a fine-tuned ranker *lowered* recall ([arXiv 2601.00691](https://arxiv.org/html/2601.00691v1)). Hybrid search therefore has to earn its place on NEXORA's own labelled set.

Treat bge-base-en-v1.5 as the baseline and evaluate newer local models against it:

- **Qwen3-Embedding-0.6B**, which scores 70.70 on MTEB-English v2 ([arXiv 2506.05176](https://arxiv.org/html/2506.05176v3))
- **BGE-M3**, which yields dense and sparse vectors from one model ([dev.to PoC](https://dev.to/yamayu-dev/building-local-hybrid-search-with-qdrant-and-bge-m3-3b9))
- **voyage-4-nano**, which is Apache-2.0, has open weights, and shares a vector space with Voyage's API models ([Hugging Face](https://huggingface.co/voyageai/voyage-4-nano))

Candidate local rerankers include gte-modernbert-base (149M, Hit@1 83.0% in a product-review benchmark) and bge-reranker-v2-m3 ([AIMultiple](https://aimultiple.com/rerankers)). None has published CPU latency figures, so measure on the Windows machine.

## Plain Python beats LangGraph and GraphRAG for this job

**LangChain/LangGraph: not now.** LangGraph 1.0 (Oct 2025) is stable and promises no breaking changes until 2.0. Its value is durable, resumable state and human-in-the-loop pauses inside agent loops ([LangChain](https://www.langchain.com/blog/langchain-langgraph-1dot0)). NEXORA does not have that shape of work. It runs a fixed sequence: JSM alert, deterministic OpenSearch ICCID count, rule-based severity, retrieval, then one Claude call to pick a status-page template. Anthropic's guidance is to "start with direct LLM API calls" and warns that frameworks "obscure the underlying prompts and responses" ([Anthropic](https://www.anthropic.com/research/building-effective-agents)). Approving a status-page draft is a Flask UI state backed by a status column, not an in-process graph pause. The 1.0 transition also moved older APIs to `langchain-classic` and deprecated `create_react_agent`, so much tutorial material is now stale. Revisit LangGraph only if Claude starts choosing its own next tools across several iterations and those runs must survive restarts.

**GraphRAG/knowledge graph: no.** Independent benchmarks find that vanilla RAG matches GraphRAG on single-hop retrieval: an F1 of **64.78 for RAG against 63.01** for Community-GraphRAG Local ([arXiv 2502.11371](https://arxiv.org/html/2502.11371v2)). LLM-built graphs captured only about 65% of answer entities. On queries with no correct answer, global GraphRAG scored 19.27 against RAG's 96.01, meaning it tended to invent answers. In a 2026 Samsung study, Microsoft GraphRAG **ranked last on every dataset** and spent about 40M indexing tokens against about 0.9M for vector RAG ([arXiv 2603.29875](https://arxiv.org/pdf/2603.29875)). Graphs do help with multi-hop and temporal questions such as "what else broke on this network in the last 48 hours". But NEXORA already holds those entities as structured fields. Store them as OpenSearch keyword fields and answer those questions with terms filters and aggregations. That deterministic "lightweight graph" has no extraction cost and no invented edges. A dedicated graph database becomes worth it only for topology (network element → site → customer → SLA) built deterministically from CMDB data, and only once an evaluation shows filters failing.

**What to use instead:** the Anthropic Python SDK in plain Python. Use tool use for structured output (template choice, status-page fields), and optionally give Claude read-only tools such as `search_similar_tickets(query, filters)` and `count_iccids(filter)` for an "investigate further" step. This matches RCACopilot's production shape: engineer-written deterministic collectors, then retrieval, then an LLM. More than 30 Microsoft teams have used it for over four years ([arXiv 2305.15778](https://ar5iv.labs.arxiv.org/html/2305.15778)). For ad-hoc triage by engineers, the official OpenSearch MCP server ([GitHub](https://raw.githubusercontent.com/opensearch-project/opensearch-mcp-server-py/main/README.md)) and Atlassian's Rovo MCP server, which gained JSM alert tools around Feb 2026 ([Atlassian](https://community.atlassian.com/forums/discussion/3195726/the-atlassian-rovo-mcp-server-now-includes-jsm-tools)), work from Claude clients without app code. Use least-privilege credentials, because no read-only mode is documented.

## Seven-step migration keeps the API contract stable

| Step | Work | Done when |
|---|---|---|
| 1. Baseline and eval set | Label 50–100 historical GNOC alerts with their correct similar tickets, using Jira "duplicates" / "relates to" links plus SME review. Score the current Chroma pipeline on Recall@5/10, MRR@10 and nDCG@10. About 40 queries is enough to calibrate fusion weights ([Elastic](https://www.elastic.co/search-labs/blog/improving-information-retrieval-elastic-stack-hybrid)) | Baseline numbers recorded |
| 2. Card builder | Write `build_cards.py`: read `data/raw/jira_tickets.json`, clean markup, mask IDs and extract them to fields, call Claude to produce the card JSON plus `quality_score`, and cache the output to disk | 500 cards generated and spot-checked |
| 3. Index | Check the cluster version (`GET /`) and plugins (`GET _cat/plugins`); 2.19+ is required and 3.1+ preferred. Create `gnoc_tickets` with a `knn_vector` (768-d, cosine) on symptom, `text` fields for BM25, keyword fields for network/rule/component/labels and a `date` for created. Create the hybrid search pipeline. Embeddings stay in Python | Index and pipeline created |
| 4. Repository layer | Replace the Chroma calls in `similarity_search/routes.py` with a `TicketStore` class (`index_cards`, `hybrid_search(query, filters, k)`), and keep `rag_engine.search_similar_tickets_advanced()` unchanged so `nexora/routes.py` keeps working. Delete the `collection.get()` keyword scan | Endpoints return results from OpenSearch |
| 5. Rerank and recency | Add a local cross-encoder over the top ~50, then exponential recency decay and root-cause diversity. Return a similarity score, plus an explicit "no close match" flag for Claude | Eval beats the step-1 baseline |
| 6. Ablate | Compare dense-only, BM25-only and hybrid (RRF vs min-max), with and without the reranker, and bge-base against Qwen3-0.6B / BGE-M3 / voyage-4-nano | Winning configuration chosen on data |
| 7. Cut over and clean up | Index new and closed JSM tickets incrementally, retire `./chroma_db` and the chromadb dependency, and separately remove the `know_your_customers`, `terminologies` and `status_page` blueprints and their registrations | Chroma removed from requirements |

If the cluster check in step 3 fails, steps 3–4 swap to Qdrant: `QdrantClient(path="./qdrant_data")` on Windows, then the `qdrant/qdrant` container and a URL in production. Everything else stays the same.

## Decisions to confirm before implementation

| Decision | Why it matters | Default if unconfirmed |
|---|---|---|
| What OpenSearch version and plugins does the cluster have, and is it self-hosted inside your network or AWS-managed? | Hybrid RRF needs 2.19+. "Local" has to hold for the impact-analysis cluster too | Use OpenSearch if 2.19+ and in-network; otherwise Qdrant |
| Is putting a ticket index on the shared impact-analysis cluster acceptable? | Memory contention and reindex load | Separate index, off-peak reindex |
| May Claude (API) generate the incident cards from ticket text? | Claude already sees ticket context for template recommendations, but cards send every historical ticket | Yes; otherwise cards need a local LLM, which was not researched here |
| Which fields mark "same incident" for labelling (rule, network, root-cause category)? | Defines the eval set and the pre-filters | Jira links + alert rule + network |
| Should bge-base-en-v1.5 be kept, or a newer local model trialled? | Changing models means re-embedding (cheap at 500 tickets) | Trial Qwen3-0.6B and BGE-M3 in step 6 |
| Is a local reranker on CPU acceptable for latency? | Adds a 150–570M-parameter model to the request path | Yes, top-50 only, measured on Windows |
| Should the three blueprints be removed in the same PR or a separate one? | Keeps the diff reviewable | Separate PR |

## Claude Code here or locally: both work

Either route can do this work. This project thread already runs Claude Code in the cloud and can read and edit your local folder, so it can make the code changes in place: the card builder, the `TicketStore` and the blueprint removals. For the iterative loop in steps 3–6 (installing packages, starting the Flask app, reaching your OpenSearch cluster, re-indexing and re-running the eval), running Claude Code locally in the repo is more practical. It uses your own Python environment, your Windows paths and your network access to OpenSearch, so every change can be run and tested immediately. A sensible split is to write the code from either place and do the run-and-test passes locally.

## Conclusion

The question NEXORA started with, which vector database replaces Chroma, turns out to be the least important one. At 500 tickets every candidate is effectively exact. The evidence ties retrieval quality to what gets indexed (structured, masked symptom cards), to a lexical leg for telecom identifiers, and to measuring against labelled pairs. OpenSearch wins because it removes a system rather than adding one, and because its aggregations already cover the "related incidents" questions people hope a knowledge graph would answer. The corpus is also small. 500 cards of roughly 150 tokens each is about 75k tokens (an estimate), under the 200k-token threshold at which Anthropic suggests placing the whole knowledge base in a cached prompt instead of retrieving from it ([Anthropic](https://www.anthropic.com/news/contextual-retrieval)). That makes "all cards for this network in a cached prompt" a useful sanity check against retrieval during evaluation, until the history outgrows it. The one piece of work that pays off whichever store, model or orchestration choice comes next is the labelled evaluation set. Without it, every later decision is a guess.
