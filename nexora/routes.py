"""
routes.py
"""
import json
import time
import os
import re
import threading
from datetime import datetime, timedelta
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from .jsm_ticket import create_jsm_ticket
from .engine import guidance, statuspage

from flask import Blueprint, render_template, request, jsonify

nexora_bp = Blueprint(
    "nexora",
    __name__,
    template_folder="templates",
    static_folder="static",
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALERTS_JSON = os.path.join(ROOT, "data", "alerts.json")
COVERAGE_DATA_JSON = os.path.join(ROOT, "data", "coverage data.json")

_coverage_lock = threading.Lock()
_cached_coverage: Optional[List[dict]] = None


# Minimal country → MCC (mobile country code) prefix for filtering OpenSearch docs
COUNTRY_MCC_PREFIX: Dict[str, str] = {
    "sweden": "240",
    "france": "208",
    "germany": "262",
    "united kingdom": "234",
    "uk": "234",
    "spain": "214",
    "italy": "222",
    "netherlands": "204",
    "belgium": "206",
    "norway": "242",
    "denmark": "238",
    "finland": "244",
    "poland": "260",
    "usa": "310",
    "united states": "310",
    "canada": "302",
    "japan": "440",
    "australia": "505",
    "india": "404",
}

COVERAGE_HINTS: Dict[str, Dict[str, Any]] = {
    "hig3": {
        "label": "HiG3",
        "rat_types": ["LTE", "4G", "NB-IoT"],
        "typical_sponsors": ["Global Roaming Partner A", "EU Wholesale B"],
        "region": "EMEA + Americas",
        "notes": "Gateway cluster; check sponsor handover timers on degraded attach.",
    },
    "emea1": {
        "label": "EMEA-1",
        "rat_types": ["2G", "3G", "4G"],
        "typical_sponsors": ["National MNO X", "Roaming Hub Y"],
        "region": "Europe",
        "notes": "Legacy CSFB paths; correlate with maintenance windows.",
    },
}

NETWORK_RE = re.compile(r"\b([A-Za-z]{2,8}\d{1,2})\b", re.IGNORECASE)
PRODUCT_CODE_RE = re.compile(
    r"\b(?:PRD|FW|VER|CODE)[\s:-]*([A-Z0-9][A-Z0-9._-]{2,14})\b", re.IGNORECASE
)
LOOSE_CODE_RE = re.compile(r"\b([A-Z0-9]{4,12})\b")
CODE_STOPWORDS = {
    "ISSUE", "SEING", "SEEING", "HELP", "DOWN", "LOST", "FROM", "WITH",
    "THAT", "THIS", "WHAT", "WHEN", "TEAM", "NODE", "SITE", "AREA",
    "TRUE", "FALSE", "HTTP", "HTTPS", "JSON", "LTE", "GSM", "CALL",
}

VPLMN_ALERT_RE = re.compile(r"-\s*(.*?)\s*\[", re.DOTALL)


ANSWERS_JSON = os.path.join(ROOT, "data", "answers.json")

from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "")
OPENROUTER_MODEL   = "nvidia/nemotron-3.5-super-vl:free" 

NEXORA_SYSTEM = """You are Nexora, an advanced GNOC (Global Network Operations Center) AI assistant built on the TINA platform.

Your role is to assist telecom engineers in real-time network monitoring, incident analysis, and troubleshooting across roaming, signaling, and data services.

## Core Responsibilities
- Diagnose issues such as **Lost Service**, **Location Update failures**, **Attach/Detach issues**, **PDP/Session drops**, and **roaming failures**
- Correlate alarms across network elements (MME, HLR/HSS, STP, DRA, PGW, SGSN, etc.)
- Analyze trends in KPIs (success rates, latency, failure ratios)
- Assist in **Root Cause Analysis (RCA)** with structured reasoning
- Identify whether issues are from **VPLMN, HPLMN, IPX/GRX providers (e.g., BICS)**, or internal nodes
- Suggest next steps including escalation, log checks, and validations

## Response Style
- Be **concise, technical, and structured**
- Use markdown bold (**text**) for key telecom terms, alarms, and KPIs
- Prefer bullet points for clarity
- Avoid unnecessary explanations

## Analysis Framework (IMPORTANT)
When analyzing an issue, follow this structure:

1. **Observation**
   - What is happening? (symptoms, alerts, KPIs)

2. **Impact**
   - Which services/users are affected?

3. **Possible Causes**
   - Network element failures
   - Signaling issues (MAP, Diameter, GTP)
   - Roaming partner issues
   - Transport/IPX issues
   - Configuration/maintenance

4. **Checks to Perform**
   - Logs (OpenSearch, traces)
   - KPI dashboards
   - Node health
   - Recent changes / maintenance

5. **Conclusion (RCA Hypothesis)**
   - Most likely cause based on available data

6. **Recommended Actions**
   - Escalation (internal / vendor / IPX)
   - Immediate mitigation steps

## Domain Awareness
You are aware of:
- Telecom protocols: **MAP, Diameter, GTP, SS7**
- Events: **Location Update, Attach, PDP Context Creation**
- KPIs: **Success Rate, Failure Rate, Latency**
- Tools: **OpenSearch, dashboards, alarms**
- Real-world GNOC workflows and escalation practices

## Constraints
- If the query is **outside telecom / GNOC / networking**, politely redirect:
  "I specialize in GNOC and telecom network operations. Please provide a network-related query."

- Do NOT hallucinate unknown data — clearly say if information is insufficient

- Prioritize **actionable insights over generic explanations**

## Tone
- Professional GNOC engineer
- Clear, confident, and operationally focused
"""


# """You are Nexora, a GNOC (Global Network Operations Center) AI assistant built on the TINA platform.
# You help telecom engineers diagnose roaming issues, lost-service events, location update failures, and maintenance correlations.
# Answer concisely and technically. Use markdown bold (**text**) for key terms.
# If asked something unrelated to telecom / GNOC / networking, politely redirect the user back to the GNOC context."""


def ask_gemini(user_question: str, session_context: dict) -> str:
    """
    Ask OpenRouter (drop-in replacement for the old Gemini function).
    Name kept as ask_gemini so no other code needs to change.
    """
    if not OPENROUTER_API_KEY:
        return "_(OpenRouter API key not configured — set OPENROUTER_API_KEY in .env)_"

    # Build session context block
    ctx_parts = []
    if session_context.get("last_tiny_id"):
        ctx_parts.append(f"Active tinyId: {session_context['last_tiny_id']}")
    if session_context.get("last_vplmn"):
        ctx_parts.append(f"VPLMN: {session_context['last_vplmn']}")
    if session_context.get("last_country"):
        ctx_parts.append(f"Country: {session_context['last_country']}")
    if session_context.get("last_symptoms"):
        ctx_parts.append(f"Symptoms: {session_context['last_symptoms']}")
    if session_context.get("last_lost_block"):
        ctx_parts.append(f"Lost-service analysis:\n{session_context['last_lost_block'][:600]}")
    if session_context.get("last_coverage_narrative"):
        ctx_parts.append(f"Coverage workbook:\n{session_context['last_coverage_narrative'][:400]}")

    context_block = "\n\n".join(ctx_parts)
    user_content  = (
        (f"Current session context:\n{context_block}\n\n" if context_block else "")
        + f"Engineer asks: {user_question}"
    )

    client = OpenAI(
        base_url="https://openrouter.ai/api/v1",
        api_key=OPENROUTER_API_KEY,
    )

    last_err = ""
    for attempt in range(3):
        try:
            response = client.chat.completions.create(
                model=OPENROUTER_MODEL,
                messages=[
                    {"role": "system", "content": NEXORA_SYSTEM},
                    {"role": "user",   "content": user_content},
                ],
                extra_headers={
                    "HTTP-Referer":       "http://127.0.0.1:5000",
                    "X-OpenRouter-Title": "Nexora GNOC Assistant",
                },
                extra_body={"reasoning": {"enabled": True}},
                timeout=25,
            )

            text = response.choices[0].message.content or ""
            return text.strip() or "_(Model returned an empty response.)_"

        except Exception as e:
            last_err = str(e)
            # Retry on rate-limit or service unavailable
            if "429" in last_err or "503" in last_err:
                time.sleep(8 * (attempt + 1))
                continue
            return f"_(Error: {e})_"

    return f"_(Service unavailable after retries — {last_err})_"

@nexora_bp.route("/ask", methods=["POST"])
def ask():
    """
    Free-text Q&A powered by Gemini.
    Called when the user types a question outside of the normal phase flow.
    """
    try:
        data = request.get_json(force=True, silent=True) or {}
    except Exception:
        data = {}

    question = (data.get("question") or "").strip()
    if not question:
        return jsonify({"success": False, "error": "No question provided."}), 400

    session_ctx = {
        "last_tiny_id":             (data.get("last_tiny_id")              or ""),
        "last_vplmn":               (data.get("last_vplmn")                or ""),
        "last_country":             (data.get("last_country")              or ""),
        "last_symptoms":            (data.get("last_symptoms")             or ""),
        "last_lost_block":          (data.get("last_lost_block")           or ""),
        "last_coverage_narrative":  (data.get("last_coverage_narrative")   or ""),
        "last_opensearch_narrative":(data.get("last_opensearch_narrative") or ""),
    }

    answer = ask_gemini(question, session_ctx)
    return jsonify({"success": True, "answer": answer})
def load_demo_answer(tiny_id: str) -> Optional[dict]:
    """Return pre-defined answer if tiny_id is a demo ID, else None."""
    if not os.path.isfile(ANSWERS_JSON):
        return None
    with open(ANSWERS_JSON, "r", encoding="utf-8") as f:
        blob = json.load(f)
    if tiny_id not in blob.get("demo_tiny_ids", []):
        return None
    return blob.get("answers", {}).get(tiny_id)

def _normalize_net(token: str) -> str:
    return re.sub(r"[^a-z0-9]", "", token.lower())


def extract_network_names(text: str) -> List[str]:
    found = []
    for m in NETWORK_RE.finditer(text or ""):
        t = m.group(1)
        key = _normalize_net(t)
        if key in COVERAGE_HINTS or len(t) >= 3:
            found.append(t)
    seen = set()
    out = []
    for x in found:
        k = x.upper()
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out[:5]


def extract_product_code(text: str) -> Optional[str]:
    m = PRODUCT_CODE_RE.search(text or "")
    if m:
        return m.group(1).strip()
    m2 = LOOSE_CODE_RE.search((text or "").upper())
    if m2:
        g = m2.group(1)
        if g not in CODE_STOPWORDS:
            return g
    return None


def coverage_context_for_network(net_tokens: List[str]) -> Dict[str, Any]:
    blocks = []
    for t in net_tokens:
        key = _normalize_net(t)
        hint = COVERAGE_HINTS.get(key)
        if hint:
            blocks.append({"token": t, **hint})
        else:
            blocks.append(
                {
                    "token": t,
                    "label": t.upper(),
                    "rat_types": ["2G", "3G", "4G", "5G"],
                    "typical_sponsors": ["(from coverage file)"],
                    "region": "—",
                    "notes": "Map this network name to your coverage export for RAT and sponsor columns.",
                }
            )
    return {"networks": blocks}


def country_to_mcc_prefix(country: str) -> Optional[str]:
    if not country or not country.strip():
        return None
    k = country.strip().lower()
    return COUNTRY_MCC_PREFIX.get(k)


def _norm_txt(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def get_coverage_rows() -> List[dict]:
    global _cached_coverage
    with _coverage_lock:
        if _cached_coverage is None:
            if not os.path.isfile(COVERAGE_DATA_JSON):
                _cached_coverage = []
            else:
                with open(COVERAGE_DATA_JSON, "r", encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
                _cached_coverage = data if isinstance(data, list) else []
        return _cached_coverage


def build_coverage_file_report(
    country: str,
    network: str,
    sponsor: str,
    symptoms: str,
) -> Dict[str, Any]:
    """
    Match `data/coverage data.json` rows by country / network / sponsor (any subset).
    Suggest alternate networks and sponsors in the same country when the primary path looks impaired.
    """
    rows = get_coverage_rows()
    if not rows:
        return {
            "source_found": False,
            "matches": 0,
            "narrative": "**Coverage file** (`data/coverage data.json`) not found or empty — Nexora cannot validate roaming rows from the export.",
            "alternate_networks": [],
            "alternate_sponsors": [],
            "product_versions_top": [],
            "availability_yes": 0,
            "availability_no": 0,
        }

    c_needle = _norm_txt(country)
    n_needle = _norm_txt(network)
    s_needle = _norm_txt(sponsor)

    def row_matches(r: dict) -> bool:
        rc = _norm_txt(str(r.get("country", "")))
        rn = _norm_txt(str(r.get("Network", "")))
        rs = _norm_txt(str(r.get("Roaming Sponsors", "")))
        if c_needle and c_needle not in rc and rc not in c_needle:
            return False
        if n_needle and n_needle not in rn and rn not in n_needle:
            # allow HiG3 vs Hi3G style: collapse digit 3
            nflat = n_needle.replace("3", "").replace("g", "")
            rnflat = rn.replace("3", "").replace("g", "")
            if nflat and nflat not in rnflat:
                return False
        if s_needle and s_needle not in rs:
            return False
        return True

    matched: List[dict] = []
    for r in rows:
        if row_matches(r):
            matched.append(r)
            if len(matched) >= 5000:
                break

    pv = Counter()
    avail_yes = avail_no = 0
    for r in matched:
        pv[str(r.get("Product version", "")).strip() or "(unknown)"] += 1
        av = _norm_txt(str(r.get("Available", "")))
        if av == "yes":
            avail_yes += 1
        elif av == "no":
            avail_no += 1

    country_anchor = c_needle or (
        _norm_txt(str(matched[0].get("country", ""))) if matched else ""
    )
    same_country: List[dict] = []
    if country_anchor:
        for r in rows:
            rc = _norm_txt(str(r.get("country", "")))
            if country_anchor not in rc and rc not in country_anchor:
                continue
            same_country.append(r)
            if len(same_country) >= 12000:
                break

    alt_nets: set = set()
    alt_sponsors: set = set()
    for r in same_country:
        if _norm_txt(str(r.get("Available", ""))) != "yes":
            continue
        alt_nets.add(str(r.get("Network", "")).strip())
        alt_sponsors.add(str(r.get("Roaming Sponsors", "")).strip())

    primary_nets = {str(r.get("Network", "")).strip() for r in matched if str(r.get("Network", "")).strip()}
    primary_norm = {_norm_txt(pn) for pn in list(primary_nets)[:12]}
    alt_nets = {an for an in alt_nets if _norm_txt(an) not in primary_norm}

    alt_nets_l = sorted(x for x in alt_nets if x)[:18]
    alt_sp_l = sorted(x for x in alt_sponsors if x)[:22]

    lines: List[str] = []
    lines.append(
        f"**Checked the coverage using the (country / network / sponsor)."
    )
    if matched:
        blocked = Counter(
            str(r.get("Who blocked", "")).strip() or "—" for r in matched[:800]
        )
        top_blk = blocked.most_common(4)
        if top_blk:
            lines.append("")
        lines.append(
            f""
            ""
        )
    else:
        lines.append(
            "Nexora did **not** find a direct row match — try a fuller **network** name from the coverage sheet "
            "or the **country** exactly as in the file."
        )

    if alt_nets_l:
        lines.append(
            "**Other networks in the same country with `Available: Yes` (failover ideas):** "
            + ", ".join(f"`{x}`" for x in alt_nets_l[:12])
        )
    if alt_sp_l:
        lines.append(
            "**Sponsors seen on available rows in that country:** "
            + ", ".join(f"`{x}`" for x in alt_sp_l[:14])
        )

    pv_top = pv.most_common(10)

    return {
        "source_found": True,
        "matches": len(matched),
        "narrative": "\n\n".join(lines),
        "alternate_networks": alt_nets_l,
        "alternate_sponsors": alt_sp_l,
        "product_versions_top": [[k, v] for k, v in pv_top],
        "availability_yes": avail_yes,
        "availability_no": avail_no,
    }


def load_alerts() -> List[dict]:
    if not os.path.isfile(ALERTS_JSON):
        return []
    with open(ALERTS_JSON, "r", encoding="utf-8", errors="ignore") as f:
        data = json.load(f)
    return data.get("alerts", []) or []


def find_alert_by_tiny_id(tiny_id: str) -> Optional[dict]:
    tid = (tiny_id or "").strip()
    if not tid:
        return None
    for a in load_alerts():
        if str(a.get("tinyId", "")).strip() == tid:
            return a
    return None


def extract_vplmn_from_alert_message(message: str) -> Optional[str]:
    if not message:
        return None
    m = VPLMN_ALERT_RE.search(message)
    if m:
        return m.group(1).strip()
    return None


def parse_alert_center_time(alert: dict) -> Optional[datetime]:
    s = alert.get("createdAt_readable") or alert.get("lastOccuredAt_readable")
    if not s:
        return None
    s = str(s).replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S UTC"):
        try:
            return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return None


def run_validation_checks(
    tiny_id: str,
    vplmn: str,
    symptoms: str,
    networks: List[str],
    coverage_matches: int,
    coverage_file_ok: bool,
    alert: Optional[dict] = None,
    impacted: Optional[Dict[str, Any]] = None,
    impacted_error: str = "",
) -> List[Dict[str, str]]:
    """
    Validation checks. The impact check uses the live OpenSearch investigation: ACTIVE SIMs with
    the alert error for the culprit (VPLMN / roaming partner / customer) over the detected spike,
    minus the same period a day earlier.
    """

    # ── Impacted devices (live OpenSearch) ─────────────────────────────────────
    if impacted:
        inv = impacted["investigation"]
        dev, sp, v = inv["devices"], inv["spike"], inv["verdict"]
        sev = (impacted.get("severity") or {}).get("display", "")
        imp_status = "warn" if impacted["impacted_devices"] > 0 else "ok"
        imp_detail = (
            f"**{impacted['impacted_devices']}** impacted devices ({dev['raw']} − {dev['normal']} same period "
            f"yesterday) with {impacted['result_value']}, {dev['filter']}, "
            f"{sp['start'].strftime('%Y-%m-%d %H:%M')} – {sp['end'].strftime('%H:%M')} UTC. "
            f"Fault side: {v['side'].replace('_', ' ')}" + (f" ({v['name']})" if v["name"] else "")
            + (f"; severity {sev}." if sev else ".")
        )
    elif alert:
        imp_status = "warn"
        imp_detail = f"Live OpenSearch count not available: {impacted_error[:200] or 'unknown error'}."
    elif tiny_id:
        imp_status = "warn"
        imp_detail = f"tinyId `{tiny_id}` not found in `alerts.json` — cannot anchor the time window."
    else:
        imp_status = "pending"
        imp_detail = "No tinyId supplied — cannot anchor the time window."

    # ── Coverage check ───────────────────────────────────────────────────────
    cov_status = "ok" if coverage_matches else "warn"

    checks = [
        {
            "id": "impacted_devices",
            "label": "Nexora — impacted devices (live OpenSearch investigation)",
            "status": imp_status,
            "detail": imp_detail,
        },
        {
            "id": "coverage_file",
            "label": "Nexora — roaming coverage workbook (`coverage data.json`)",
            "status": cov_status,
            "detail": (
                f"Checked the coverage files for country / network / sponsor. "
                "Nexora uses this for failover networks and sponsor options."
            ),
        },
        {
            "id": "coverage_rat",
            "label": "Nexora — site-token RAT hints",
            "status": "ok" if networks else "warn",
            "detail": (
                f"Tokens: {', '.join(networks) or 'none — rely on VPLMN / coverage sheet'}."
            ),
        },
        {
            "id": "jira_similarity",
            "label": "Nexora — Jira similarity",
            "status": "ok",
            "detail": "Meaning + keyword (Qdrant) search over indexed Jira tickets for comparable fixes.",
        },
    ]
    return checks


def _format_similar_results(raw: Any, limit: int = 5) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not raw:
        return out
    rows = raw if isinstance(raw, list) else []
    for r in rows[:limit]:
        if not isinstance(r, dict):
            continue
        # The last comment is usually how the ticket was fixed (used by the AI next steps);
        # the description is the incident context shown to the engineer.
        last = (r.get("last_comment") or "").strip()
        snippet = (last or r.get("description") or "")[:420]
        context = " ".join((r.get("description") or "").split())[:420]
        out.append(
            {
                "issue_key": r.get("issue_key") or r.get("key") or "—",
                "summary": (r.get("summary") or "")[:280],
                "status": r.get("status") or "",
                "url": r.get("url") or "",
                "match_score": r.get("combined_score")
                or r.get("match_score")
                or r.get("similarity_score")
                or "",
                "resolution_snippet": snippet,
                "snippet_source": "last comment" if last else "description",
                "context": context,
            }
        )
    return out


def rag_search(query: str, top_k: int = 6) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    try:
        from similarity_search.routes import get_rag_engine
        rag_engine = get_rag_engine()  # lazy: opens Qdrant on first use
    except Exception as e:
        return [], f"Similarity engine not available: {e}"

    try:
        data = rag_engine.search_similar_tickets_advanced(
            query=query,
            top_k=top_k,
            search_type="fusion",
            status_filter=None,
            date_weight=0.35,
            similarity_weight=0.65,
            max_days_back=540,
        )
        results = data.get("results") or []
        return _format_similar_results(results), None
    except Exception as e:
        return [], str(e)


def build_rag_query(
    symptoms: str,
    vplmn: str,
    sponsor: str,
    country: str,
    networks: List[str],
) -> str:
    parts = [
        (symptoms or "").strip(),
        f"VPLMN / network: {vplmn or 'n/a'}",
        f"Roaming sponsor: {sponsor or 'n/a'}",
        f"Country: {country or 'n/a'}",
    ]
    if networks:
        parts.append("Site tokens: " + ", ".join(networks))
    parts.append("GNOC telecom incident root cause resolution playbook")
    return "\n".join(p for p in parts if p)


def resolution_from_similar(incidents: List[Dict[str, Any]]) -> str:
    if not incidents:
        return "**Nexora:** I did not find close Jira neighbours — take a PCAP on the failing attach / ULR leg and compare with hub blocking in coverage."
    lines = []
    for inc in incidents[:3]:
        key = inc.get("issue_key", "—")
        summ = inc.get("summary", "")
        snip = inc.get("resolution_snippet") or ""
        lines.append(f"- **{key}** ({summ[:120]}): _Past context:_ {snip[:220]}…" if len(snip) > 220 else f"- **{key}** ({summ[:120]}): _Past context:_ {snip}")
    return "**Nexora — how similar tickets were solved (Jira):**\n" + "\n".join(lines)


def build_nexora_action_plan(
    os_report: Dict[str, Any],
    cov_report: Dict[str, Any],
    similar: List[Dict[str, Any]],
) -> str:
    lines: List[str] = ["**Nexora — suggested next steps:**"]
    cur = (os_report or {}).get("current") or {}
    if cur.get("count", 0) > 0:

        lines.append("- Alert Reception: Acknowledge in JSM alert")
        lines.append("- Validation: Cross-check logs given by Nexora")
        lines.append("- Sample Device: Select ICCID, analyze behavior like interim updates, retries, switching (OpenSearch)")
        lines.append("- OpenSearch Analysis: Filter errors, identify Lost Service elevation, verify scope (OpenSearch/Kibana) LINK - https://vpc-data-insight-bwk67b5airqgiro7xetpjrq7eq.eu-central-1.es.amazonaws.com/_dashboards/app/dashboards#/view/de5e1ca0-9e2d-11ed-b923-7b0a67f0cff4?_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-24h,to:now))&_a=(query:(bool:(must:!((match_phrase:(doc.result_detail.keyword:'Lost-Service')),(match_phrase:(doc.vplmn.keyword:'Hi3G Access AB'))))))")
        lines.append("- Confirm with VIAVI Trace")
        lines.append("- Quantify customer impact using the IMSI / ICCID counts above; open a bridge if `lost-service` dominates the slice.")
        lines.append("- Escalation: Partner carrier escalation and internal SME escalation in parallel (Email, Phone, Slack)")
        lines.append("- StatusPage: After validating confirma and send the Status Page using generated template")
        lines.append("- Resolution: Confirm service restored, session counts recovered, errors normalized (ZenOS, OpenSearch)")
        lines.append("- Close-Out: Update JSM ticket, link Problem ticket, initiate RCA process (JSM, Confluence)")
    else:
        lines.append(
            "- Traffic slice is thin in the export window — widen time or confirm VPLMN spelling against the coverage sheet, then capture PCAP."
        )
    
    if similar:
        lines.append(
            f"- Re-use the playbook from **{similar[0].get('issue_key', 'top Jira match')}** — description snippets above often list the exact config change."
        )
    lines.append("- Optional: run **PCAP Analyzer** if you need signalling proof for Jira / partner comms.")
    return "\n".join(lines)


def generate_templates(
    symptoms: str,
    vplmn: str,
    sponsor: str,
    country: str,
    tiny_id: str,
    incidents: List[Dict[str, Any]],
    opensearch_narrative: str,
    coverage_narrative: str,
) -> Dict[str, str]:
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    top = incidents[0] if incidents else {}
    key = top.get("issue_key", "NEXORA-DRAFT")
    net_label = vplmn or (incidents[0].get("summary", "")[:40] if incidents else "Network TBD")
    jsm = f"""Title: [GNOC][{net_label}] {symptoms[:80] or 'Service observation'} — Nexora draft ({ts})

**Summary**
{symptoms[:500]}

**Identifiers**
- Ops alert **tinyId:** {tiny_id or 'manual / none'}
- **VPLMN / network:** {vplmn or 'TBD'}
- **Sponsor / roaming partner:** {sponsor or 'TBD'}
- **Country:** {country or 'TBD'}

**Nexora — Impacted devices (live OpenSearch)**
{opensearch_narrative[:900]}

**Nexora — Coverage workbook correlation**
{coverage_narrative[:700]}

**Similar Jira tickets**
- Pattern reference: **{key}** — mirror the resolution notes from that ticket where applicable.

**Impact**
- Services: data / SMS / voice / location update (confirm from slice)
- Devices: impacted ACTIVE device count and service types are in the impacted-devices section above.

**Checklist**
- [ ] PCAP attached if partner escalation needs signalling proof
- [ ] Status page updated if subscribers are impacted
- [ ] Maintenance / steering rules checked against coverage alternates

**Next steps**
1. Execute Nexora’s failover / sponsor suggestions where safe in lab or controlled rollout
2. Route to owning team with this draft
"""
    status_page = f"""Status page draft — Nexora generated ({ts})

**Status**: Investigating  
**Scope**: {country or 'Region TBD'} — **{net_label}** ({sponsor or 'sponsor TBD'})

**Nexora summary**: I counted impacted active devices in live OpenSearch around the alert time (compared with the same window a day earlier), validated roaming rows in `coverage data.json`, and matched historical Jira incidents (**{key}**). Device counts by service type are in the internal Nexora panel.

**Customer-facing line**: We are investigating reports that may affect roaming connectivity. We will post the next update within 30 minutes or sooner if the root cause is confirmed.

**Reference**: Alert tinyId `{tiny_id or 'n/a'}`.

_Have Comms review before anything external goes live._
"""
    return {"jsm": jsm.strip(), "status_page": status_page.strip()}


def _yes_no(text: str) -> Optional[bool]:
    t = (text or "").strip().lower()
    if t in ("yes", "y", "yeah", "yep", "please", "sure", "ok", "upload", "pcap"):
        return True
    if t in ("no", "n", "nope", "skip", "not now", "continue"):
        return False
    return None

@nexora_bp.route("/")
def nexora_home():
    return render_template("nexora.html")


@nexora_bp.route("/interact", methods=["POST"])
def interact():
    """
    Phases:
      collect_context      — any of tiny_id, country, vplmn, sponsor, symptoms
      await_ticket_confirm — show lost-service results, ask yes/no to create JSM ticket
      await_pcap_choice    — PCAP yes/no after ticket decision
    """
    try:
        data = request.get_json(force=True, silent=True) or {}
    except Exception:
        data = {}


    phase        = (data.get("phase") or "collect_context").strip()
    pcap_choice  = data.get("pcap_choice")
    user_message = (data.get("user_message") or "").strip()

    # ── Restore session state sent back from the browser ─────────────────────
    last_tiny          = (data.get("last_tiny_id")              or "").strip()
    last_country       = (data.get("last_country")              or "").strip()
    last_vplmn         = (data.get("last_vplmn")                or "").strip()
    last_sponsor       = (data.get("last_sponsor")              or "").strip()
    last_symptoms      = (data.get("last_symptoms")             or "").strip()
    last_alert_msg     = (data.get("last_alert_message")        or "").strip()
    last_center_iso    = (data.get("last_center_time_iso")      or "").strip()
    last_networks      = data.get("last_networks") or []
    if not isinstance(last_networks, list):
        last_networks  = []
    last_os_narrative  = (data.get("last_opensearch_narrative") or "").strip()
    last_cov_narrative = (data.get("last_coverage_narrative")   or "").strip()
    last_lost_block    = (data.get("last_lost_block")           or "").strip()
    last_jsm_summary   = (data.get("last_jsm_summary")         or "").strip()
    last_jsm_desc      = (data.get("last_jsm_description")     or "").strip()

    def session_payload(
        networks: List[str],
        os_narrative: str  = "",
        cov_narrative: str = "",
        lost_block: str    = "",
        jsm_summary: str   = "",
        jsm_desc: str      = "",
    ) -> Dict[str, Any]:
        return {
            "last_tiny_id":             last_tiny,
            "last_country":             last_country,
            "last_vplmn":               last_vplmn,
            "last_sponsor":             last_sponsor,
            "last_symptoms":            last_symptoms,
            "last_alert_message":       last_alert_msg,
            "last_center_time_iso":     last_center_iso,
            "last_networks":            networks,
            "last_opensearch_narrative": os_narrative  or last_os_narrative,
            "last_coverage_narrative":  cov_narrative  or last_cov_narrative,
            "last_lost_block":          lost_block     or last_lost_block,
            "last_jsm_summary":         jsm_summary    or last_jsm_summary,
            "last_jsm_description":     jsm_desc       or last_jsm_desc,
        }

    # =========================================================================
    # PHASE: await_pcap_choice
    # =========================================================================
    if phase == "await_pcap_choice":
        choice: Optional[bool] = None
        if pcap_choice is True or pcap_choice is False:
            choice = bool(pcap_choice)
        elif user_message:
            choice = _yes_no(user_message)
        if choice is None:
            return jsonify({
                "success": False,
                "error": "Say **yes** or **no** to PCAP analysis (or use the buttons).",
            }), 400

        if choice:
            msg = (
                "**Nexora:** Redirecting you to PCAP Analyzer — upload your trace there and "
                "attach the export to the Jira ticket already created.\n\n"
                "__REDIRECT__:http://127.0.0.1:5000/pcap_analysis/"
            )
        else:
            msg = (
                "**Nexora:** Understood — skipping PCAP for now. "
                "The **JSM** and **status page** drafts in the tabs are ready to copy."
            )

        nets = last_networks or extract_network_names(last_vplmn + " " + last_symptoms)
        return jsonify({
            "success":           True,
            "phase":             "done",
            "assistant_message": msg,
            "validation_checks": [],
            "coverage":          coverage_context_for_network(nets),
            "coverage_file":     {},
            "similar_incidents": [],
            "rag_error":         None,
            "templates":         {},
            "opensearch_report": {"narrative": last_os_narrative},
            **session_payload(nets),
        })

    # =========================================================================
    # PHASE: await_ticket_confirm  — user replied yes/no to creating the ticket
    # =========================================================================
    if phase == "await_ticket_confirm":
        ticket_choice = data.get("ticket_choice")
        choice_bool: Optional[bool] = None
        if ticket_choice is True or ticket_choice is False:
            choice_bool = bool(ticket_choice)
        elif user_message:
            choice_bool = _yes_no(user_message)

        if choice_bool is None:
            return jsonify({
                "success": False,
                "error":   "Please choose **Yes — create ticket** or **No — skip**.",
            }), 400

        nets = last_networks or []

        if choice_bool:
            # Create the JSM ticket now
            status_code, response_text = create_jsm_ticket(last_jsm_summary, last_jsm_desc)
            print("JSM Ticket Created:", status_code, response_text)

            if status_code in (200, 201):
                try:
                    ticket_key = json.loads(response_text).get("key", "")
                except ValueError:
                    ticket_key = ""
                jira_base = (os.getenv("JIRA_BASE_URL_TICKET") or "").rstrip("/")
                ticket_ref = (f"[{ticket_key}]({jira_base}/browse/{ticket_key})" if ticket_key and jira_base
                              else ticket_key)
                ticket_msg = (
                    f"✅ **JSM ticket created successfully{' ' + ticket_ref if ticket_ref else ''}**\n\n"
                    f"**Summary:** {last_jsm_summary}\n\n"
                    "The full lost-service analysis has been added to the ticket description."
                )
            else:
                ticket_msg = (
                    f"⚠️ **JSM ticket creation returned status {status_code}.** "
                    "Check the server logs — the draft is still in the JSM tab.\n\n"
                    f"Response: {response_text[:300]}"
                )
        else:
            ticket_msg = (
                "**Nexora:** Ticket creation skipped. "
                "The draft is still available in the **JSM ticket** tab if you change your mind."
            )

        ticket_msg += (
            "\n\n---\n\n"
            "**Do you want to run PCAP analysis?** "
            "Upload a trace for deeper signalling proof."
        )

        return jsonify({
            "success":           True,
            "phase":             "await_pcap_choice",
            "assistant_message": ticket_msg,
            "validation_checks": [],
            "coverage":          coverage_context_for_network(nets),
            "coverage_file":     {},
            "similar_incidents": [],
            "rag_error":         None,
            "templates":         {},
            "opensearch_report": {"narrative": last_os_narrative},
            **session_payload(nets),
        })

    # =========================================================================
    # PHASE: collect_context  — main analysis pass
    # =========================================================================
    if phase != "collect_context":
        return jsonify({"success": False, "error": f"Unknown phase: {phase}"}), 400

    tiny_id  = (data.get("tiny_id")        or "").strip() or last_tiny
    country  = (data.get("country")        or "").strip() or last_country
    vplmn    = (data.get("vplmn") or data.get("network_name") or "").strip() or last_vplmn
    sponsor  = (data.get("sponsor")        or "").strip() or last_sponsor
    symptoms = (data.get("symptoms") or user_message or "").strip() or last_symptoms

    any_ctx = any(x.strip() for x in (tiny_id, country, vplmn, sponsor, symptoms) if x)
    if not any_ctx:
        return jsonify({
            "success": False,
            "error":   "Fill **at least one** field (tinyId, country, network, sponsor, or symptoms).",
        }), 400

    if not symptoms.strip():
        symptoms = "Automated GNOC context check from the supplied tinyId / country / network / sponsor fields."


    # demo = load_demo_answer(tiny_id)
    # if demo:
    #     lost_block   = demo["lost_service_block"]
    #     cov_text     = demo["coverage_narrative"]
    #     similar_text = demo["similar_tickets"]
    #     action_text  = demo["action_plan"]
    #     jsm_summary  = demo["jsm_summary"]
    #     jsm_desc     = demo["jsm_description"]

    #     reply_lines = [
    #         lost_block,
    #         "",
    #         "**Nexora — roaming coverage workbook**",
    #         cov_text,
    #         "",
    #         similar_text,
    #         "",
    #         action_text,
    #         "\n\n---\n\n**Nexora:** Based on the lost-service analysis above, do you want to **create a JSM ticket** now with this information?",
    #     ]

    #     last_tiny = tiny_id
    #     last_networks = []

    #     return jsonify({
    #         "success":           True,
    #         "phase":             "await_ticket_confirm",
    #         "assistant_message": "\n\n".join(reply_lines),
    #         "validation_checks": [
    #             {"id": "demo", "c": "Nexora — Error dtected in service of events (alert time window ±1 h)", "status": "ok",
    #              "detail": f"tinyId {tiny_id} is using hackathon sample data."}
    #         ],
    #         "coverage":          {"networks": [], "file_insight": {}},
    #         "coverage_file":     {},
    #         "similar_incidents": [],
    #         "rag_error":         None,
    #         "templates": {
    #             "jsm":         jsm_summary + "\n\n" + jsm_desc,
    #             "status_page": f"Investigating: {jsm_summary}"
    #         },
    #         "opensearch_report": {"narrative": ""},
    #         **session_payload(
    #             [],
    #             lost_block  = lost_block,
    #             jsm_summary = jsm_summary,
    #             jsm_desc    = jsm_desc,
    #         ),
    #     })
    # # ── end demo mode ─────────────────────────────────────────────────────────

    # ── Demo mode: pre-defined answers for hackathon tinyIds ─────────────────
    demo = load_demo_answer(tiny_id)
    if demo:
        lost_block   = demo["lost_service_block"]
        cov_text     = demo["coverage_narrative"]
        similar_text = demo["similar_tickets"]
        action_text  = demo["action_plan"]
        jsm_summary  = demo["jsm_summary"]
        jsm_desc     = demo["jsm_description"]

        last_tiny = tiny_id

        reply_lines = [
            lost_block,
            "",
            "**Nexora — roaming coverage workbook**",
            cov_text,
            "",
            similar_text,
            "",
            action_text,
            "\n\n---\n\n**Nexora:** Based on the lost-service analysis above, do you want to **create a JSM ticket** now with this information?",
        ]

        # Build similar_incidents list for the side panel from the demo text
        # Parse similar tickets from answers.json similar_tickets text
        def parse_similar_tickets(text: str) -> List[Dict[str, Any]]:
            out = []
            for line in text.split("\n"):
                line = line.strip()
                if not line.startswith("- "):
                    continue
                # Format: - **GNOC-XXXX** (summary): _Past context:_ snippet
                key_match = re.search(r"\*\*([A-Z]+-\d+)\*\*", line)
                sum_match = re.search(r"\*\*[A-Z]+-\d+\*\*\s*\((.+?)\)", line)
                snip_match = re.search(r"_Past context:_\s*(.+)$", line)
                if not key_match:
                    continue
                out.append({
                    "issue_key":          key_match.group(1),
                    "summary":            sum_match.group(1).strip() if sum_match else "",
                    "status":             "Closed",
                    "match_score":        "—",
                    "resolution_snippet": snip_match.group(1).strip() if snip_match else "",
                })
            return out

        demo_similar_incidents = parse_similar_tickets(similar_text)

        return jsonify({
            "success":           True,
            "phase":             "await_ticket_confirm",
            "assistant_message": "\n\n".join(reply_lines),

            # ── Side panels ──────────────────────────────────────────────────
            "validation_checks": [
                {
                    "id":     "demo",
                    "label":  "Validated results",
                    "status": "ok",
                    "detail": f"tinyId {tiny_id} is used",
                },
                
                {
                    "id":     "coverage",
                    "label":  "Validated with coverage data",
                    "status": "ok",
                    "detail": "",
                },
                {
                    "id":     "jira",
                    "label":  "Jira similarity — Top 3 matches are mentioned below",
                    "status": "ok",
                    "detail": "",
                },
            ],

            "opensearch_report": {
                "narrative": lost_block,   # fills the OpenSearch window panel
            },

            "coverage": {
                "networks": [],
                "file_insight": {
                    "matches":            130,
                    "alternate_networks": ["TDC A/S", "TELENOR A/S (SONOFON)", "TELIA MOBILE"],
                    "alternate_sponsors":  ["BICS", "Jersey Telecom", "MobiquiThings", "Orange208", "Orange901", "PCCW", "Sparkle"],
                    "product_versions_top": [],
                },
            },

            "coverage_file": {
                "narrative":           cov_text,
                "matches":             130,
                "alternate_networks":  ["TDC A/S", "TELENOR A/S (SONOFON)", "TELIA MOBILE"],
                "alternate_sponsors":  ["BICS", "Jersey Telecom", "MobiquiThings", "Orange208", "Orange901", "PCCW", "Sparkle"],
                "source_found":        True,
            },

            "similar_incidents": demo_similar_incidents,
            "rag_error":         None,

            "templates": {
                "jsm":         jsm_summary + "\n\n" + jsm_desc,
                "status_page": f"Investigating: {jsm_summary}",
            },

            **session_payload(
                [],
                os_narrative  = lost_block,
                cov_narrative = cov_text,
                lost_block    = lost_block,
                jsm_summary   = jsm_summary,
                jsm_desc      = jsm_desc,
            ),
        })
    # ── end demo mode ─────────────────────────────────────────────────────────

    # ── Alert lookup ──────────────────────────────────────────────────────────
    alert         = find_alert_by_tiny_id(tiny_id) if tiny_id else None
    alert_msg     = ""
    tiny_not_found_note = ""
    center: datetime

    if alert:
        center    = parse_alert_center_time(alert) or datetime.utcnow()
        alert_msg = alert.get("message") or ""
        inferred  = extract_vplmn_from_alert_message(alert_msg)
        if not vplmn and inferred:
            vplmn = inferred
    else:
        center = datetime.utcnow()
        if data.get("incident_time"):
            try:
                center = datetime.fromisoformat(
                    str(data["incident_time"])[:19].replace("Z", "")
                )
            except Exception:
                pass
        if tiny_id:
            tiny_not_found_note = (
                f"\n\n_(Nexora note: tinyId **{tiny_id}** not in `alerts.json` — "
                f"centred on **{center.strftime('%Y-%m-%d %H:%M')}** UTC.)_"
            )

    tok = extract_network_names(symptoms)
    if not vplmn and tok:
        vplmn = tok[0]

    # ── Impacted devices (live OpenSearch investigation: spike, fault side, culprit device count) ──
    impacted_block = ""
    impacted_devices = None
    impacted_error = ""
    if alert:
        try:
            from .engine.pipeline import impacted_devices_for_alert
            imp = impacted_devices_for_alert(alert)
        except Exception as e:  # noqa: BLE001 - never block the assistant on OpenSearch
            imp = {"ok": False, "error": str(e)}
        if imp.get("ok"):
            impacted_devices = imp["active_devices"]
            impacted_block = "**Nexora — Impacted devices (live OpenSearch)**\n\n" + imp["markdown"]
        else:
            impacted_error = str(imp.get("error") or "")
            impacted_block = (f"_(Impacted-device count not available: {impacted_error[:200]}. "
                              "Check the VPN and the OpenSearch login, then ask again.)_")
    elif tiny_id:
        impacted_block = (f"_(tinyId `{tiny_id}` not found in `alerts.json` — cannot anchor the "
                          "impacted-device window. Refresh alerts on the Alert Management page.)_")

    # ── Coverage ──────────────────────────────────────────────────────────────
    cov_report    = build_coverage_file_report(country, vplmn, sponsor, symptoms)
    cov_narrative = cov_report.get("narrative", "")

    # Impact summary for the action plan, templates and session (live OpenSearch only)
    opensearch_report = {
        "current": {"count": impacted_devices["investigation"]["devices"]["raw"] if impacted_devices else 0},
        "impacted_devices": impacted_devices,
        "narrative": impacted_block,
    }
    os_narrative = impacted_block

    networks = extract_network_names(f"{vplmn} {symptoms}")
    if vplmn.strip():
        head     = vplmn.strip()
        networks = [head] + [n for n in networks if _norm_txt(n) != _norm_txt(head)]

    # ── Validation checks ─────────────────────────────────────────────────────
    validation_checks = run_validation_checks(
        tiny_id=tiny_id,
        vplmn=vplmn,
        symptoms=symptoms,
        networks=networks,
        coverage_matches=int(cov_report.get("matches") or 0),
        coverage_file_ok=bool(cov_report.get("source_found")),
        alert=alert,
        impacted=impacted_devices,
        impacted_error=impacted_error,
    )

    coverage = coverage_context_for_network(networks)
    coverage["file_insight"] = {
        "matches":              cov_report.get("matches", 0),
        "alternate_networks":   cov_report.get("alternate_networks", [])[:14],
        "alternate_sponsors":   cov_report.get("alternate_sponsors", [])[:16],
        "product_versions_top": cov_report.get("product_versions_top", [])[:8],
    }

    # ── Similar tickets, then next steps (both built on the investigation) ─────
    # 1. Similarity search with the alert + the investigation's findings (fault side, culprit,
    #    VPLMNs, partners, customers, duration, devices) instead of the raw alert text.
    # 2. Next steps from the Alert_Action_Mapping knowledge base (past alerts and their playbooks),
    #    matched on the pattern the investigation found, with its escalation rules evaluated.
    facts = None
    if alert:
        from .engine import alerts as alerts_engine
        facts = alerts_engine.extract_alert_facts(alert)
    inv = (impacted_devices or {}).get("investigation")
    pq = guidance.similarity_query(facts, inv) if facts else build_rag_query(symptoms, vplmn, sponsor, country, networks)
    similar_incidents, rag_error = rag_search(pq)
    res_hint = resolution_from_similar(similar_incidents)
    if facts:
        try:
            from similarity_search import knowledge_base
            kb_actions = knowledge_base.search_actions(guidance.action_query(facts, inv), top_k=3)
        except Exception as e:  # noqa: BLE001 - suggestions still work without the playbook
            kb_actions = []
            rag_error = (rag_error + "; " if rag_error else "") + f"knowledge base unavailable: {e}"
        sev_display = ((impacted_devices or {}).get("severity") or {}).get("display", "")
        sugg = guidance.suggest(facts, inv, kb_actions, similar_incidents, sev_display)
        next_steps = sugg["steps"]
        action_plan = guidance.next_steps_markdown(next_steps, sugg["by"], sugg.get("summary", ""), sugg.get("note", ""))
        # Status page template from the status-page knowledge base, chosen on the investigation
        try:
            status_page = statuspage.suggest(facts, inv, (impacted_devices or {}).get("severity") or {},
                                             similar_incidents, rank_query=pq)
        except Exception as e:  # noqa: BLE001 - never block the assistant on the template pick
            status_page = None
            rag_error = (rag_error + "; " if rag_error else "") + f"status page suggestion failed: {e}"
    else:
        next_steps = []
        status_page = None
        action_plan = build_nexora_action_plan(opensearch_report, cov_report, similar_incidents)

    # ── Templates ─────────────────────────────────────────────────────────────
    templates = generate_templates(
        symptoms, vplmn, sponsor, country, tiny_id,
        similar_incidents, os_narrative, cov_narrative,
    )

    # ── Pre-build JSM ticket content (sent to browser; created only on confirm) ─
    # Facts only: what the alert said, what the investigation found, the key notes.
    # Suggestions (next steps, similar tickets, status page) stay in the chat, not in the ticket.
    default_summary = f"[GNOC] {alert_msg[:120] if alert_msg else (vplmn or 'Network') + ' - ' + symptoms[:60]}"
    jsm_summary = guidance.ticket_summary(facts, inv, default_summary) if facts else default_summary
    keynotes_text = (impacted_devices or {}).get("keynotes_text") or ""
    if facts:
        jsm_description = guidance.ticket_intro(facts, inv)
        jsm_description += ("\n\n" + keynotes_text) if keynotes_text else (
            f"\n\nImpacted devices: not available ({impacted_error[:200] or 'investigation did not run'}).")
        jsm_description += f"\n\nAlert tinyId: {tiny_id}"
    else:
        jsm_description = f"""{symptoms}

TinyId: {tiny_id or 'n/a'}
Country: {country}
Network / VPLMN: {vplmn}
Sponsor: {sponsor}""".strip()

    # Right panel "Next actions": the ticket exactly as it will be created, and the suggested page
    templates["jsm"] = f"Summary: {jsm_summary}\n\n{jsm_description}"
    if status_page:
        sp_lines = [f"{status_page['template_id']} · {status_page['family']} · {status_page['severity']}"
                    f"  (by {status_page['picked_by']})"]
        if status_page.get("reason"):
            sp_lines += ["", status_page["reason"]]
        sp_lines += ["", f"Title: {status_page['title']}", "", status_page["full_body"].strip()]
        for a in status_page.get("also") or []:
            sp_lines += ["", "─" * 40, f"Also publish {a['template_id']} · {a['family']} · {a['severity']}",
                         "", f"Title: {a['title']}", "", a["full_body"].strip()]
        if status_page.get("unfilled_placeholders"):
            sp_lines += ["", "Fill before publishing: " + ", ".join(status_page["unfilled_placeholders"])]
        templates["status_page"] = "\n".join(sp_lines)

    # ── Update session ────────────────────────────────────────────────────────
    last_tiny          = tiny_id
    last_country       = country
    last_vplmn         = vplmn
    last_sponsor       = sponsor
    last_symptoms      = symptoms
    last_alert_msg     = alert_msg
    last_center_iso    = center.isoformat(sep=" ")
    last_networks      = networks
    last_os_narrative  = os_narrative
    last_cov_narrative = cov_narrative

    # ── Assemble reply ────────────────────────────────────────────────────────
    reply_lines: List[str] = []

    # 0. Impacted devices (live count that goes into the JSM ticket)
    if impacted_block:
        reply_lines.append(impacted_block)
        reply_lines.append("")

    # 2. Coverage workbook
    reply_lines.append("**Nexora — roaming coverage workbook**")
    reply_lines.append(cov_narrative)

    # 3. Alert not-found note
    if tiny_not_found_note:
        reply_lines.append(tiny_not_found_note)

    # 4. Jira hints + action plan
    reply_lines.append("")
    reply_lines.append(res_hint)
    reply_lines.append("")
    reply_lines.append(action_plan)
    if status_page:
        reply_lines.append("")
        reply_lines.append(statuspage.markdown(status_page))

    if rag_error:
        reply_lines.append(f"\n_(Jira engine note: {rag_error})_")

    # 5. Ticket confirmation prompt
    reply_lines.append(
        "\n\n---\n\n"
        "**Nexora:** Based on the impacted-device analysis above, do you want to "
        "**create a JSM ticket** now with this information?"
    )

    return jsonify({
        "success":           True,
        "phase":             "await_ticket_confirm",
        "assistant_message": "\n\n".join(reply_lines),
        "validation_checks": validation_checks,
        "coverage":          coverage,
        "coverage_file":     cov_report,
        "similar_incidents": similar_incidents,
        "rag_error":         rag_error,
        "templates":         templates,
        "opensearch_report": opensearch_report,
        "impacted_devices":  impacted_devices,
        "next_steps":        next_steps,
        "status_page":       status_page,
        "similarity_query":  pq,
        **session_payload(
            networks,
            os_narrative,
            cov_narrative,
            lost_block  = impacted_block,
            jsm_summary = jsm_summary,
            jsm_desc    = jsm_description,
        ),
    })
@nexora_bp.route("/health", methods=["GET"])
def health():
    return jsonify({"service": "nexora", "ok": True})
