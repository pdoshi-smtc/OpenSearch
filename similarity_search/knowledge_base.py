"""
NEXORA knowledge base in Qdrant.

Collections
  status_templates  <- Statuspage+Incident+Master+Category+Templates.doc, Sub-Category+Templates.doc
                       (Confluence "Export to Word" files, which are MIME/HTML)
                       * kind=template   one point per template row (family, severity, name, body)
                       * kind=reference  severity definitions, cadence lines, placeholder legend rows
                       * kind=guideline  the free text around the tables
  alert_actions     <- Alert_Action_Mapping-v0.csv
                       one point per alert pattern: verify & diagnose, assess impact,
                       internal / external escalation, closure criteria

Build or rebuild:  python -m similarity_search.knowledge_base
Search:            search_templates("SMS delivery delayed", severity="P3")
                   search_actions("Interface Status TenGigE syniverse grx down")
"""
import csv
import email
import io
import logging
import os
import re
import sys
from typing import Any, Dict, List, Optional

from .qdrant_store import get_store

log = logging.getLogger("nexora.kb")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TEMPLATES_COLLECTION = "status_templates"
ACTIONS_COLLECTION = "alert_actions"

TEMPLATE_DOCS = [p.strip() for p in os.getenv(
    "KB_TEMPLATE_DOCS",
    "Statuspage+Incident+Master+Category+Templates.doc,Sub-Category+Templates.doc").split(",") if p.strip()]
ACTIONS_CSV = os.getenv("KB_ACTIONS_CSV", "Alert_Action_Mapping-v0.csv")

SEV_WORDS = (("outage", "P1"), ("disruption", "P2"), ("degradation", "P3"), ("impairment", "P4"))


def _path(p: str) -> str:
    return p if os.path.isabs(p) else os.path.join(ROOT, p)


def severities_in(text: str) -> List[str]:
    """'P2 – Disruption' -> ['P2'];  'Outage/Disruption/Degradation/Impairment' -> ['P1','P2','P3','P4']"""
    t = (text or "").lower()
    found = {f"P{m}" for m in re.findall(r"\bp\s*([1-4])\b", t)}
    found |= {sev for word, sev in SEV_WORDS if word in t}
    return sorted(found)


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


# ── Confluence .doc (MIME/HTML) ──────────────────────────────────────────────
def _html_from_doc(path: str) -> str:
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f)
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            return part.get_payload(decode=True).decode("utf-8", "ignore")
    return ""


def _cell(td) -> str:
    for br in td.find_all("br"):
        br.replace_with("\n")
    for li in td.find_all("li"):
        li.insert_before("\n• ")
    text = td.get_text("\n").replace("\xa0", " ")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    out: List[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return "\n".join(out).strip()


def parse_template_doc(path: str) -> List[Dict[str, Any]]:
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(_html_from_doc(path), "html.parser")
    source = os.path.basename(path)
    short = "MASTER" if "master" in source.lower() else "SUB"
    items: List[Dict[str, Any]] = []

    for t_idx, table in enumerate(soup.find_all("table")):
        rows = table.find_all("tr")
        if not rows:
            continue
        header = [_cell(c) for c in rows[0].find_all(["td", "th"])]
        lower = [h.lower() for h in header]
        heading_el = table.find_previous(["h1", "h2", "h3", "h4"])
        section = heading_el.get_text(" ", strip=True) if heading_el else ""

        def col(*names):
            for i, h in enumerate(lower):
                if any(n in h for n in names):
                    return i
            return None

        c_body = col("generic body", "body")
        for r_idx, tr in enumerate(rows[1:], start=1):
            cells = [_cell(c) for c in tr.find_all(["td", "th"])]
            if not any(cells):
                continue
            get = lambda i: cells[i] if i is not None and i < len(cells) else ""  # noqa: E731
            if c_body is not None:  # template library row
                num, fam = get(col("#")), get(col("product family", "family"))
                sev_text = get(col("severity", "incident type"))
                name, body = get(col("generic name", "name")), get(c_body)
                reviewer = get(col("review", "sme"))
                items.append({
                    "key": f"{short}-T{num or r_idx}-{t_idx}",
                    "text": f"Product family: {fam}. Severity: {sev_text}. {name}. {body[:1500]}",
                    "payload": {"kind": "template", "source": source, "section": section,
                                "number": num, "family": fam, "severity_text": sev_text,
                                "severities": severities_in(sev_text), "name": name, "body": body,
                                "reviewer": reviewer},
                })
            else:  # reference table (severity definitions, cadence, legend)
                pairs = "; ".join(f"{h}: {v}" for h, v in zip(header, cells) if v)
                items.append({
                    "key": f"{short}-R{t_idx}-{r_idx}",
                    "text": f"{section}. {pairs}",
                    "payload": {"kind": "reference", "source": source, "section": section,
                                "fields": dict(zip(header, cells)),
                                "severities": severities_in(" ".join(cells[:1]))},
                })

    # Free text outside the tables (definitions, NB rules) as guideline chunks.
    for table in soup.find_all("table"):
        table.decompose()
    text = re.sub(r"\n{2,}", "\n", soup.get_text("\n", strip=True))
    chunk, n = "", 0
    for para in text.split("\n"):
        if len(chunk) + len(para) > 800 and chunk:
            items.append({"key": f"{short}-G{n}", "text": chunk.strip(),
                          "payload": {"kind": "guideline", "source": source, "severities": []}})
            chunk, n = "", n + 1
        chunk += para + " "
    if chunk.strip():
        items.append({"key": f"{short}-G{n}", "text": chunk.strip(),
                      "payload": {"kind": "guideline", "source": source, "severities": []}})
    return items


# ── Alert_Action_Mapping CSV ─────────────────────────────────────────────────
ACTION_COLUMNS = ["pattern_id", "category_id", "category", "pattern", "count", "unique_aliases",
                  "sample_message", "status", "owner", "verify_diagnose", "assess_impact",
                  "internal_escalation", "external_escalation", "closure_criteria"]
PATTERN_ID = re.compile(r"^PAT-\d+$", re.I)


def parse_actions_csv(path: str) -> List[Dict[str, Any]]:
    raw = open(path, "rb").read()
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    items: List[Dict[str, Any]] = []
    seen: set = set()
    for row in csv.reader(io.StringIO(text)):
        # Only real pattern rows (PAT-0001 ...). Skips both header rows ("Pattern ID" also starts
        # with "PAT") and blank lines.
        if not row or not PATTERN_ID.match(row[0].strip()):
            continue
        rec = {c: (row[i].strip() if i < len(row) else "") for i, c in enumerate(ACTION_COLUMNS)}
        if rec["pattern_id"] in seen:  # same id = same Qdrant point, so the earlier row would be lost
            log.warning("Duplicate Pattern ID %s in %s; later row overwrites the earlier one",
                        rec["pattern_id"], os.path.basename(path))
        seen.add(rec["pattern_id"])
        # What an incoming alert looks like: category + pattern + a real sample message.
        text_for_search = f"{rec['category']}. {rec['pattern']}. {rec['sample_message']}"
        items.append({"key": rec["pattern_id"], "text": text_for_search, "payload": {"kind": "action", **rec}})
    return items


# ── build / search ───────────────────────────────────────────────────────────
def build_knowledge_base() -> Dict[str, Any]:
    store = get_store()
    report: Dict[str, Any] = {}

    tmpl_items: List[Dict[str, Any]] = []
    for p in TEMPLATE_DOCS:
        full = _path(p)
        if os.path.isfile(full):
            parsed = parse_template_doc(full)
            tmpl_items += parsed
            report[os.path.basename(full)] = len(parsed)
        else:
            report[os.path.basename(full)] = "file not found"
    store.recreate_collection(TEMPLATES_COLLECTION, keyword_fields=("kind", "severities", "family", "source"))
    store.upsert(TEMPLATES_COLLECTION, tmpl_items)

    full = _path(ACTIONS_CSV)
    if os.path.isfile(full):
        act_items = parse_actions_csv(full)
        store.recreate_collection(ACTIONS_COLLECTION, keyword_fields=("category", "category_id", "status"))
        store.upsert(ACTIONS_COLLECTION, act_items)
        report[os.path.basename(full)] = len(act_items)
    else:
        report[os.path.basename(full)] = "file not found"

    report["status_templates_total"] = store.count(TEMPLATES_COLLECTION)
    report["alert_actions_total"] = store.count(ACTIONS_COLLECTION)
    log.info("Knowledge base built: %s", report)
    return report


def ensure_built() -> None:
    store = get_store()
    if store.count(TEMPLATES_COLLECTION) == 0 or store.count(ACTIONS_COLLECTION) == 0:
        build_knowledge_base()


def search_templates(query: str, severity: Optional[str] = None, top_k: int = 5,
                     kind: Optional[str] = "template") -> List[Dict[str, Any]]:
    from qdrant_client import models

    ensure_built()
    must = []
    if kind:
        must.append(models.FieldCondition(key="kind", match=models.MatchValue(value=kind)))
    if severity:
        must.append(models.FieldCondition(key="severities", match=models.MatchAny(any=[severity])))
    hits = get_store().search(TEMPLATES_COLLECTION, query, limit=top_k,
                              query_filter=models.Filter(must=must) if must else None)
    return [{"score": round(h["score"], 4), **{k: v for k, v in h["payload"].items() if k != "text"}}
            for h in hits]


def search_actions(query: str, top_k: int = 3) -> List[Dict[str, Any]]:
    ensure_built()
    hits = get_store().search(ACTIONS_COLLECTION, query, limit=top_k)
    return [{"score": round(h["score"], 4), **{k: v for k, v in h["payload"].items() if k != "text"}}
            for h in hits]


def rank_candidates(cands: List[Dict[str, Any]], query: str, severity: Optional[str]) -> List[Dict[str, Any]]:
    """Order the engine's severity-matched templates so the ones closest to the alert come first."""
    hits = search_templates(query, severity=severity, top_k=max(10, len(cands)))
    best: Dict[str, float] = {}
    for rank, h in enumerate(hits):
        best.setdefault(_norm(h.get("name", "")), 1.0 / (1 + rank))
    scored = [(best.get(_norm(c.get("name", "")), 0.0), i, c) for i, c in enumerate(cands)]
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [c for _, _, c in scored]


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(build_knowledge_base())
    if len(sys.argv) > 1:
        q = " ".join(sys.argv[1:])
        print("\nTemplates:", [(h["family"], h["severity_text"], h["score"]) for h in search_templates(q)])
        print("\nActions:", [(h["pattern_id"], h["category"], h["score"]) for h in search_actions(q)])
