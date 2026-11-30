"""
Status page template suggestion, after the investigation and the next steps.

Inputs: the investigation (fault side, culprit, spike, impacted devices per device type, countries),
the severity from the impacted-device count, similar past tickets, and the status-page knowledge base
(64 templates: product families x P1-P4, from Sub-Category+Templates.doc).

1. Severity: from the investigation's impacted devices (severity_thresholds in nexora_config.json).
2. Candidate families from the fault side:
   - VPLMN side           -> "MNO / VPLMN Outage" ([MNO Name] = the VPLMN, [COUNTRY])
   - roaming partner/core -> the Smart Connectivity product families of the impacted devices
                             (ESSENTIALS1-5, ADVANCED), plus MNO / VPLMN Outage and Other as options
3. The candidates at that severity are ranked by the knowledge base (Qdrant) for this incident.
4. The AI model picks the template(s) and the placeholder values (region, country, MNO name);
   the template text itself is filled by code, so customer wording is never rewritten.
   Without AI (or on failure) a rule-based pick is used.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

from . import templates

log = logging.getLogger("nexora.statuspage")

MNO_FAMILY = "MNO / VPLMN Outage"
OTHER_FAMILY = "Other / Uncategorized"

_NAM = {"united states of america", "united states", "usa", "puerto rico", "mexico"}
_CAD = {"canada"}
_AU = {"australia", "new zealand"}
_EU = {"france", "germany", "united kingdom", "spain", "italy", "netherlands", "belgium", "sweden", "norway",
       "finland", "denmark", "ireland", "austria", "switzerland", "portugal", "poland", "czech republic",
       "greece", "hungary", "romania", "luxembourg", "estonia", "latvia", "lithuania", "slovakia", "slovenia",
       "croatia", "bulgaria", "iceland", "malta", "cyprus", "réunion", "reunion", "ukraine"}


def _region(country: str) -> str:
    c = (country or "").strip().lower()
    if c in _NAM:
        return "NAM"
    if c in _CAD:
        return "CAD"
    if c in _AU:
        return "AU"
    if c in _EU:
        return "EU"
    return (country or "").strip()


def regions_for(countries: List[str]) -> List[str]:
    out: List[str] = []
    for c in countries:
        r = _region(c)
        if r and r not in out:
            out.append(r)
    return out


def device_families(by_type: List[List[Any]]) -> List[List[Any]]:
    """[[service_type, devices]] -> [[template family, devices]] for Smart Connectivity products."""
    fam: Dict[str, int] = {}
    for t, n in by_type:
        t = str(t).upper()
        m = re.match(r"ESSENTIALS(\d)", t)
        if m:
            key = f"Smart Connectivity – ESSENTIALS{m.group(1)}"
        elif t.startswith("ADVANCED"):
            key = "Smart Connectivity – ADVANCED"
        else:
            continue
        fam[key] = fam.get(key, 0) + int(n)
    return sorted(([k, v] for k, v in fam.items() if v > 0), key=lambda x: -x[1])


def _investigating(body: str) -> str:
    m = re.search(r"\[INVESTIGATING\](.*?)(?=\n\s*\[(?:IDENTIFIED|MONITORING|RESOLVED)\]|\Z)", body, re.S)
    text = re.sub(r"\n\s*\n+", "\n", (m.group(1) if m else body)).strip()
    return "[INVESTIGATING]\n" + text


def _fill(text: str, values: Dict[str, str]) -> str:
    for k, v in values.items():
        if v:
            text = text.replace(k, v)
    return text


def _unfilled(*texts: str) -> List[str]:
    found = set()
    for t in texts:
        found.update(re.findall(r"\[(?:MNO Name|COUNTRY|REGION|SPECIFY[^\]]*|TYPE)\]", t))
        if "GNOC-XXXXX" in t:
            found.add("GNOC-XXXXX")
    return sorted(found)


def _family_match(family: str, wanted: str) -> bool:
    return family.lower().startswith(wanted.lower())


def _cfg() -> Dict[str, Any]:
    from .settings import load_config
    c = load_config().get("statuspage", {})
    return {"multi_imsi": [x.upper() for x in c.get("multi_imsi_families", ["ADVANCED"])],
            "failover_sides": c.get("multi_imsi_failover_on", ["roaming_partner", "vplmn"]),
            "min_sev": c.get("min_family_severity", "P3")}


def page_families(inv: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Product families that need a page: each with its own impacted devices and severity.
    Multi-IMSI families (ADVANCED) fail over to another IMSI / partner when one roaming partner or
    VPLMN fails, so they only get a page for a core / platform fault."""
    from . import severity as sev_mod
    c = _cfg()
    rank = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
    side = inv["verdict"]["side"]
    out = []
    for fam, n in device_families(inv["devices"].get("by_type_final") or []):
        multi = any(m in fam.upper() for m in c["multi_imsi"])
        s = sev_mod.classify(n)
        skip = ("multi-IMSI: fails over to another network" if multi and side in c["failover_sides"]
                else "" if s.get("impacted") and rank.get(s["severity"], 9) <= rank.get(c["min_sev"], 3)
                else f"only {n} devices ({s['display']})")
        out.append({"family": fam, "devices": n, "severity": s.get("severity"), "display": s["display"],
                    "page": not skip, "skip_reason": skip})
    return out


def build_candidates(inv: Dict[str, Any], sev: str) -> Dict[str, Any]:
    """Candidate templates: one per product family that needs a page (at that family's own severity),
    plus MNO / VPLMN Outage and Other at the overall severity. VPLMN side: MNO / VPLMN Outage first."""
    side = inv["verdict"]["side"]
    fams = page_families(inv)
    wanted: List[tuple] = []                       # (family, severity)
    if side == "vplmn":
        wanted.append((MNO_FAMILY, sev))
    wanted += [(f["family"], f["severity"]) for f in fams if f["page"]]
    if side != "vplmn":
        wanted.append((MNO_FAMILY, sev))
    wanted.append((OTHER_FAMILY, sev))
    cands = []
    for fam, s in wanted:
        r = next((r for r in templates.candidates(s) if _family_match(r["family"], fam)), None)
        if r and r not in cands:
            cands.append(r)
    return {"candidates": cands, "families": fams, "wanted": [w for w, _ in wanted]}


def _values(inv: Dict[str, Any], facts, picked: Dict[str, str], jsm_ticket: str) -> Dict[str, str]:
    d, v = inv["details"], inv["verdict"]
    countries = [k for k, _ in sorted(d.get("countries", []), key=lambda x: -x[1])]
    mno = picked.get("MNO_NAME") or (v["name"] if v["side"] == "vplmn" else facts.vplmn)
    country = picked.get("COUNTRY") or (countries[0] if countries else "")
    region = picked.get("REGION") or ", ".join(regions_for(countries[:4]))
    vals = {"[MNO Name]": mno, "[COUNTRY]": country, "[REGION]": region}
    if jsm_ticket:
        vals["GNOC-XXXXX"] = jsm_ticket
    return vals


def _render(t: Dict[str, Any], vals: Dict[str, str]) -> Dict[str, str]:
    title = _fill(t["name"], vals)
    body = _fill(_investigating(t["body"]), vals)
    return {"template_id": t["id"], "family": t["family"], "severity": t["severity"], "title": title,
            "body": body, "full_body": _fill(t["body"], vals), "unfilled_placeholders": _unfilled(title, body)}


def rule_pick(inv: Dict[str, Any], cands: List[Dict[str, Any]], fams) -> Dict[str, Any]:
    side = inv["verdict"]["side"]
    pages = [f for f in fams if f["page"]]
    fam_ids = [c["id"] for p in pages for c in cands if _family_match(c["family"], p["family"])]
    short = lambda f: f["family"].split(chr(8211))[-1].strip()
    skipped = "; ".join(f"{short(f)} {f['devices']}: {f['skip_reason']}" for f in fams if not f["page"])
    if side == "vplmn":
        t = next((c for c in cands if _family_match(c["family"], MNO_FAMILY)), None)
        if t:
            return {"id": t["id"], "also": [], "reason": f"VPLMN-side fault on {inv['verdict']['name']}: "
                                                         "MNO / VPLMN Outage template."}
    if fam_ids:
        return {"id": fam_ids[0], "also": fam_ids[1:],
                "reason": (f"{inv['verdict'].get('label', side)}: one page per affected product family ("
                           + ", ".join(f"{short(p)} {p['devices']} → {p['display']}" for p in pages) + ")."
                           + (f" No page: {skipped}." if skipped else ""))}
    t = next((c for c in cands if _family_match(c["family"], MNO_FAMILY)), cands[0])
    return {"id": t["id"], "also": [], "reason": "No product family needs its own page; " + (skipped or "fallback.")}


AI_SYSTEM = """You are NEXORA, the incident communication assistant for Semtech's GNOC.
Choose the customer Statuspage template(s) for an incident that has already been investigated.

Rules:
- The severity is already decided from the impacted-device count. Only choose among the candidate templates given.
- Choose by the investigated fault side, not by the alert wording:
  * VPLMN side (one visited network failing): the "MNO / VPLMN Outage" template, MNO name = that VPLMN.
  * Roaming partner (MVNO) side or our core: customers are hit per product, so use the Smart Connectivity
    product-family templates. product_families says which families need a page (page=true, each already at its
    own severity from its own device count) and why the others do not (e.g. multi-IMSI ADVANCED devices fail
    over to another network when one partner / VPLMN fails). Follow those page decisions; the main TEMPLATE is
    the family with the most impacted devices among page=true. Use the similar past tickets to check which page
    GNOC published for the same kind of incident.
- TEMPLATE is the main page; ALSO lists other families that need their own page (or "none").
- REGION is NAM / EU / CAD / AU or a country; COUNTRY and MNO_NAME only if the template uses them.
- Use only the facts given. Keep REASON to one or two sentences for the GNOC engineer."""


def ai_pick(inv, facts, cands, fams, sev_display, similar) -> Dict[str, Any]:
    from openai import OpenAI

    from .guidance import _compact_inv
    from .settings import load_config
    from .template_ai import _create_with_retry

    cfg = load_config().get("ai", {})
    client = OpenAI(base_url=cfg.get("base_url", "https://openrouter.ai/api/v1"),
                    api_key=os.getenv("OPENROUTER_API_KEY"), max_retries=0)
    countries = [k for k, _ in sorted(inv["details"].get("countries", []), key=lambda x: -x[1])[:8]]
    payload = {
        "alert": {"message": facts.message, "vplmn_named_in_alert": facts.vplmn, "scope": facts.scope},
        "severity": sev_display,
        "investigation": _compact_inv(inv),
        "product_families": fams,
        "countries_by_devices": countries, "regions": regions_for(countries),
        "similar_past_tickets": [{"key": s.get("issue_key"), "summary": (s.get("summary") or "")[:200],
                                  "notes": (s.get("resolution_snippet") or "")[:400]} for s in (similar or [])[:5]],
        "candidate_templates": [{"id": c["id"], "family": c["family"], "severity": c["severity_text"],
                                 "title": c["name"], "investigating_text": _investigating(c["body"])[:700]}
                                for c in cands],
    }
    fmt = ("\n\nReply in exactly this plain-text format, nothing else:\n"
           "TEMPLATE: <candidate id, e.g. T29>\nALSO: <other candidate ids, comma separated, or none>\n"
           "REGION: <region>\nCOUNTRY: <country or none>\nMNO_NAME: <network name or none>\nREASON: <one or two sentences>")
    messages = [{"role": "system", "content": AI_SYSTEM + fmt},
                {"role": "user", "content": "Choose the status page template.\n\n"
                                            + json.dumps(payload, ensure_ascii=False, indent=1, default=str)}]
    ids = {c["id"] for c in cands}
    errors = []
    for model in cfg.get("models", []):
        try:
            resp = _create_with_retry(client, model=model, messages=messages, temperature=0.1,
                                      timeout=float(cfg.get("timeout_seconds", 60)) * 2,
                                      extra_headers={"HTTP-Referer": "http://127.0.0.1:5000", "X-Title": "NEXORA"})
            text = resp.choices[0].message.content or ""
            got = {m.group(1).upper(): m.group(2).strip()
                   for m in re.finditer(r"^\s*\**(TEMPLATE|ALSO|REGION|COUNTRY|MNO_NAME|REASON)\**\s*:\s*(.*)$", text, re.M | re.I)}
            tid = re.sub(r"[^A-Za-z0-9]", "", got.get("TEMPLATE", "")).upper()
            if tid not in ids:
                raise ValueError(f"template {tid!r} is not a candidate: {text[:160]!r}")
            also = [x for x in re.findall(r"T\d+", got.get("ALSO", "").upper()) if x in ids and x != tid]
            clean = lambda k: "" if got.get(k, "").strip().lower() in ("", "none", "n/a", "-") else got[k].strip()
            return {"id": tid, "also": also, "reason": got.get("REASON", ""), "REGION": clean("REGION"),
                    "COUNTRY": clean("COUNTRY"), "MNO_NAME": clean("MNO_NAME"), "by": f"AI ({model})"}
        except Exception as e:  # noqa: BLE001 - next model
            errors.append(f"{model}: {type(e).__name__}: {str(e)[:200]}")
    raise RuntimeError("; ".join(errors) or "no AI model configured")


def suggest(facts, inv: Optional[Dict[str, Any]], sev: Dict[str, Any], similar: List[Dict[str, Any]],
            jsm_ticket: str = "", use_ai: bool = True, rank_query: str = "") -> Optional[Dict[str, Any]]:
    """Recommended status page (same keys as template_ai.recommend_template, plus 'also')."""
    if not inv or not sev.get("impacted"):
        return None
    built = build_candidates(inv, sev["severity"])
    cands, fams = built["candidates"], built["families"]
    if not cands:
        return None
    if rank_query:
        try:
            from similarity_search import knowledge_base
            ranked = knowledge_base.rank_candidates(cands, rank_query, sev["severity"])
            # keep the fault-side family order first, use the KB ranking inside it
            cands = sorted(ranked, key=lambda c: next((i for i, w in enumerate(built["wanted"])
                                                       if _family_match(c["family"], w)), 99))
        except Exception as e:  # noqa: BLE001
            log.warning("Status template ranking failed: %s", e)
    note = ""
    pick = None
    if use_ai and os.getenv("OPENROUTER_API_KEY"):
        try:
            pick = ai_pick(inv, facts, cands, fams, sev["display"], similar)
        except Exception as e:  # noqa: BLE001
            note = f"AI not available ({str(e)[:200]}); rule-based pick."
            log.warning("Status page AI pick failed: %s", e)
    if not pick:
        pick = {**rule_pick(inv, cands, fams), "by": "rules"}
    by_id = {c["id"]: c for c in cands}
    vals = _values(inv, facts, pick, jsm_ticket)
    out = {**_render(by_id[pick["id"]], vals), "reason": pick["reason"], "picked_by": pick["by"],
           "also": [_render(by_id[i], vals) for i in pick.get("also", [])],
           "device_families": fams, "note": note}
    return out


def markdown(rec: Optional[Dict[str, Any]]) -> str:
    if not rec:
        return ""
    lines = [f"**Nexora — suggested status page:** _(by {rec['picked_by']})_",
             f"**{rec['template_id']}** · {rec['family']} · {rec['severity']}",
             f"_{rec['reason']}_" if rec.get("reason") else "",
             "", f"**Title:** {rec['title']}", "", "```", rec["body"], "```"]
    for a in rec.get("also") or []:
        lines += ["", f"Also publish **{a['template_id']}** · {a['family']} · {a['severity']}: {a['title']}"]
    fams = rec.get("device_families") or []
    if fams:
        lines += ["", "Impacted devices per product: " + "; ".join(
            f"{f['family'].split(chr(8211))[-1].strip()} {f['devices']} ({f['display']})"
            + ("" if f["page"] else f" — no page, {f['skip_reason']}") for f in fams)]
    if rec.get("unfilled_placeholders"):
        lines.append(f"_Fill before publishing: {', '.join(rec['unfilled_placeholders'])}_")
    if rec.get("note"):
        lines.append(f"_({rec['note']})_")
    lines.append("_Draft only: review and publish it on Statuspage yourself._")
    return "\n".join(x for x in lines if x is not None)
