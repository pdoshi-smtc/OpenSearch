"""
NEXORA end-to-end flow:

  1. Fetch the JSM alert (API key)            -> alerts.get_alert
  2. Extract start time / VPLMN / error type  -> alerts.extract_alert_facts
  3. Validate                                  -> alerts.validate_alert_facts
  4. Count impacted ICCIDs in OpenSearch       -> opensearch backend (Chrome Dev Tools proxy)
  5. Map count to severity                     -> severity.classify
  6. Recommend + fill status template          -> template_ai.recommend_template
  7. Human approval: NEXORA never publishes; the engineer reviews and posts.
"""
import logging
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from . import alerts as alerts_mod
from . import guidance, investigation, severity, statuspage, template_ai, templates
from .opensearch import (ImpactQuery, NotLoggedInError, OpenSearchError,
                         active_result_value, devtools_text, get_backend, window_for)
from .settings import load_config

log = logging.getLogger("nexora.pipeline")

SCOPE_REGION = {"mvno-eu": "EU", "mvno-us": "NAM"}

MCC_COUNTRY = {
    "202": "Greece", "204": "Netherlands", "206": "Belgium", "208": "France", "212": "Monaco",
    "214": "Spain", "216": "Hungary", "222": "Italy", "226": "Romania", "228": "Switzerland",
    "230": "Czech Republic", "232": "Austria", "234": "United Kingdom", "235": "United Kingdom",
    "238": "Denmark", "240": "Sweden", "242": "Norway", "244": "Finland", "246": "Lithuania",
    "247": "Latvia", "248": "Estonia", "250": "Russia", "255": "Ukraine", "260": "Poland",
    "262": "Germany", "268": "Portugal", "270": "Luxembourg", "272": "Ireland", "274": "Iceland",
    "284": "Bulgaria", "286": "Turkey", "293": "Slovenia", "302": "Canada", "310": "United States",
    "311": "United States", "312": "United States", "334": "Mexico", "404": "India", "405": "India",
    "440": "Japan", "450": "South Korea", "505": "Australia", "530": "New Zealand", "604": "Morocco",
    "610": "Mali", "613": "Burkina Faso", "624": "Cameroon", "647": "Reunion", "655": "South Africa",
    "724": "Brazil",
}


def _country(breakdown: Dict[str, Any]) -> str:
    countries = breakdown.get("countries") or []
    if countries:
        return str(countries[0][0])
    mccs = breakdown.get("mccs") or []
    return MCC_COUNTRY.get(str(mccs[0][0])[:3], "") if mccs else ""


def run_analysis(
    tiny_id: Optional[str] = None,
    alert: Optional[dict] = None,
    mode: str = "browser",
    use_live_jsm: bool = True,
    use_ai: bool = True,
    jsm_ticket: Optional[str] = None,
    wait_for_login_seconds: int = 0,
    manual_iccids: Optional[int] = None,
    duration_minutes: Optional[int] = None,
    manual_alert: Optional[Dict[str, Any]] = None,
    country: Optional[str] = None,
) -> Dict[str, Any]:
    """
    mode: "browser" (live OpenSearch via Chrome) or "manual"
    (engineer types the impacted device count and duration; no OpenSearch query is run).
    manual_alert: {"vplmn", "error_type", "start_time_utc" ("YYYY-MM-DD HH:MM"), "scope"} used when
    the JSM alert cannot be fetched.
    """
    steps = []
    result: Dict[str, Any] = {"ok": False, "steps": steps, "mode": mode}

    def step(name: str, status: str, detail: str) -> None:
        steps.append({"step": name, "status": status, "detail": detail})

    # 1. Fetch ----------------------------------------------------------------
    if alert is None and manual_alert and manual_alert.get("vplmn"):
        alert = build_manual_alert(manual_alert, tiny_id)
        step("fetch", "warn", "Alert details entered manually (JSM not used).")
    elif alert is None:
        if not tiny_id:
            result["error"] = "Provide a tinyId."
            return result
        got = alerts_mod.get_alert(tiny_id, use_live=use_live_jsm)
        alert = got["alert"]
        if not alert:
            step("fetch", "fail", got["note"])
            result["error"] = got["note"]
            return result
        step("fetch", "ok" if got["source"] == "jsm" else "warn",
             f"Alert {tiny_id} loaded from {'JSM API' if got['source'] == 'jsm' else 'local cache'}."
             + (f" {got['note']}" if got["note"] else ""))
    else:
        step("fetch", "ok", "Alert supplied by caller.")

    # 2-3. Extract + validate -------------------------------------------------
    facts = alerts_mod.extract_alert_facts(alert)
    result["alert"] = asdict(facts)
    val = alerts_mod.validate_alert_facts(facts)
    if mode == "manual":  # no OpenSearch query, so a missing index mapping is not a blocker
        for c in val.checks:
            if c["id"] == "profile" and c["status"] == "fail":
                c["status"] = "warn"
        val.ok = all(c["status"] != "fail" for c in val.checks)
    result["validation"] = val.checks
    if not val.ok:
        step("validate", "fail", "; ".join(c["detail"] for c in val.checks if c["status"] == "fail"))
        result["error"] = "Alert failed validation, so no impact query was run."
        return result
    step("validate", "ok", f"{facts.vplmn} | {facts.error_type} | start {facts.created_readable}")

    # 4. OpenSearch impact ----------------------------------------------------
    start_dt = datetime.strptime(facts.start_time_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    w_start, w_end = window_for(start_dt)
    if mode == "manual":
        if manual_iccids is None or int(manual_iccids) < 0:
            step("impact", "fail", "Enter the impacted device (ICCID) count.")
            result["error"] = "Impacted device count is required in manual mode."
            return result
        impact = {"impacted_iccids": int(manual_iccids), "count_method": "manual entry",
                  "matching_events": None, "breakdown": {}}
        if duration_minutes is not None:
            impact["duration_minutes"] = int(duration_minutes)
        result["impact"] = impact
        if val.profile:
            q = ImpactQuery(target_type=facts.target_type, target_name=facts.vplmn,
                            error_values=val.profile["error_values"], indices=val.profile["indices"],
                            start=w_start, end=w_end)
            result["query"] = {"window_utc": [w_start.strftime("%Y-%m-%d %H:%M"), w_end.strftime("%Y-%m-%d %H:%M")],
                               "indices": q.indices, "error_values": q.error_values, "devtools": devtools_text(q)}
        step("impact", "ok", f"{impact['impacted_iccids']} impacted devices entered manually"
             + (f", duration {_fmt_duration(int(duration_minutes))}." if duration_minutes is not None else "."))
        return _finish(result, step, facts, impact, jsm_ticket, use_ai, country)

    q = ImpactQuery(
        target_type=facts.target_type, target_name=facts.vplmn,
        error_values=val.profile["error_values"], indices=val.profile["indices"],
        start=w_start, end=w_end,
    )
    queries = [q]
    if load_config()["time_window"].get("compare_previous_day"):
        queries.append(ImpactQuery(**{**q.__dict__, "start": w_start - timedelta(days=1),
                                      "end": w_end - timedelta(days=1)}))
    result["query"] = {
        "window_utc": [w_start.strftime("%Y-%m-%d %H:%M"), w_end.strftime("%Y-%m-%d %H:%M")],
        "indices": q.indices,
        "error_values": q.error_values,
        "devtools": devtools_text(q),
    }
    backend = get_backend(mode, wait_for_login_seconds=wait_for_login_seconds)
    try:
        impacts = backend.impact_many(queries)
    except NotLoggedInError as e:
        step("opensearch", "fail", str(e))
        result["error"] = str(e)
        result["needs_login"] = True
        return result
    except OpenSearchError as e:
        step("opensearch", "fail", str(e))
        result["error"] = str(e)
        return result
    impact = impacts[0]
    if len(impacts) > 1:
        impact["previous_day_iccids"] = impacts[1]["impacted_iccids"]
    if duration_minutes is not None:
        impact["duration_minutes"] = int(duration_minutes)
    result["impact"] = impact
    step("opensearch", "ok",
         f"{impact['impacted_iccids']} impacted ICCIDs ({impact['count_method']}) from "
         f"{impact['matching_events']} events via {backend.name}.")
    _active_devices(result, step, backend, facts, start_dt)
    return _finish(result, step, facts, impact, jsm_ticket, use_ai, country)


def _active_devices(result, step, backend, facts, start_dt: datetime) -> None:
    """Run the impacted-device count inside run_analysis. Failures only add a warning."""
    try:
        active, msg = compute_active_devices(backend, facts, start_dt)
    except OpenSearchError as e:
        step("active_devices", "warn", f"Active-device count failed: {str(e)[:200]}")
        return
    result["active_devices"] = active
    step("active_devices", "ok", msg)


def impacted_devices_for_alert(alert: dict, mode: str = "browser") -> Dict[str, Any]:
    """Impacted-device count for a raw JSM alert (used by the GNOC Assistant chat and its JSM ticket).
    Returns {"ok": True, "active_devices": {...}, "summary": str, "markdown": str}
    or {"ok": False, "error": str}."""
    facts = alerts_mod.extract_alert_facts(alert)
    if not facts.vplmn or not facts.start_time_utc:
        return {"ok": False, "error": "the alert has no VPLMN or start time"}
    start_dt = datetime.strptime(facts.start_time_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    try:
        active, msg = compute_active_devices(get_backend(mode), facts, start_dt, alert_end_utc(alert))
    except OpenSearchError as e:
        return {"ok": False, "error": str(e)}
    active["severity"] = severity.classify(active["impacted_devices"])
    return {"ok": True, "active_devices": active, "summary": msg,
            "keynotes_text": active.get("keynotes_text", ""),
            "markdown": active_devices_markdown(active)}


def alert_end_utc(alert: dict) -> Optional[datetime]:
    """When a closed JSM alert ended (its last update), or None while it is still open."""
    if str(alert.get("status", "")).lower() != "closed" or not alert.get("updatedAt"):
        return None
    try:
        return datetime.fromtimestamp(int(alert["updatedAt"]) / 1000, tz=timezone.utc)
    except (TypeError, ValueError):
        return None


def compute_active_devices(backend, facts, start_dt: datetime, end_dt: Optional[datetime] = None):
    """Impacted devices from the Lost-Service investigation (investigation.py): find the spike,
    decide the fault side (VPLMN / roaming partner / customer / core), then count ACTIVE devices
    with the error for that culprit over the spike period minus the same period yesterday.
    A single-VPLMN verdict counts that VPLMN; with no clear culprit, the alert's own VPLMN.
    Returns (active_devices dict, one-line summary). Raises OpenSearchError on failure."""
    alert = start_dt.replace(tzinfo=None)
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    result_value = active_result_value(facts.error_type)
    try:
        inv = backend.run(lambda send: investigation.investigate(send, result_value, alert, facts, end_dt, now))
    except OpenSearchError:
        raise
    except Exception as e:  # noqa: BLE001 - report as an OpenSearch step failure, not a crash
        log.exception("investigation failed")
        raise OpenSearchError(f"Investigation failed: {type(e).__name__}: {e}") from e
    dev, sp, v = inv["devices"], inv["spike"], inv["verdict"]
    v["label"] = investigation.SIDE_LABEL[v["side"]]
    active: Dict[str, Any] = {"impacted_devices": dev["final"], "result_value": result_value, "investigation": inv}
    try:
        active["keynotes_text"] = investigation.keynotes_text(inv, facts)
    except Exception as e:  # noqa: BLE001 - formatting must never lose the impacted count
        active["investigation_error"] = f"could not format the key notes: {e}"
    msg = (f"{dev['final']} impacted ACTIVE devices ({result_value}, {dev['filter']}, "
           f"{sp['start'].strftime('%Y-%m-%d %H:%M')}–{sp['end'].strftime('%H:%M')} UTC): {dev['raw']} - "
           f"{dev['normal']} in the same period yesterday. Fault side: {investigation.SIDE_LABEL[v['side']]}"
           + (f" ({v['name']})" if v["name"] else "") + ".")
    active["summary"] = msg
    return active, msg


def active_devices_markdown(ad: Dict[str, Any]) -> str:
    """The impacted-device section, shared by the incident report, the chat and the JSM ticket."""
    inv = ad["investigation"]
    dev, sp = inv["devices"], inv["spike"]
    lines = [f"## Impacted devices for the ticket: **{ad['impacted_devices']}**",
             f"ACTIVE + {ad['result_value']} + {dev['filter']}, {sp['start'].strftime('%Y-%m-%d %H:%M')} – "
             f"{sp['end'].strftime('%H:%M')} UTC: {dev['raw']} devices − {dev['normal']} in the same period "
             f"yesterday = {ad['impacted_devices']}."]
    if ad.get("severity"):
        lines += ["", f"Severity from impacted devices: {ad['severity']['display']}"]
    lines += ["", investigation.investigation_markdown(inv)]
    if ad.get("keynotes_text"):
        lines += ["", "## Key notes", "", ad["keynotes_text"]]
    if ad.get("investigation_error"):
        lines += ["", f"_({ad['investigation_error'][:200]})_"]
    return "\n".join(lines)


def _fmt_duration(minutes: int) -> str:
    h, m = divmod(int(minutes), 60)
    return f"{h} h {m} min" if h else f"{m} min"


def build_manual_alert(m: Dict[str, Any], tiny_id: Optional[str]) -> dict:
    start = (m.get("start_time_utc") or "").strip().replace("T", " ")
    try:
        dt = datetime.strptime(start[:16], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
    except ValueError:
        dt = datetime.now(timezone.utc)
    scope = (m.get("scope") or "MVNO-EU").strip()
    error = (m.get("error_type") or "Lost-Service").strip()
    return {
        "tinyId": tiny_id or "manual",
        "id": "manual",
        "status": "open",
        "source": "manual",
        "createdAt": int(dt.timestamp() * 1000),
        "message": f"VPLMN DOWN - {m['vplmn'].strip()} [{scope} - {error}]",
    }


def _finish(result, step, facts, impact, jsm_ticket, use_ai, country) -> Dict[str, Any]:

    # 5. Severity -------------------------------------------------------------
    sev = severity.classify(impact["impacted_iccids"])
    result["severity"] = sev
    result["thresholds"] = severity.thresholds_table()
    step("severity", "ok", f"{sev['display']} ({sev['rule']}).")

    # Cross-check the severity with the impacted active devices (alert window vs. a day earlier).
    active = result.get("active_devices")
    if active is not None:
        check = severity.classify(active["impacted_devices"])
        active["severity"] = check
        same = check["severity"] == sev["severity"]
        step("severity_check", "ok" if same else "warn",
             f"{active['impacted_devices']} impacted active devices give {check['display']}: "
             + ("matches." if same else f"differs from {sev['display']}. Review before publishing."))

    # What the knowledge base and ticket search look for: the alert as it reads in JSM.
    kb_query = " ".join(x for x in [facts.message, facts.kind, facts.vplmn, facts.error_type, facts.scope] if x)

    # 6. Template -------------------------------------------------------------
    tfacts = {
        "kind": facts.kind,
        "vplmn": facts.vplmn,
        "error_type": facts.error_type,
        "scope": facts.scope,
        "country": (country or "").strip() or _country(impact.get("breakdown", {})),
        "region": SCOPE_REGION.get(facts.scope.lower(), ""),
        "alert_start_utc": facts.created_readable,
        "severity": sev["display"],
        "jsm_ticket": jsm_ticket or "",
        "impact_duration": _fmt_duration(impact["duration_minutes"]) if "duration_minutes" in impact else "",
    }
    inv_sp = (result.get("active_devices") or {}).get("investigation")
    inv_sev = (result.get("active_devices") or {}).get("severity")
    if inv_sp and inv_sev:
        # Status page chosen on the investigation (fault side, product families, devices); see statuspage.py
        try:
            rec = statuspage.suggest(facts, inv_sp, inv_sev, [], jsm_ticket=jsm_ticket or "", use_ai=use_ai,
                                     rank_query=guidance.similarity_query(facts, inv_sp))
        except Exception as e:  # noqa: BLE001
            rec = None
            step("template", "warn", f"Status page suggestion failed ({str(e)[:160]}).")
        result["recommendation"] = rec
        if rec:
            step("template", "warn" if rec.get("note") else "ok",
                 f"{rec['template_id']} ({rec['family']}, {rec['severity']}) picked by {rec['picked_by']}"
                 + (f"; also {', '.join(a['template_id'] for a in rec['also'])}" if rec.get("also") else "") + ".")
        elif not inv_sev.get("impacted"):
            step("template", "warn", "No impacted devices, so no customer notification is recommended.")
    elif not sev["impacted"]:
        step("template", "warn", "No impacted ICCIDs, so no customer notification is recommended.")
        result["recommendation"] = None
    else:
        cands = templates.candidates(sev["severity"])
        if cands:
            # Order the severity-matched templates by closeness to the alert. Severity itself
            # still comes only from the ICCID count.
            try:
                from similarity_search import knowledge_base
                cands = knowledge_base.rank_candidates(cands, kb_query, sev["severity"])
            except Exception as e:  # noqa: BLE001 - KB problems must not block the draft
                log.warning("Template ranking failed: %s", e)
                step("template_rank", "warn", f"Knowledge base ranking unavailable ({str(e)[:160]}); "
                                              "templates kept in file order.")
        if not cands:
            step("template", "fail", "No status templates found. Put the template file where "
                                     "nexora_config.json -> templates.search_paths points.")
            result["recommendation"] = None
        else:
            rec = template_ai.recommend_template(cands, tfacts, use_ai=use_ai)
            result["recommendation"] = rec
            step("template", "warn" if rec.get("note") else "ok",
                 f"{rec['template_id']} ({rec['family']}) picked by {rec['picked_by']}."
                 + (f" {rec['note']}" if rec.get("note") else ""))
    result["template_source"] = templates.template_source()

    # Similar past GNOC tickets: alert + investigation findings (see guidance.py) ---------------
    inv = (result.get("active_devices") or {}).get("investigation")
    result["similarity_query"] = guidance.similarity_query(facts, inv)
    try:
        from similarity_search.routes import get_rag_engine
        result["similar_tickets"] = get_rag_engine().search_similar_tickets_advanced(
            result["similarity_query"], top_k=5, search_type="fusion", max_days_back=400)["results"]
        sim = result["similar_tickets"]
        step("similar_tickets", "ok" if sim else "warn",
             f"{len(sim)} similar GNOC tickets, closest {sim[0]['issue_key']}." if sim
             else "No similar GNOC tickets in the past year.")
    except Exception as e:  # noqa: BLE001
        log.warning("Similar-ticket search failed: %s", e)
        result["similar_tickets"] = []
        step("similar_tickets", "warn", f"Similar-ticket search unavailable ({str(e)[:160]}).")

    # Next steps: the Alert_Action_Mapping playbook for the pattern the investigation found,
    # its escalation rules evaluated on the measured errors / duration, plus past tickets --------
    try:
        from similarity_search import knowledge_base
        result["next_steps"] = knowledge_base.search_actions(guidance.action_query(facts, inv), top_k=3)
        if result["next_steps"]:
            hit = result["next_steps"][0]
            step("next_steps", "ok", f"Matched {hit['pattern_id']} {hit['category']}")
        else:
            step("next_steps", "warn", "No alert pattern in the action mapping matched this alert.")
    except Exception as e:  # noqa: BLE001
        log.warning("Next-step lookup failed: %s", e)
        result["next_steps"] = []
        step("next_steps", "warn", f"Knowledge base unavailable ({str(e)[:160]}).")
    sim_fmt = [{"issue_key": t.get("issue_key"), "summary": t.get("summary", ""),
                "resolution_snippet": (t.get("last_comment") or t.get("description") or "")[:420],
                "snippet_source": "last comment" if t.get("last_comment") else "description"}
               for t in result["similar_tickets"]]
    sev_check = ((result.get("active_devices") or {}).get("severity") or {}).get("display", "")
    sugg = guidance.suggest(facts, inv, result["next_steps"], sim_fmt, sev_check, use_ai=use_ai)
    result["suggested_steps"] = sugg["steps"]
    result["suggested_by"] = sugg["by"]
    result["suggested_summary"] = sugg.get("summary", "")
    step("suggested_steps", "ok" if sugg["by"] != "rules" or not use_ai else "warn",
         f"Next steps written by {sugg['by']}." + (f" {sugg['note']}" if sugg.get("note") else ""))

    # 7. Approval gate --------------------------------------------------------
    step("approval", "pending", "Draft only. A GNOC engineer must review and publish it on Statuspage.")
    result["ok"] = True
    return result


NEXT_STEP_FIELDS = [("Verify & diagnose", "verify_diagnose"), ("Assess impact", "assess_impact"),
                    ("Internal escalation", "internal_escalation"),
                    ("External escalation", "external_escalation"), ("Closure", "closure_criteria")]


def to_markdown(r: Dict[str, Any]) -> str:
    lines = ["# NEXORA incident analysis", ""]
    a = r.get("alert") or {}
    if a:
        lines += [f"**Alert** {a.get('tiny_id')}: {a.get('message', '')[:160]}",
                  f"**VPLMN** {a.get('vplmn') or '-'} | **Error** {a.get('error_type') or '-'} | "
                  f"**Start** {a.get('created_readable') or '-'}", ""]
    lines.append("## Steps")
    icon = {"ok": "OK", "warn": "WARN", "fail": "FAIL", "pending": "PENDING"}
    for s in r["steps"]:
        lines.append(f"- [{icon.get(s['status'], s['status'])}] {s['step']}: {s['detail']}")
    if r.get("impact"):
        im = r["impact"]
        lines += ["", "## Impact",
                  f"- Impacted ICCIDs: **{im['impacted_iccids']}** ({im['count_method']})",
                  ]
        if im.get("matching_events") is not None:
            lines.append(f"- Matching events: {im['matching_events']}")
        if "duration_minutes" in im:
            lines.append(f"- Duration: {_fmt_duration(im['duration_minutes'])}")
        if "previous_day_iccids" in im:
            lines.append(f"- Same window previous day: {im['previous_day_iccids']} ICCIDs")
        for k, v in im.get("breakdown", {}).items():
            if v:
                lines.append(f"- Top {k.replace('_', ' ')}: " + ", ".join(f"{n} ({c})" for n, c in v[:5]))
    ad = r.get("active_devices")
    if ad:
        lines += ["", active_devices_markdown({k: v for k, v in ad.items() if k != "severity"})]
    if r.get("severity"):
        lines += ["", f"## Severity: **{r['severity']['display']}**"]
        if ad and ad.get("severity"):
            lines.append(f"Active-device check: {ad['severity']['display']}")
    rec = r.get("recommendation")
    if rec:
        lines += ["", f"## Recommended template {rec['template_id']} ({rec['family']})",
                  f"_{rec['reason']}_", "", f"**{rec['title']}**", "", rec["body"]]
        if rec.get("unfilled_placeholders"):
            lines += ["", "Fill before publishing: " + ", ".join(rec["unfilled_placeholders"])]
    if r.get("suggested_steps"):
        lines += ["", guidance.next_steps_markdown(r["suggested_steps"], r.get("suggested_by", ""),
                                                   r.get("suggested_summary", ""))
                  .replace("**Nexora — suggested next steps:**", "## Nexora — suggested next steps")]
    ns = r.get("next_steps") or []
    if ns:
        top = ns[0]
        lines += ["", f"## Next steps ({top.get('pattern_id')} · {top.get('category')})",
                  f"_Matched pattern: {top.get('pattern', '')[:160]}_"]
        for label, k in NEXT_STEP_FIELDS:
            if top.get(k):
                lines += ["", f"**{label}**", top[k]]
        if len(ns) > 1:
            lines += ["", "Other close patterns: "
                      + ", ".join(f"{h.get('pattern_id')} ({h.get('category')})" for h in ns[1:])]
    sim = r.get("similar_tickets") or []
    if sim:
        lines += ["", "## Similar past GNOC tickets"]
        for t in sim:
            key = f"[{t['issue_key']}]({t['url']})" if t.get("url") else t.get("issue_key", "")
            lines.append(f"- {key} ({t.get('status', '')}, {t.get('days_ago', '?')} days ago): {t.get('summary', '')[:140]}")
            if t.get("last_comment"):
                lines.append(f"  - Last comment: {t['last_comment'][:300]}")
    if r.get("error"):
        lines += ["", f"**Stopped:** {r['error']}"]
    return "\n".join(lines)
