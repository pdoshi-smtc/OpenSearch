"""
NEXORA end-to-end flow:

  1. Fetch the JSM alert (API key)            -> alerts.get_alert
  2. Extract start time / VPLMN / error type  -> alerts.extract_alert_facts
  3. Validate                                  -> alerts.validate_alert_facts
  4. Count impacted ICCIDs in OpenSearch       -> opensearch backend (Chrome Dev Tools proxy or snapshot)
  5. Map count to severity                     -> severity.classify
  6. Recommend + fill status template          -> template_ai.recommend_template
  7. Human approval: NEXORA never publishes; the engineer reviews and posts.
"""
import logging
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from . import alerts as alerts_mod
from . import severity, template_ai, templates
from .opensearch import (ImpactQuery, NotLoggedInError, OpenSearchError, devtools_text, get_backend,
                         window_for)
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
    mode: "browser" (live OpenSearch via Chrome), "snapshot" (data/data.json) or "manual"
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
    return _finish(result, step, facts, impact, jsm_ticket, use_ai, country)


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
    if not sev["impacted"]:
        step("template", "warn", "No impacted ICCIDs, so no customer notification is recommended.")
        result["recommendation"] = None
    else:
        cands = templates.candidates(sev["severity"])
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

    # 7. Approval gate --------------------------------------------------------
    step("approval", "pending", "Draft only. A GNOC engineer must review and publish it on Statuspage.")
    result["ok"] = True
    return result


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
    if r.get("severity"):
        lines += ["", f"## Severity: **{r['severity']['display']}**"]
    rec = r.get("recommendation")
    if rec:
        lines += ["", f"## Recommended template {rec['template_id']} ({rec['family']})",
                  f"_{rec['reason']}_", "", f"**{rec['title']}**", "", rec["body"]]
        if rec.get("unfilled_placeholders"):
            lines += ["", "Fill before publishing: " + ", ".join(rec["unfilled_placeholders"])]
    if r.get("error"):
        lines += ["", f"**Stopped:** {r['error']}"]
    return "\n".join(lines)
