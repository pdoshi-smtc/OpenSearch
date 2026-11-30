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
from . import severity, template_ai, templates
from .opensearch import (ActiveDeviceQuery, FaultSideQuery,ImpactQuery, NotLoggedInError, OpenSearchError,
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
            "keynotes_text": active.get("keynotes_text", ""), "keynotes_error": active.get("keynotes_error", ""),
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
    """GNOC impacted-device count: ACTIVE SIMs with the alert's error on the VPLMN, from
    minutes_before_alert before to minutes_after_alert after the alert start, compared with the
    same window one day earlier. Then the keynotes query over the incident window (alert start -
    minutes_before_alert until the alert end, or now while open; at most keynotes_max_hours).
    Returns (active_devices dict, one-line summary)."""
    cfg = load_config()["active_device_count"]
    alert = start_dt.replace(tzinfo=None)
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    aq = ActiveDeviceQuery(
        target_type=facts.target_type, target_name=facts.vplmn,
        result_value=active_result_value(facts.error_type),
        start=alert - timedelta(minutes=int(cfg.get("minutes_before_alert", 10))),
        end=min(alert + timedelta(minutes=int(cfg.get("minutes_after_alert", 10))), now),
    )
    baseline = (ActiveDeviceQuery(**{**aq.__dict__, "start": aq.start - timedelta(days=1),
                                     "end": aq.end - timedelta(days=1)})
                if cfg.get("compare_previous_day", True) else None)
    kn_end = end_dt.astimezone(timezone.utc).replace(tzinfo=None, microsecond=0) if end_dt else now
    kn_end = max(min(kn_end, now, aq.start + timedelta(hours=float(cfg.get("keynotes_max_hours", 24)))), aq.end)
    kq = ActiveDeviceQuery(**{**aq.__dict__, "end": kn_end})
    prof = alerts_mod.resolve_profile(facts.scope, facts.error_type) if facts.scope else None
    fq = FaultSideQuery(indices=(prof or {}).get("indices") or cfg["indices"],
                        result_value=aq.result_value, start=aq.start, end=aq.end)
    active = backend.active_devices(aq, baseline, kq, fq)
    if active.get("fault_raw"):
        try:
            active["fault_side"] = analyse_fault_side(active["fault_raw"]["now"], active["fault_raw"]["before"], facts)
        except Exception as e:  # noqa: BLE001
            active["fault_error"] = f"could not analyse the fault side: {e}"
    if active.get("keynotes"):
        active["keynotes"]["ongoing"] = end_dt is None
        try:
            active["keynotes_text"] = keynotes_text(active["keynotes"], facts, active.get("fault_side"))
        except Exception as e:  # noqa: BLE001 - formatting must never lose the impacted count
            active["keynotes_error"] = f"could not format the key notes: {e}"
    aw = active["alert_window"]
    msg = (f"{active['impacted_devices']} impacted ACTIVE devices with {aq.result_value} on {facts.vplmn}: "
           f"{aw['total_devices']} in {aw['window_utc'][0]}–{aw['window_utc'][1][11:]} UTC")
    if "previous_day_window" in active:
        pw = active["previous_day_window"]
        msg += (f", {pw['total_devices']} in the same window a day earlier "
                f"(|{aw['total_devices']} - {pw['total_devices']}| = {active['impacted_devices']}).")
    return active, msg


_TYPE_SHORT = {"ESSENTIALS": "ES", "ADVANCED": "ADV"}


def _approx(n: int) -> str:
    return f"{round(n / 1000, 1):g}k" if n >= 1000 else str(n)


def _names(rows, limit: int = 6) -> str:
    names = [str(k) for k, _ in rows]
    return ", ".join(names[:limit]) + (f" (+{len(names) - limit} more)" if len(names) > limit else "")


def _parse_ts(s: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(s[:19])
    except (TypeError, ValueError):
        return None


def analyse_fault_side(now: Dict[str, Any], before: Dict[str, Any], facts) -> Dict[str, Any]:
    """Is the Lost-Service increase on the VPLMN side or the roaming partner side?
    now / before: parse_fault() results for the alert window and the same window a day earlier.
    Counts are Lost-Service events on ACTIVE SIMs for the top VPLMNs, split by roaming partner."""
    f = load_config().get("fault_side", {})
    min_inc, ratio, conc = int(f.get("min_increase", 50)), float(f.get("min_ratio", 2.0)), float(f.get("concentration", 0.8))

    def is_up(n: int, b: int) -> bool:
        return n - b >= min_inc and n >= ratio * b

    pairs: Dict[tuple, List[int]] = {}
    vrows = []
    for v, d in now["vplmns"].items():
        b = before["vplmns"].get(v, {"count": 0, "partners": {}})
        main = max(d["partners"].items(), key=lambda x: x[1])[0] if d["partners"] else ""
        vrows.append({"vplmn": v, "now": d["count"], "before": b["count"], "change": d["count"] - b["count"],
                      "increased": is_up(d["count"], b["count"]), "main_partner": main})
        for p in set(d["partners"]) | set(b["partners"]):
            pairs[(v, p)] = [d["partners"].get(p, 0), b["partners"].get(p, 0)]

    inc_v: Dict[str, int] = {}
    inc_p: Dict[str, int] = {}
    p_now: Dict[str, int] = {}
    p_before: Dict[str, int] = {}
    for (v, p), (n, b) in pairs.items():
        up = max(0, n - b)
        inc_v[v] = inc_v.get(v, 0) + up
        inc_p[p] = inc_p.get(p, 0) + up
        p_now[p] = p_now.get(p, 0) + n
        p_before[p] = p_before.get(p, 0) + b
    prows = sorted(({"partner": p, "now": p_now[p], "before": p_before[p], "change": p_now[p] - p_before[p],
                     "increased": is_up(p_now[p], p_before[p])} for p in p_now), key=lambda r: -r["change"])
    total_up = sum(inc_v.values())
    up_vplmns = [r["vplmn"] for r in vrows if r["increased"]]
    up_partners = [r["partner"] for r in prows if r["increased"]]
    top_v = max(inc_v, key=inc_v.get) if inc_v else ""
    top_p = max(inc_p, key=inc_p.get) if inc_p else ""
    v_share = inc_v.get(top_v, 0) / total_up if total_up else 0.0
    p_share = inc_p.get(top_p, 0) / total_up if total_up else 0.0
    pct = lambda x: f"{round(x * 100)}%"

    side, name, reason = "inconclusive", "", ""
    if total_up < min_inc or not (up_vplmns or up_partners):
        side, reason = "none", (f"No significant Lost-Service increase on the top {len(vrows)} VPLMNs versus yesterday "
                                f"(needs +{min_inc} events and {ratio:g}x).")
    elif p_share >= conc and v_share >= conc:
        # One VPLMN through one partner: look at their other traffic.
        n, b = pairs.get((top_v, top_p), [0, 0])
        v_other = (now["vplmns"][top_v]["count"] - n, before["vplmns"].get(top_v, {}).get("count", 0) - b)
        p_other = (now["partners"].get(top_p, 0) - n, before["partners"].get(top_p, 0) - b)
        v_ok = v_other[0] > 0 and not is_up(*v_other)
        p_ok = p_other[0] > 0 and not is_up(*p_other)
        base = f"The increase is {top_v} via {top_p} ({pct(v_share)} of it). "
        if p_ok and not v_ok:
            side, name = "vplmn", top_v
            reason = base + f"{top_p} is normal on its other VPLMNs ({p_other[0]} events now, {p_other[1]} yesterday)."
        elif v_ok and not p_ok:
            side, name = "roaming_partner", top_p
            reason = base + f"{top_v} is normal through its other partners ({v_other[0]} events now, {v_other[1]} yesterday)."
        elif v_ok and p_ok:
            side, name = "vplmn_partner_link", f"{top_v} ↔ {top_p}"
            reason = base + f"Both {top_v} via other partners and {top_p} on other VPLMNs are normal: likely the link between them."
        else:
            name = f"{top_v} / {top_p}"
            reason = base + f"{top_v} has no other partner traffic and {top_p} no other VPLMN traffic to compare with."
    elif p_share >= conc and len(up_vplmns) >= 2:
        side, name = "roaming_partner", top_p
        reason = (f"Lost-Service increased on {len(up_vplmns)} VPLMNs ({', '.join(up_vplmns[:5])}); "
                  f"{pct(p_share)} of the increase is via {top_p}.")
    elif v_share >= conc and len(up_partners) >= 2:
        side, name = "vplmn", top_v
        reason = (f"Lost-Service increased on {top_v} through {len(up_partners)} roaming partners "
                  f"({', '.join(up_partners[:5])}); {top_v} is {pct(v_share)} of the increase.")
    elif len(up_vplmns) >= 2 and len(up_partners) >= 2:
        side, name = "platform", "multiple VPLMNs and partners"
        reason = (f"Increase spread over {len(up_vplmns)} VPLMNs and {len(up_partners)} partners "
                  f"(largest: {top_v} {pct(v_share)}, {top_p} {pct(p_share)}): check our core / RADIUS / HLR side.")
    else:
        name = f"{top_v} / {top_p}"
        reason = f"No clear concentration (largest VPLMN {top_v} {pct(v_share)}, largest partner {top_p} {pct(p_share)})."

    # Onset: first minute in the alert window clearly above yesterday's average per minute.
    buckets = now.get("timeline", [])
    avg_before = before.get("total_events", 0) / max(len(before.get("timeline", [])) or len(buckets), 1)
    per_min = min_inc / max(len(buckets), 1)
    onset = next((t for t, n in buckets if n >= ratio * max(avg_before, 1) and n - avg_before >= per_min), "")

    label = {"vplmn": "VPLMN side", "roaming_partner": "Roaming partner side", "vplmn_partner_link":
             "VPLMN ↔ roaming partner link", "platform": "Our side (core / RADIUS / HLR)",
             "none": "No significant increase", "inconclusive": "Inconclusive"}[side]
    alert_says = ("roaming_partner" if facts.target_type == "roaming_partner" else "vplmn") if facts.vplmn else ""
    mismatch = ""
    if side in ("vplmn", "roaming_partner") and alert_says and (
            side != alert_says or name.strip().lower() != facts.vplmn.strip().lower()):
        mismatch = (f"The alert names {facts.vplmn} ({alert_says.replace('_', ' ')}), but the counts point to "
                    f"{name} ({label.lower()}).")
    return {"side": side, "label": label, "name": name, "reason": reason, "onset_utc": onset,
            "mismatch": mismatch, "total_increase": total_up, "vplmns": vrows, "partners": prows[:10],
            "window_utc": now["window_utc"], "baseline_utc": before["window_utc"],
            "devtools": now["devtools"], "thresholds": {"min_increase": min_inc, "min_ratio": ratio,
                                                        "concentration": conc}}


def fault_side_markdown(fs: Dict[str, Any]) -> str:
    lines = [f"## Fault side: **{fs['label']}**" + (f" — {fs['name']}" if fs["name"] else ""),
             fs["reason"]]
    if fs.get("onset_utc"):
        lines.append(f"Onset: {fs['onset_utc'][11:16]} UTC")
    if fs.get("mismatch"):
        lines.append(f"⚠ {fs['mismatch']}")
    lines += ["", f"Lost-Service events on ACTIVE SIMs, {fs['window_utc'][0]} – {fs['window_utc'][1][11:]} UTC "
                  "vs the same window yesterday.", "",
              "| VPLMN (top 10) | Now | Yesterday | Change | Main partner |", "|---|---|---|---|---|"]
    lines += [f"| {r['vplmn']}{' ▲' if r['increased'] else ''} | {r['now']} | {r['before']} | {r['change']:+d} | "
              f"{r['main_partner'] or '(none)'} |" for r in fs["vplmns"]]
    lines += ["", "| Roaming partner (on these VPLMNs) | Now | Yesterday | Change |", "|---|---|---|---|"]
    lines += [f"| {r['partner'] or '(none)'}{' ▲' if r['increased'] else ''} | {r['now']} | {r['before']} | {r['change']:+d} |"
              for r in fs["partners"]]
    return "\n".join(lines)


def keynotes_text(kn: Dict[str, Any], facts, fault: Optional[Dict[str, Any]] = None) -> str:
    """The ticket key notes in the GNOC format (plain text, one 'Label: value' per line)."""
    import re
    vsum = sum(n for _, n in kn["vplmns"]) or 1
    vplmn = ", ".join(f"{k} ({'<1' if 0 < n * 100 / vsum < 1 else round(n * 100 / vsum)}%)"
                      for k, n in kn["vplmns"][:8]) or facts.vplmn
    families: Dict[str, int] = {}
    # Device Count: ACTIVE + error only (no VPLMN / partner filter), split by device family
    for t, n in kn.get("device_count_by_type", kn["service_types"]):
        m = re.match(r"[A-Za-z]+", t)
        fam = (m.group(0) if m else t).upper()
        families[fam] = families.get(fam, 0) + n
    fam_txt = ", ".join(f"approx. {f}-{n}" for f, n in sorted(families.items(), key=lambda x: -x[1]))
    total = kn.get("device_count", kn["total_unique_iccids"])

    first, last = _parse_ts(kn.get("first_event_utc", "")), _parse_ts(kn.get("last_event_utc", ""))
    first, last = (d.replace(second=0) if d else None for d in (first, last))  # match the shown HH:MM
    fmt = lambda d: d.strftime("%Y-%m-%d %H:%M") + " UTC"
    start_txt = fmt(first) if first else "n/a"
    end_txt = (fmt(last) if last else "n/a") + (" (ongoing, last failure seen)" if kn.get("ongoing") else "")
    duration = "n/a"
    if first and last:
        h, m = divmod(int((last - first).total_seconds() // 60), 60)
        duration = (f"{h} hour{'s' if h != 1 else ''} " if h else "") + f"{m} minute{'s' if m != 1 else ''}"

    sample = ""
    if kn["sample_iccids"]:
        s = kn["sample_iccids"][0]
        st = s.get("service_type", "")
        m = re.match(r"([A-Za-z]+)(.*)", st)
        short = (_TYPE_SHORT.get(m.group(1).upper(), m.group(1)) + m.group(2)) if m else st
        sample = s["iccid"] + (f" ({short})" if short else "")

    lines = [
        f"Customer: {_names(kn['customers'], 5)}",
        f"Error Type: {(kn.get('result_value') or facts.error_type or '').replace('-', ' ')}",
        f"Traffic Procedure: {', '.join(p.upper() for p in kn['procedures']) or 'n/a'}",
        f"Traffic type: {', '.join(kn['traffic_types']) or 'n/a'}",
        f"Roaming Partner: {_names(kn['roaming_partners'], 5) or 'n/a'}",
        f"Device Type: {', '.join(t for t, _ in kn['service_types']) or 'n/a'}",
        f"VPLMN: {vplmn}",
        f"Country: {_names(kn['countries'], 8) or 'n/a'}",
        f"Start Time: {start_txt}",
        f"End Time: {end_txt}",
        f"Duration: {duration}",
        f"Device Count: approx. {_approx(total)}" + (f" ({fam_txt})" if fam_txt else ""),
        f"Sample ICCID: {sample or 'n/a'}",
    ]
    if fault:
        lines.append(f"Fault Side: {fault['label']}" + (f" ({fault['name']})" if fault["name"] else "")
                     + (f" - {fault['reason']}" if fault["side"] != "none" else ""))
    return "\n\n".join(lines)


def active_devices_markdown(ad: Dict[str, Any]) -> str:
    """The impacted-device section, shared by the incident report and the JSM ticket text."""
    aw, pw = ad["alert_window"], ad.get("previous_day_window")
    lines = [f"## Impacted devices for the ticket: **{ad['impacted_devices']}**",
             f"ACTIVE SIMs with {ad['result_value']}; {ad['method']}.", ""]
    if ad.get("impacted_by_service_type"):
        lines += ["Impacted by service type: "
                  + ", ".join(f"{t} {n}" for t, n in ad["impacted_by_service_type"]), ""]
    lines += ["| Window (UTC) | Unique devices | Events |", "|---|---|---|",
              f"| Alert: {aw['window_utc'][0]} – {aw['window_utc'][1][11:]} | {aw['total_devices']} | "
              f"{sum(ev for _, _, ev in aw['by_service_type'])} |"]
    if pw:
        lines += [f"| Day before: {pw['window_utc'][0]} – {pw['window_utc'][1][11:]} | {pw['total_devices']} | "
                  f"{sum(ev for _, _, ev in pw['by_service_type'])} |",
                  "", f"Impacted = |{aw['total_devices']} - {pw['total_devices']}| = {ad['impacted_devices']}"
                      + (" (fewer failing than the day before)" if ad["count_difference"] < 0 else "") + "."]
    if ad.get("severity"):
        lines += ["", f"Severity from impacted devices: {ad['severity']['display']}"]
    if ad.get("fault_side"):
        lines += ["", fault_side_markdown(ad["fault_side"])]
    elif ad.get("fault_error"):
        lines += ["", f"_(Fault-side check not available: {ad['fault_error'][:200]})_"]
    if ad.get("keynotes_text"):
        kn = ad["keynotes"]
        lines += ["", f"## Key notes (incident window {kn['window_utc'][0]} – {kn['window_utc'][1]} UTC)", "",
                  ad["keynotes_text"]]
    elif ad.get("keynotes_error"):
        lines += ["", f"_(Key notes not available: {ad['keynotes_error'][:200]})_"]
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
    if not sev["impacted"]:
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

    # Next steps from Alert_Action_Mapping (verify, impact, escalation, closure) --
    try:
        from similarity_search import knowledge_base
        result["next_steps"] = knowledge_base.search_actions(kb_query, top_k=3)
        if result["next_steps"]:
            hit = result["next_steps"][0]
            step("next_steps", "ok", f"Matched {hit['pattern_id']} {hit['category']}")
        else:
            step("next_steps", "warn", "No alert pattern in the action mapping matched this alert.")
    except Exception as e:  # noqa: BLE001
        log.warning("Next-step lookup failed: %s", e)
        result["next_steps"] = []
        step("next_steps", "warn", f"Knowledge base unavailable ({str(e)[:160]}).")

    # Similar past GNOC tickets --------------------------------------------------
    try:
        from similarity_search.routes import get_rag_engine
        result["similar_tickets"] = get_rag_engine().search_similar_tickets_advanced(
            kb_query, top_k=5, search_type="fusion", max_days_back=400)["results"]
        sim = result["similar_tickets"]
        step("similar_tickets", "ok" if sim else "warn",
             f"{len(sim)} similar GNOC tickets, closest {sim[0]['issue_key']}." if sim
             else "No similar GNOC tickets in the past year.")
    except Exception as e:  # noqa: BLE001
        log.warning("Similar-ticket search failed: %s", e)
        result["similar_tickets"] = []
        step("similar_tickets", "warn", f"Similar-ticket search unavailable ({str(e)[:160]}).")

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
