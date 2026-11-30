"""
Lost-Service investigation: what a GNOC engineer does on the OpenSearch dashboard, in code.

1. Filter ACTIVE + the alert's error (Lost-Service / System failure) on every flow.
2. Query A: the top VPLMNs, roaming partners (MVNO) and customers around the alert.
3. Query B: their Lost-Service counts per 10 minutes over the last 24 h (the dashboard graphs).
4. Spike detection per line: normal level = median of the line before the alert; a spike bucket
   is well above normal. The spike nearest the alert gives start, end and duration.
5. Attribution: which VPLMN / partner / customer carries the extra errors during the spike
   -> VPLMN side, roaming partner side, customer side, or our side (core).
6. Query C/D: ACTIVE + error + the culprit filter over the spike period, and the same period
   yesterday -> device count (raw, normal, final = raw - normal) and the ticket key notes.
"""
from __future__ import annotations

import json
import logging
import re
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .opensearch import OpenSearchError, _fmt
from .settings import load_config

log = logging.getLogger("nexora.investigation")

BUCKET = timedelta(minutes=10)
DIMS = [("vplmn", "VPLMN"), ("roaming_partner", "Roaming partner"), ("customer", "Customer")]
SIDE_LABEL = {"vplmn": "VPLMN side", "roaming_partner": "Roaming partner (MVNO) side",
              "customer": "Customer side", "platform": "Our side (core / RADIUS / HLR)",
              "link": "Inconclusive", "none": "No Lost-Service spike found"}
TRAFFIC_TYPES = [("radius-", "Radius"), ("hlr-hpe-notif-diameter-", "Diameter"), ("hlr-hpe-notif-sigtran-", "Sigtran"),
                 ("ussd-", "USSD"), ("vssf-", "VSSF"), ("sms-", "SMS"), ("mss-", "MSS")]


# ─────────────────────────────────────────────────────────────────────────────
# Settings and query bodies
# ─────────────────────────────────────────────────────────────────────────────
def _settings() -> Dict[str, Any]:
    cfg = load_config()
    a = cfg["active_device_count"]
    inv = cfg.get("investigation", {})
    return {
        "indices": a["indices"],
        "ts": cfg["opensearch"]["timestamp_field"],
        "iccid": cfg["opensearch"]["iccid_field"],
        "service_type": a["service_type_field"],
        "status": (a["sim_status_field"], a["sim_status_value"]),
        "result_field": a["result_field"],
        "fields": {"vplmn": a["vplmn_field"], "roaming_partner": a["roaming_partner_field"],
                   "customer": inv.get("customer_field", "doc.customer_name.keyword")},
        "top": int(inv.get("top_entities", 10)),
        "lookback_h": float(inv.get("lookback_hours", 24)),
        "after_h": float(inv.get("timeline_after_hours", 8)),
        "near_before": timedelta(minutes=int(inv.get("spike_search_minutes_before_alert", 60))),
        "near_after": timedelta(minutes=int(inv.get("spike_search_minutes_after_alert", 30))),
        "k": float(inv.get("spike_mad_factor", 4)),
        "ratio": float(inv.get("spike_min_ratio", 2.0)),
        "min_inc": int(inv.get("spike_min_increase_per_10min", 30)),
        "conc": float(inv.get("concentration", 0.8)),
        "bigger": float(inv.get("neighbour_size_factor", 2.0)),
    }


def _filters(s, result_value: str, start: datetime, end: datetime, extra: Optional[Dict] = None) -> Dict:
    f = [{"match_phrase": {s["status"][0]: s["status"][1]}},
         {"match_phrase": {s["result_field"]: result_value}},
         {"range": {s["ts"]: {"gte": _fmt(start), "lte": _fmt(end)}}}]
    if extra:
        f.append(extra)
    return {"bool": {"filter": f}}


def candidates_body(s, result_value, start, end) -> Dict:
    """Query A: top VPLMNs / partners / customers by Lost-Service events around the alert."""
    return {"size": 0, "track_total_hits": False, "query": _filters(s, result_value, start, end),
            "aggs": {d: {"terms": {"field": s["fields"][d], "size": s["top"]}} for d, _ in DIMS}}


def timelines_body(s, result_value, start, end, cands: Dict[str, List[str]]) -> Dict:
    """Query B: 10-minute Lost-Service counts for each candidate, plus total and per flow (index)."""
    hist = {"date_histogram": {"field": s["ts"], "fixed_interval": "10m", "min_doc_count": 0,
                               "extended_bounds": {"min": _fmt(start), "max": _fmt(end)}}}
    aggs: Dict[str, Any] = {"total": hist, "flow": {"terms": {"field": "_index", "size": 300}, "aggs": {"t": hist}}}
    for d, _ in DIMS:
        if cands.get(d):
            aggs[d] = {"terms": {"field": s["fields"][d], "size": len(cands[d]), "include": cands[d]},
                       "aggs": {"t": hist}}
    return {"size": 0, "track_total_hits": False, "query": _filters(s, result_value, start, end), "aggs": aggs}


def drilldown_body(s, result_value, start, end, culprit: Optional[Dict], full: bool = True) -> Dict:
    """Query C (full) / D (counts only): affected devices for the culprit over the spike period."""
    unique = {"unique": {"cardinality": {"field": s["iccid"], "precision_threshold": 40000}}}
    aggs: Dict[str, Any] = {
        "device_count": {"cardinality": {"field": s["iccid"], "precision_threshold": 40000}},
        "service_types": {"terms": {"field": s["service_type"], "size": 100}, "aggs": unique},
    }
    if full:
        by = lambda field, size: {"terms": {"field": field, "size": size}, "aggs": unique}
        aggs.update({
            "vplmns": by(s["fields"]["vplmn"], 20),
            "roaming_partners": by(s["fields"]["roaming_partner"], 10),
            "customers": by(s["fields"]["customer"], 10),
            "countries": by("doc.country_name.keyword", 20),
            "procedures": {"terms": {"field": "doc.procedure.keyword", "size": 10}},
            "indices": {"terms": {"field": "_index", "size": 100}},
            "sample_iccids": {"terms": {"field": s["iccid"], "size": 10, "order": {"_key": "asc"}},
                              "aggs": {"service_type": {"terms": {"field": s["service_type"], "size": 1}}}},
        })
    return {"size": 0, "track_total_hits": False,
            "query": _filters(s, result_value, start, end, culprit), "aggs": aggs}


def _devtools(s, body) -> str:
    return f"GET {s['indices']}/_search\n" + json.dumps(body, indent=2)


# ─────────────────────────────────────────────────────────────────────────────
# Parsing and spike detection
# ─────────────────────────────────────────────────────────────────────────────
def _series(agg: Dict) -> List[Tuple[datetime, int]]:
    return [(datetime.fromtimestamp(b["key"] / 1000, tz=timezone.utc).replace(tzinfo=None), b["doc_count"])
            for b in agg.get("buckets", [])]


def _flow_name(index: str) -> str:
    return re.sub(r"-\d{4}[-.]\d{2}[-.]\d{2}$", "", index)


def detect(series: List[Tuple[datetime, int]], alert: datetime, s) -> Dict[str, Any]:
    """Normal level and the spike run nearest the alert for one line."""
    vals = [v for _, v in series]
    ref = [v for t, v in series if t < alert - s["near_before"]] or vals or [0]
    normal = statistics.median(ref)
    mad = statistics.median([abs(v - normal) for v in ref]) if ref else 0
    thr = max(normal + s["k"] * 1.4826 * mad, s["ratio"] * normal, normal + s["min_inc"])
    hot = [v >= thr for v in vals]
    runs, i = [], 0
    while i < len(hot):                      # runs of spike buckets, one quiet bucket allowed inside
        if hot[i]:
            j = i
            while j + 1 < len(hot) and (hot[j + 1] or (j + 2 < len(hot) and hot[j + 2])):
                j += 1
            runs.append((i, j))
            i = j + 1
        else:
            i += 1
    lo, hi = alert - s["near_before"], alert + s["near_after"]
    near = [(a, b) for a, b in runs if series[a][0] <= hi and series[b][0] + BUCKET >= lo]
    out: Dict[str, Any] = {"normal": normal, "threshold": thr, "run": None}
    if near:
        a, b = max(near, key=lambda r: sum(vals[r[0]:r[1] + 1]) - normal * (r[1] - r[0] + 1))
        pk = max(range(a, b + 1), key=lambda x: vals[x])
        out.update({"run": (series[a][0], series[b][0] + BUCKET), "peak": (series[pk][0], vals[pk]),
                    "excess": sum(max(0, v - normal) for v in vals[a:b + 1])})
    return out


def _excess(series, normal, start, end) -> float:
    return sum(max(0, v - normal) for t, v in series if start <= t < end)


# ─────────────────────────────────────────────────────────────────────────────
# Attribution
# ─────────────────────────────────────────────────────────────────────────────
def attribute(lines: Dict[str, Dict[str, Dict]], period: Tuple[datetime, datetime], s) -> Dict[str, Any]:
    """lines[dim][name] = {"series", "det"}. Returns the verdict for the spike period."""
    start, end = period
    dims: Dict[str, Any] = {}
    for d, _ in DIMS:
        rows = []
        for name, ln in lines.get(d, {}).items():
            det = ln["det"]
            spiking = bool(det["run"] and det["run"][0] < end and det["run"][1] > start)
            peak = max((v for t, v in ln["series"] if start <= t < end), default=0)
            errors = sum(v for t, v in ln["series"] if start <= t < end)
            rows.append({"name": name, "normal": round(det["normal"], 1), "peak": peak, "spiking": spiking,
                         "errors": errors,
                         "increase": round(_excess(ln["series"], det["normal"], start, end))})
        rows.sort(key=lambda r: -r["increase"])
        total = sum(r["increase"] for r in rows)
        top = rows[0] if rows and rows[0]["increase"] > 0 else None
        dims[d] = {"rows": rows, "total_increase": total, "top": top,
                   "share": (top["increase"] / total) if top and total else 0.0,
                   "spiking": [r["name"] for r in rows if r["spiking"]]}

    conc = [d for d, _ in DIMS if dims[d]["top"] and dims[d]["share"] >= s["conc"]]
    pct = lambda x: f"{round(x * 100)}%"
    label = dict(DIMS)

    def spread_txt(d):
        sp = dims[d]["spiking"]
        return f"{len(sp)} {label[d].lower()}s" + (f" ({', '.join(sp[:5])})" if sp else "")

    if len(conc) == 1 and not any(len(dims[o]["spiking"]) >= 2 for o, _ in DIMS if o != conc[0]):
        d = conc[0]
        return {"side": "link", "name": "", "dims": dims,
                "reason": (f"Only a small spike: {pct(dims[d]['share'])} on {label[d]} {dims[d]['top']['name']}, but it "
                           "is not spread (" + ", ".join(spread_txt(o) for o, _ in DIMS if o != d)
                           + " spiking), so it is not a clear fault side.")}
    if len(conc) == 1:
        d = conc[0]
        top = dims[d]["top"]["name"]
        others = [o for o, _ in DIMS if o != d]
        reason = (f"{pct(dims[d]['share'])} of the extra Lost-Service is on {label[d]} {top}, while it is spread over "
                  + " and ".join(spread_txt(o) for o in others) + ".")
        return {"side": d, "name": top, "reason": reason, "dims": dims}
    if len(conc) >= 2:
        # Several dimensions point at one entity each (e.g. one VPLMN via one partner). The entity with
        # clearly bigger normal activity is mostly healthy, so the smaller-scope one is the cause.
        tops = sorted(((dims[d]["top"]["normal"], d, dims[d]["top"]["name"]) for d in conc))
        (n0, d0, e0), rest = tops[0], tops[1:]
        if all(n >= s["bigger"] * max(n0, 1) for n, _, _ in rest):
            reason = (f"The extra Lost-Service is concentrated on " + ", ".join(f"{label[d]} {e}" for _, d, e in tops)
                      + f". The others normally carry much more traffic ("
                      + ", ".join(f"{e} ~{n:g}" for n, _, e in rest) + f" vs {e0} ~{n0:g} errors / 10 min) "
                      f"and only the {e0} part spiked, so the cause is {label[d0]} {e0}.")
            return {"side": d0, "name": e0, "reason": reason, "dims": dims}
        return {"side": "link", "name": " / ".join(e for _, _, e in tops), "dims": dims,
                "reason": "The spike sits on " + " + ".join(f"{label[d]} {e}" for _, d, e in tops)
                          + " and they cannot be separated from the error counts alone."}
    spread_dims = [d for d, _ in DIMS if len(dims[d]["spiking"]) >= 2]
    if len(spread_dims) >= 2:
        return {"side": "platform", "name": "", "dims": dims,
                "reason": "The spike is spread over " + ", ".join(spread_txt(d) for d, _ in DIMS)
                          + " with no single cause: check our core / RADIUS / HLR."}
    tops = [f"{label[d]} {dims[d]['top']['name']} {pct(dims[d]['share'])}" for d, _ in DIMS if dims[d]["top"]]
    return {"side": "link", "name": "", "dims": dims,
            "reason": "No clear concentration (largest: " + ", ".join(tops) + ")."}


# ─────────────────────────────────────────────────────────────────────────────
# The investigation
# ─────────────────────────────────────────────────────────────────────────────
def investigate(send: Callable, result_value: str, alert: datetime, facts, alert_end: Optional[datetime],
                now: datetime) -> Dict[str, Any]:
    """Run queries A-D through send(index, body) and return the investigation result."""
    s = _settings()
    idx = s["indices"]
    t_end = min(now, alert + timedelta(hours=s["after_h"]))
    t_start = alert - timedelta(hours=s["lookback_h"])

    # A: who is involved around the alert
    a = send(idx, candidates_body(s, result_value, alert - timedelta(minutes=30),
                                  min(now, alert + timedelta(minutes=30)))).get("aggregations", {})
    cands = {d: [b["key"] for b in a.get(d, {}).get("buckets", []) if str(b["key"]).strip()] for d, _ in DIMS}
    alert_dim = "roaming_partner" if facts.target_type == "roaming_partner" else "vplmn"
    if facts.vplmn and facts.vplmn not in cands[alert_dim]:   # always look at what the alert names
        cands[alert_dim].append(facts.vplmn)

    # B: their timelines (the graphs)
    b = send(idx, timelines_body(s, result_value, t_start, t_end, cands)).get("aggregations", {})
    total = _series(b.get("total", {}))
    lines: Dict[str, Dict[str, Dict]] = {}
    for d, _ in DIMS:
        lines[d] = {}
        for bk in b.get(d, {}).get("buckets", []):
            ser = _series(bk.get("t", {}))
            lines[d][bk["key"]] = {"series": ser, "det": detect(ser, alert, s)}
    flows: Dict[str, Dict[datetime, int]] = {}
    for bk in b.get("flow", {}).get("buckets", []):
        f = flows.setdefault(_flow_name(bk["key"]), {})
        for t, v in _series(bk.get("t", {})):
            f[t] = f.get(t, 0) + v

    # Spike period: the strongest spike near the alert, widened by runs that overlap it
    runs = [ln["det"] for d in lines.values() for ln in d.values() if ln["det"]["run"]]
    total_det = detect(total, alert, s)
    if total_det["run"]:
        runs.append(total_det)
    result: Dict[str, Any] = {"result_value": result_value, "timeline_utc": [_fmt(t_start), _fmt(t_end)],
                              "queries": {"candidates": _devtools(s, candidates_body(s, result_value, alert - timedelta(minutes=30), min(now, alert + timedelta(minutes=30)))),
                                          "timelines": _devtools(s, timelines_body(s, result_value, t_start, t_end, cands))}}
    if runs:
        # First pass: the strongest spike near the alert. Attribute it, then use the culprit's own
        # spike as the incident period (other lines' small overlapping spikes must not stretch it).
        core = max(runs, key=lambda r: r["excess"])
        start, end = core["run"]
        verdict = attribute(lines, (start, end), s)
        own = lines.get(verdict["side"], {}).get(verdict["name"], {}).get("det") if verdict["name"] else None
        if own and own["run"] and (own["run"][0], own["run"][1]) != (start, end):
            start, end = own["run"]
            verdict = attribute(lines, (start, end), s)
        ongoing = alert_end is None and end >= t_end - BUCKET
        spike = {"start": start, "end": end, "ongoing": ongoing,
                 "duration_min": int((end - start).total_seconds() // 60)}
        if total_det["run"]:
            spike["peak"] = total_det["peak"]
            spike["normal_per_10min"] = total_det["normal"]
        flow_spiking = []
        for name, ser in flows.items():
            det = detect(sorted(ser.items()), alert, s)
            if det["run"] and det["run"][0] < end and det["run"][1] > start:
                flow_spiking.append(name)
    else:
        verdict = {"side": "none", "name": "", "dims": {}, "reason":
                   f"No Lost-Service spike near the alert on the top {s['top']} VPLMNs, partners or customers."}
        start = alert - timedelta(minutes=10)
        end = min(now, alert_end.replace(tzinfo=None) if alert_end else now, alert + timedelta(hours=24))
        end = max(end, alert + timedelta(minutes=10))
        spike = {"start": start, "end": end, "ongoing": alert_end is None, "fallback": True,
                 "duration_min": int((end - start).total_seconds() // 60)}
        flow_spiking = []
    result.update({"verdict": verdict, "spike": spike, "flows_spiking": flow_spiking})

    # C/D: affected devices for the culprit over the spike period, and the same period yesterday
    if verdict["side"] in ("vplmn", "roaming_partner", "customer"):
        culprit = {"match_phrase": {s["fields"][verdict["side"]]: verdict["name"]}}
        culprit_txt = f"{dict(DIMS)[verdict['side']]} = {verdict['name']}"
    elif verdict["side"] == "platform":
        culprit, culprit_txt = None, "all VPLMNs / partners / customers"
    else:   # fall back to what the alert names
        field = s["fields"]["roaming_partner" if facts.target_type == "roaming_partner" else "vplmn"]
        culprit = {"match_phrase": {field: facts.vplmn}} if facts.vplmn else None
        culprit_txt = f"the alert's {'roaming partner' if facts.target_type == 'roaming_partner' else 'VPLMN'} = {facts.vplmn}"
    # Minute precision: the culprit's per-minute counts around the 10-minute spike give the exact
    # first and last minute (what the engineer reads off the graph).
    if not spike.get("fallback"):
        own = lines.get(verdict["side"], {}).get(verdict["name"], {}).get("det") if verdict["name"] else total_det
        if own and own.get("run"):
            lo, hi = start - BUCKET, min(now, end + BUCKET)
            hist = {"date_histogram": {"field": s["ts"], "fixed_interval": "1m", "min_doc_count": 0,
                                       "extended_bounds": {"min": _fmt(lo), "max": _fmt(hi)}}}
            body = {"size": 0, "track_total_hits": False,
                    "query": _filters(s, result_value, lo, hi, culprit), "aggs": {"m": hist}}
            minutes = _series(send(idx, body).get("aggregations", {}).get("m", {}))
            per_min = own["normal"] / 10
            thr = max(s["ratio"] * per_min, per_min + s["min_inc"] / 10)
            hot = [t for t, v in minutes if v >= thr]
            if hot:
                start, end = hot[0], hot[-1] + timedelta(minutes=1)
                spike.update({"start": start, "end": end, "duration_min": int((end - start).total_seconds() // 60),
                              "precision": "1 minute"})
    c_body = drilldown_body(s, result_value, start, end, culprit)
    c = send(idx, c_body).get("aggregations", {})
    d_body = drilldown_body(s, result_value, start - timedelta(days=1), end - timedelta(days=1), culprit, full=False)
    dd = send(idx, d_body).get("aggregations", {})

    def rows(aggs, name):
        return [[bk["key"], int(bk.get("unique", {}).get("value", bk.get("doc_count", 0)))]
                for bk in aggs.get(name, {}).get("buckets", []) if str(bk.get("key", "")).strip()]

    raw = int(c.get("device_count", {}).get("value", 0))
    normal = int(dd.get("device_count", {}).get("value", 0))
    raw_types, normal_types = dict(rows(c, "service_types")), dict(rows(dd, "service_types"))
    traffic: List[str] = []
    for bk in c.get("indices", {}).get("buckets", []):
        t = next((lbl for p, lbl in TRAFFIC_TYPES if bk["key"].startswith(p)), _flow_name(bk["key"]))
        if t not in traffic:
            traffic.append(t)
    result["devices"] = {
        "filter": culprit_txt, "raw": raw, "normal": normal, "final": max(0, raw - normal),
        "by_type_final": sorted(([t, max(0, n - normal_types.get(t, 0))] for t, n in raw_types.items()),
                                key=lambda x: -x[1]),
        "query": _devtools(s, c_body), "normal_query": _devtools(s, d_body),
    }
    result["details"] = {
        "vplmns": rows(c, "vplmns"), "roaming_partners": rows(c, "roaming_partners"),
        "customers": rows(c, "customers"), "countries": rows(c, "countries"),
        "service_types": rows(c, "service_types"),
        "procedures": [bk["key"] for bk in c.get("procedures", {}).get("buckets", []) if bk.get("key")],
        "traffic_types": traffic,
        "sample_iccids": [{"iccid": bk["key"], "service_type": (bk.get("service_type", {}).get("buckets") or [{}])[0].get("key", "")}
                          for bk in c.get("sample_iccids", {}).get("buckets", [])],
    }

    # Lost-Service events of the culprit in the spike (10-minute buckets): used by the escalation rules
    def _errors(dim, name):
        ln = lines.get(dim, {}).get(name)
        return sum(v for t, v in ln["series"] if start - BUCKET < t < end) if ln else None
    if verdict["side"] in ("vplmn", "roaming_partner", "customer"):
        result["culprit_errors"] = _errors(verdict["side"], verdict["name"])
    elif verdict["side"] == "platform":
        result["culprit_errors"] = sum(v for t, v in total if start - BUCKET < t < end)
    else:
        result["culprit_errors"] = _errors(alert_dim, facts.vplmn)

    # Cross-check with the alert
    own = lines.get(alert_dim, {}).get(facts.vplmn)
    if own is not None:
        result["alert_target"] = {"name": facts.vplmn, "normal": own["det"]["normal"],
                                  "spiking": bool(own["det"]["run"] and own["det"]["run"][0] < end and own["det"]["run"][1] > start),
                                  "peak": max((v for t, v in own["series"] if start <= t < end), default=0)}
    if verdict["side"] in ("vplmn", "roaming_partner", "customer") and facts.vplmn and (
            verdict["side"] != alert_dim or verdict["name"].strip().lower() != facts.vplmn.strip().lower()):
        result["mismatch"] = (f"The alert names {facts.vplmn} ({dict(DIMS)[alert_dim]}), but the investigation points to "
                              f"{dict(DIMS)[verdict['side']]} {verdict['name']}.")
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Output: ticket key notes and the report section
# ─────────────────────────────────────────────────────────────────────────────
_TYPE_SHORT = {"ESSENTIALS": "ES", "ADVANCED": "ADV"}


def _approx(n: int) -> str:
    return f"{round(n / 1000, 1):g}k" if n >= 1000 else str(n)


def _names(rows, limit: int) -> str:
    names = [str(k) for k, _ in rows]
    return ", ".join(names[:limit]) + (f" (+{len(names) - limit} more)" if len(names) > limit else "")


def _families(rows) -> str:
    fam: Dict[str, int] = {}
    for t, n in rows:
        m = re.match(r"[A-Za-z]+", t)
        f = (m.group(0) if m else t).upper()
        fam[f] = fam.get(f, 0) + n
    return ", ".join(f"approx. {f}-{n}" for f, n in sorted(fam.items(), key=lambda x: -x[1]) if n > 0)


def _dur(minutes: int) -> str:
    h, m = divmod(int(minutes), 60)
    return (f"{h} hour{'s' if h != 1 else ''} " if h else "") + f"{m} minute{'s' if m != 1 else ''}"


def keynotes_text(inv: Dict[str, Any], facts) -> str:
    d, dev, sp, v = inv["details"], inv["devices"], inv["spike"], inv["verdict"]
    vrows = sorted(d["vplmns"], key=lambda x: -x[1])
    vsum = sum(n for _, n in vrows) or 1
    vplmn = ", ".join(f"{k} ({'<1' if 0 < n * 100 / vsum < 1 else round(n * 100 / vsum)}%)"
                      for k, n in vrows[:8]) + (f" (+{len(vrows) - 8} more)" if len(vrows) > 8 else "")
    vplmn = vplmn or facts.vplmn
    sample = ""
    if d["sample_iccids"]:
        x = d["sample_iccids"][0]
        m = re.match(r"([A-Za-z]+)(.*)", x["service_type"] or "")
        short = (_TYPE_SHORT.get(m.group(1).upper(), m.group(1)) + m.group(2)) if m else ""
        sample = x["iccid"] + (f" ({short})" if short else "")
    fam = _families(dev["by_type_final"])
    t = lambda dt: dt.strftime("%Y-%m-%d %H:%M") + " UTC"
    lines = [
        f"Customer: {_names(sorted(d['customers'], key=lambda x: -x[1]), 5)}",
        f"Error Type: {inv['result_value'].replace('-', ' ')}",
        f"Traffic Procedure: {', '.join(p.upper() for p in d['procedures']) or 'n/a'}",
        f"Traffic type: {', '.join(d['traffic_types']) or 'n/a'}",
        f"Roaming Partner: {_names(d['roaming_partners'], 5) or 'n/a'}",
        f"Device Type: {_names(sorted(d['service_types'], key=lambda x: -x[1]), 8) or 'n/a'}",
        f"VPLMN: {vplmn}",
        f"Country: {_names(d['countries'], 8) or 'n/a'}",
        f"Start Time: {t(sp['start'])}",
        f"End Time: {t(sp['end'])}" + (" (ongoing)" if sp.get("ongoing") else ""),
        f"Duration: {_dur(sp['duration_min'])}" + (" (no spike found: alert window)" if sp.get("fallback") else ""),
        f"Device Count: approx. {_approx(dev['final'])}" + (f" ({fam})" if fam else "")
        + f" = {dev['raw']} in this period - {dev['normal']} in the same period yesterday",
        f"Sample ICCID: {sample or 'n/a'}",
        f"Fault Side: {SIDE_LABEL[v['side']]}" + (f" ({v['name']})" if v["name"] else "") + f" - {v['reason']}",
    ]
    return "\n\n".join(lines)


def investigation_markdown(inv: Dict[str, Any]) -> str:
    v, sp, dev = inv["verdict"], inv["spike"], inv["devices"]
    t = lambda dt: dt.strftime("%H:%M")
    lines = [f"## Investigation: **{SIDE_LABEL[v['side']]}**" + (f" — {v['name']}" if v["name"] else ""),
             v["reason"]]
    if inv.get("mismatch"):
        lines.append(f"⚠ {inv['mismatch']}")
    at = inv.get("alert_target")
    if at:
        lines.append(f"Alert target {at['name']}: " + ("spiking" if at["spiking"] else "no spike")
                     + f" (peak {at['peak']} / 10 min in the period, normal ~{at['normal']:g}).")
    spike_txt = (f"Spike: {sp['start'].strftime('%Y-%m-%d %H:%M')} – {t(sp['end'])} UTC ({_dur(sp['duration_min'])})"
                 + (", ongoing" if sp.get("ongoing") else ""))
    if sp.get("peak"):
        spike_txt += f"; peak {t(sp['peak'][0])} with {sp['peak'][1]} errors / 10 min (normal ~{sp['normal_per_10min']:g})"
    lines += ["", spike_txt if not sp.get("fallback") else "No spike found: using the alert window.",
              f"Flows with the spike: {', '.join(inv['flows_spiking']) or '-'}"]
    for d, label in DIMS:
        info = v.get("dims", {}).get(d)
        if not info or not info["rows"]:
            continue
        lines += ["", f"| {label} | Normal / 10 min | Peak | Extra errors in spike | Share |", "|---|---|---|---|---|"]
        tot = info["total_increase"] or 1
        for r in info["rows"]:
            lines.append(f"| {r['name']}{' ▲' if r['spiking'] else ''} | {r['normal']:g} | {r['peak']} | "
                         f"{r['increase']} | {round(r['increase'] * 100 / tot)}% |")
    return "\n".join(lines)
