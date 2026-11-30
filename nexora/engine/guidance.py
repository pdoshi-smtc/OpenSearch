"""
After the investigation: similarity search and suggested next steps.

1. similarity_query(): the alert + the investigation's findings (fault side, culprit, VPLMNs,
   partners, customers, error, procedure, duration, devices), worded like GNOC Jira tickets,
   for the similar-ticket search.
2. action_query(): the alert pattern the investigation actually found (e.g. a VPLMN DOWN alert
   whose cause is a roaming partner -> "ROAMING PARTNER DOWN - <PARTNER> [...]"), for the
   Alert_Action_Mapping knowledge base (past alerts and their playbooks).
3. next_steps(): the matched playbook steps filled with the investigation facts, with its
   escalation rules ("error count is more than N and time duration is more than M minutes")
   evaluated against the measured error count and duration, plus how similar tickets were solved.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

log = logging.getLogger("nexora.guidance")

_RULE = re.compile(r"error count is more than\s*([\d,]+).*?(?:time )?duration is more than\s*(\d+)\s*min", re.I | re.S)


def _names(rows, n: int) -> str:
    return ", ".join(str(k) for k, _ in sorted(rows, key=lambda x: -x[1])[:n])


def _scope(facts) -> str:
    return (facts.scope or "").strip()


def similarity_query(facts, inv: Optional[Dict[str, Any]]) -> str:
    """Search text for similar Jira tickets: alert + investigation, in GNOC ticket wording."""
    base = (facts.message or "").strip()
    if not inv:
        return "\n".join(x for x in [base, f"VPLMN {facts.vplmn}", facts.error_type] if x)
    v, d, sp, dev = inv["verdict"], inv["details"], inv["spike"], inv["devices"]
    err = (inv.get("result_value") or facts.error_type or "").replace("-", " ")
    traffic = ", ".join(d.get("traffic_types") or []) or "RADIUS"
    proc = ", ".join(p.upper() for p in d.get("procedures") or [])
    vplmns, partners, customers = _names(d["vplmns"], 6), _names(d["roaming_partners"], 4), _names(d["customers"], 5)
    side, name = v["side"], v["name"]
    if side == "roaming_partner":
        head = (f"Alert: Active sessions interruption via {name}. Increase in {traffic} termination sessions "
                f"resulting in {err} events via roaming partner {name} across multiple VPLMNs ({vplmns}), "
                f"impacting multiple customers ({customers}).")
    elif side == "vplmn":
        head = (f"Alert: Drop in active sessions via single VPLMN {name}. {err} events for VPLMN {name} "
                f"across multiple roaming partners ({partners}), impacting customers ({customers}).")
    elif side == "customer":
        head = (f"Alert: {err} events for customer {name} across multiple VPLMNs ({vplmns}) "
                f"and roaming partners ({partners}).")
    elif side == "platform":
        head = (f"Alert: {err} increase across multiple VPLMNs ({vplmns}) and roaming partners ({partners}), "
                f"core / RADIUS / HLR platform issue impacting multiple customers ({customers}).")
    else:
        head = f"Alert: {err} events on VPLMN {facts.vplmn} via {partners or 'roaming partner'}."
    tail = (f"{err} with {proc or 'Stop'} procedure, {traffic}. Duration {sp['duration_min']} minutes, "
            f"approx. {dev['final']} impacted devices.")
    return "\n".join(x for x in [head, tail, base] if x)


def _and(names: List[str]) -> str:
    names = [str(n) for n in names if str(n).strip()]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1] if names else ""


def _is_lost_service(facts, inv) -> bool:
    return "lost" in ((inv or {}).get("result_value") or facts.error_type or "").lower()


def ticket_summary(facts, inv: Optional[Dict[str, Any]], default: str) -> str:
    """JSM ticket summary. Lost-Service with a roaming-partner fault -> 'via <partner>'; with a single
    VPLMN -> 'via <VPLMN>'. Anything else keeps the default."""
    if inv and _is_lost_service(facts, inv) and inv["verdict"]["side"] in ("roaming_partner", "vplmn"):
        return f"Alert: Drop in active data sessions via {inv['verdict']['name']}"
    return default


def ticket_intro(facts, inv: Optional[Dict[str, Any]]) -> str:
    """Opening paragraph of the JSM ticket: the alert, then what the OpenSearch investigation found."""
    from datetime import datetime
    try:
        when = datetime.strptime(facts.start_time_utc, "%Y-%m-%dT%H:%M:%SZ").strftime("%b %d, %Y at %H:%M UTC")
    except (TypeError, ValueError):
        when = facts.created_readable or "the alert time"
    msg = (facts.message or "").split(" | ")[0].strip()
    prio = f"{facts.priority} " if facts.priority else ""
    text = f'On {when}, GNOC received the {prio}Kibana alert "{msg}".'
    if not inv:
        return text
    d, v, sp = inv["details"], inv["verdict"], inv["spike"]
    top = lambda rows, n: [k for k, _ in sorted(rows, key=lambda x: -x[1])[:n]]
    customers, vplmns, partners = top(d["customers"], 5), top(d["vplmns"], 5), top(d["roaming_partners"], 3)
    what = ("a drop in active data sessions (Lost Service)" if _is_lost_service(facts, inv)
            else f"an increase in {inv.get('result_value') or facts.error_type} errors")
    parts = []
    if customers:
        parts.append(f"for customers including {_and(customers)}")
    if vplmns:
        parts.append(f"through {'VPLMN' if len(vplmns) == 1 else 'VPLMNs'} {_and(vplmns)}")
    if partners:
        parts.append(f"via {'roaming partner' if len(partners) == 1 else 'roaming partners'} {_and(partners)}")
    window = f"between {sp['start'].strftime('%H:%M')} and {sp['end'].strftime('%H:%M')} UTC"
    text += f" GNOC investigated in OpenSearch and found {what} {window}" + (", " + ", ".join(parts) if parts else "") + "."
    side_txt = {"roaming_partner": "roaming partner (MVNO) side", "vplmn": "VPLMN side", "customer": "customer side"}
    if v["side"] in side_txt:
        text += f" The issue is on the {side_txt[v['side']]}: {v['name']}."
    return text


def action_query(facts, inv: Optional[Dict[str, Any]]) -> str:
    """Alert-pattern text for the Alert_Action_Mapping knowledge base, using the real fault side."""
    err = (inv or {}).get("result_value") or facts.error_type or "Lost-Service"
    scope = _scope(facts) or "MVNO-EU"
    side = (inv or {}).get("verdict", {}).get("side")
    name = (inv or {}).get("verdict", {}).get("name", "")
    if side == "roaming_partner":
        return f"Roaming Partner Down. ROAMING PARTNER DOWN - {name} [{scope} - {err}]"
    if side == "vplmn":
        return f"VPLMN Down. VPLMN DOWN - {name} [{scope} - {err}]"
    return " ".join(x for x in [facts.message, facts.kind, facts.vplmn, facts.error_type, facts.scope] if x)


def _contact(inv: Dict[str, Any]) -> str:
    v, d = inv["verdict"], inv["details"]
    if v["side"] == "roaming_partner":
        return f"roaming partner {v['name']}"
    if v["side"] == "vplmn":
        partners = _names(d["roaming_partners"], 3)
        return f"the roaming partner(s) serving {v['name']} ({partners})" if partners else f"the partner of {v['name']}"
    if v["side"] == "customer":
        return f"the account team of customer {v['name']}"
    if v["side"] == "platform":
        return "internal core / RADIUS / HLR SMEs"
    return "the roaming partner / MVNO named in the alert"


def _rule_check(text: str, errors: Optional[int], minutes: int) -> Optional[Dict[str, Any]]:
    m = _RULE.search(text or "")
    if not m or errors is None:
        return None
    need_err, need_min = int(m.group(1).replace(",", "")), int(m.group(2))
    hit = errors > need_err and minutes > need_min
    return {"required": hit, "why": (f"{errors:,} errors {'>' if errors > need_err else '≤'} {need_err:,} and "
                                     f"{minutes} min {'>' if minutes > need_min else '≤'} {need_min} min")}


def next_steps(facts, inv: Optional[Dict[str, Any]], actions: List[Dict[str, Any]],
               similar: List[Dict[str, Any]], severity: str = "") -> List[Dict[str, str]]:
    """Suggested next steps: [{"step", "status" (done|required|not_required|todo|info), "text"}]."""
    top = actions[0] if actions else {}
    steps: List[Dict[str, str]] = []
    if not inv:
        for label, k in (("Verify & diagnose", "verify_diagnose"), ("Assess impact", "assess_impact"),
                         ("Internal escalation", "internal_escalation"),
                         ("External escalation", "external_escalation"), ("Closure", "closure_criteria")):
            if top.get(k):
                steps.append({"step": label, "status": "todo", "text": top[k]})
        return steps

    v, sp, dev, d = inv["verdict"], inv["spike"], inv["devices"], inv["details"]
    minutes, errors = int(sp["duration_min"]), inv.get("culprit_errors")
    when = f"{sp['start'].strftime('%H:%M')}–{sp['end'].strftime('%H:%M')} UTC"
    label = v.get("label") or v["side"]

    steps.append({"step": "Alert reception", "status": "todo",
                  "text": f"Acknowledge JSM alert {facts.tiny_id or ''}".strip() + "."})
    steps.append({"step": "Verify & diagnose", "status": "done",
                  "text": (f"Done by Nexora: ACTIVE + {inv['result_value']} in OpenSearch; spike {when}; fault side "
                           f"{label}{' (' + v['name'] + ')' if v['name'] else ''}. {v['reason']}"
                           + (f" Playbook: {top['verify_diagnose']}" if top.get("verify_diagnose") else ""))})
    if inv.get("mismatch"):
        steps.append({"step": "Alert target", "status": "info", "text": inv["mismatch"]})
    steps.append({"step": "Assess impact", "status": "done",
                  "text": (f"{dev['final']:,} impacted devices ({dev['raw']:,} − {dev['normal']:,} same period yesterday), "
                           + (f"{errors:,} {inv['result_value']} events, " if errors is not None else "")
                           + f"{minutes} min" + (", ongoing" if sp.get("ongoing") else "")
                           + (f"; severity {severity}" if severity else "") + ".")})
    for step, key, action in (("Internal escalation", "internal_escalation",
                               "raise the JSM ticket and update the SW Production channel"),
                              ("External escalation", "external_escalation",
                               f"raise an external ticket with {_contact(inv)}")):
        rule_text = top.get(key, "")
        chk = _rule_check(rule_text, errors, minutes)
        if chk:
            steps.append({"step": step, "status": "required" if chk["required"] else "not_required",
                          "text": (f"{'Required' if chk['required'] else 'Not required'} ({chk['why']}): "
                                   + (action if chk["required"] else "monitor") + f". Rule: {rule_text}")})
        elif rule_text:
            steps.append({"step": step, "status": "todo", "text": rule_text})
    if v["side"] in ("roaming_partner", "vplmn", "customer", "platform"):
        steps.append({"step": "Engage", "status": "todo",
                      "text": f"Contact {_contact(inv)} (email / phone / Slack) with the key notes and the spike window {when}."})
    for s in (similar or [])[:2]:
        snip = (s.get("resolution_snippet") or "").strip()
        if snip:
            steps.append({"step": f"Past incident {s.get('issue_key', '')}", "status": "info",
                          "text": f"{(s.get('summary') or '')[:120]} — {s.get('snippet_source', 'how it was handled')}: "
                                  f"{snip[:260]}{'…' if len(snip) > 260 else ''}"})
    steps.append({"step": "Status page", "status": "todo",
                  "text": "Publish the status page with the generated template once the impact is confirmed."})
    if top.get("closure_criteria"):
        steps.append({"step": "Closure", "status": "todo", "text": top["closure_criteria"]})
    if top:
        steps.append({"step": "Playbook", "status": "info",
                      "text": f"{top.get('pattern_id', '')} {top.get('category', '')} (match {top.get('score', '')})"})
    return steps


# ─────────────────────────────────────────────────────────────────────────────
# AI-written next steps (OpenRouter). The rule-based steps above are the fallback.
# ─────────────────────────────────────────────────────────────────────────────
AI_SYSTEM = """You are NEXORA, the incident assistant for Semtech's GNOC (Global Network Operations Center).
A Lost-Service / System-failure alert has been investigated in OpenSearch. Write the GNOC engineer's
suggested next steps for THIS incident.

You get: the alert, the investigation (fault side and culprit, spike window, impacted devices, error
count, top VPLMNs / roaming partners / customers), the matching playbook from the past-alerts knowledge
base (verify, assess, internal / external escalation rules, closure), the playbook rules already
evaluated on the measured numbers, and similar past GNOC Jira tickets with how they were handled.

Rules:
- Use only the facts given. Never invent numbers, names, ticket keys, causes or ETAs.
- Be specific: name the culprit (roaming partner / VPLMN / customer), the spike window, the device count.
- Follow the playbook's escalation rules exactly as evaluated (required / not required); do not overrule them.
- Say who to engage (e.g. the roaming partner for a roaming-partner-side fault) and how (email / phone / Slack).
- Learn from the similar tickets: when one is clearly the same kind of incident, say what was done then and
  cite its key (e.g. GNOC-13773). Ignore tickets that are not really similar.
- If the alert names a different VPLMN than the investigated culprit, point that out.
- 6 to 10 short steps, in the order the engineer should do them, ending with closure.
- status per step: "done" (Nexora already did it, e.g. the OpenSearch verification and impact count),
  "required", "not_required", "todo" or "info"."""


def _compact_inv(inv: Dict[str, Any]) -> Dict[str, Any]:
    v, sp, dev, d = inv["verdict"], inv["spike"], inv["devices"], inv["details"]
    top = lambda dim, n=5: [{k: r[k] for k in ("name", "normal", "peak", "increase", "spiking")}
                            for r in (v.get("dims", {}).get(dim, {}).get("rows") or [])[:n]]
    return {
        "fault_side": v.get("label") or v["side"], "culprit": v["name"], "reason": v["reason"],
        "alert_mismatch": inv.get("mismatch", ""),
        "spike_utc": {"start": sp["start"].strftime("%Y-%m-%d %H:%M"), "end": sp["end"].strftime("%Y-%m-%d %H:%M"),
                      "duration_minutes": sp["duration_min"], "ongoing": bool(sp.get("ongoing")),
                      "no_spike_found": bool(sp.get("fallback"))},
        "impacted_devices": {"final": dev["final"], "in_spike_period": dev["raw"],
                             "same_period_yesterday": dev["normal"], "filter": dev["filter"]},
        "culprit_error_events": inv.get("culprit_errors"),
        "error": inv.get("result_value"), "flows_with_spike": inv.get("flows_spiking", []),
        "procedures": d.get("procedures", []), "traffic_types": d.get("traffic_types", []),
        "top_vplmns": top("vplmn"), "top_roaming_partners": top("roaming_partner"), "top_customers": top("customer"),
        "countries": [k for k, _ in d.get("countries", [])[:6]],
    }


def ai_next_steps(facts, inv: Optional[Dict[str, Any]], actions: List[Dict[str, Any]],
                  similar: List[Dict[str, Any]], severity: str, rule_steps: List[Dict[str, str]]) -> Dict[str, Any]:
    """Ask the OpenRouter model for the next steps. Raises on failure (the caller falls back)."""
    import json
    import os

    from openai import OpenAI

    from .settings import load_config
    from .template_ai import _create_with_retry, _extract_json

    cfg = load_config().get("ai", {})
    client = OpenAI(base_url=cfg.get("base_url", "https://openrouter.ai/api/v1"),
                    api_key=os.getenv("OPENROUTER_API_KEY"), max_retries=0)
    playbook = {k: actions[0].get(k, "") for k in ("pattern_id", "category", "pattern", "verify_diagnose",
                                                   "assess_impact", "internal_escalation", "external_escalation",
                                                   "closure_criteria")} if actions else {}
    payload = {
        "alert": {"tiny_id": facts.tiny_id, "message": facts.message, "priority": facts.priority,
                  "vplmn_named_in_alert": facts.vplmn, "scope": facts.scope, "error": facts.error_type,
                  "created_utc": facts.created_readable},
        "severity_from_impacted_devices": severity,
        "investigation": _compact_inv(inv) if inv else "not available",
        "playbook": playbook,
        "playbook_rules_evaluated": [s for s in rule_steps if s["step"] in ("Internal escalation", "External escalation")],
        "similar_tickets": [{"key": s.get("issue_key"), "summary": (s.get("summary") or "")[:200],
                             s.get("snippet_source") or "notes": (s.get("resolution_snippet") or "")[:600]}
                            for s in (similar or [])[:5]],
    }
    # Free models often break JSON, so ask for a plain line format that is easy to parse.
    fmt = ("\n\nReply in exactly this plain-text format, nothing else:\n"
           "SUMMARY: <one sentence>\n"
           "- [status] <short step title>: <what to do, specific>\n"
           "(one '- [status] title: text' line per step; status is one of done, required, not_required, todo, info)")
    messages = [
        {"role": "system", "content": AI_SYSTEM + fmt},
        {"role": "user", "content": "Write the suggested next steps for this incident.\n\n"
                                    + json.dumps(payload, ensure_ascii=False, indent=1, default=str)},
    ]
    errors = []
    for model in cfg.get("models", []):
        try:
            resp = _create_with_retry(client, model=model, messages=messages, temperature=0.2,
                                      timeout=float(cfg.get("timeout_seconds", 60)) * 2,
                                      extra_headers={"HTTP-Referer": "http://127.0.0.1:5000", "X-Title": "NEXORA"})
            steps, summary = parse_steps(resp.choices[0].message.content or "")
            if not steps:
                raise ValueError(f"no steps in the reply: {(resp.choices[0].message.content or '')[:160]!r}")
            return {"steps": steps, "summary": summary, "by": f"AI ({model})"}
        except Exception as e:  # noqa: BLE001 - try the next model
            errors.append(f"{model}: {type(e).__name__}: {str(e)[:200]}")
    raise RuntimeError("; ".join(errors) or "no AI model configured (ai.models in nexora_config.json)")


_STEP_LINE = re.compile(r"^\s*(?:[-*•]|\d+[.)])?\s*\[\s*(done|required|not[ _-]?required|todo|info)\s*\]\s*"
                        r"\**(.+?)\**\s*:\s*(.+)$", re.I)


def parse_steps(text: str):
    """'SUMMARY: ...' + '- [status] title: text' lines -> (steps, summary)."""
    steps, summary = [], ""
    for line in text.splitlines():
        if line.strip().upper().startswith("SUMMARY:"):
            summary = line.split(":", 1)[1].strip()
            continue
        m = _STEP_LINE.match(line)
        if m:
            status = re.sub(r"[ _-]", "_", m.group(1).lower()).replace("notrequired", "not_required")
            steps.append({"step": m.group(2).strip()[:80], "status": status if status in _ICON else "todo",
                          "text": m.group(3).strip()})
    return steps, summary


def suggest(facts, inv: Optional[Dict[str, Any]], actions: List[Dict[str, Any]],
            similar: List[Dict[str, Any]], severity: str = "", use_ai: bool = True) -> Dict[str, Any]:
    """Next steps: AI-written from investigation + similar tickets + playbook, else rule-based."""
    import os
    rule_steps = next_steps(facts, inv, actions, similar, severity)
    if use_ai and os.getenv("OPENROUTER_API_KEY"):
        try:
            out = ai_next_steps(facts, inv, actions, similar, severity, rule_steps)
            out["rule_steps"] = rule_steps
            return out
        except Exception as e:  # noqa: BLE001
            log.warning("AI next steps failed, using rules: %s", e)
            return {"steps": rule_steps, "summary": "", "by": "rules", "note": f"AI not available ({str(e)[:200]})"}
    return {"steps": rule_steps, "summary": "", "by": "rules",
            "note": "" if not use_ai else "OPENROUTER_API_KEY not set in .env"}


_ICON = {"done": "✅", "required": "🔴", "not_required": "⚪", "todo": "▫", "info": "ℹ"}


def next_steps_markdown(steps: List[Dict[str, str]], by: str = "", summary: str = "", note: str = "") -> str:
    lines = ["**Nexora — suggested next steps:**" + (f" _(by {by})_" if by else "")]
    if summary:
        lines.append(f"_{summary}_")
    lines += [f"- {_ICON.get(s['status'], '-')} **{s['step']}:** {s['text']}" for s in steps]
    if note:
        lines.append(f"_({note})_")
    return "\n".join(lines)
