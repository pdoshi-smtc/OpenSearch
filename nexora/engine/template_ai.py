"""
The AI model picks and fills the customer status-page template (via OpenRouter, free Google model).

Severity is decided by NEXORA's ICCID thresholds, never by the model: the model only chooses the best
template *within* that severity (product family) and fills its placeholders from verified facts.
Without OPENROUTER_API_KEY (or on any API failure) a deterministic rule-based pick is used instead.
"""
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from .settings import load_config

log = logging.getLogger("nexora.ai")

SYSTEM_PROMPT = """You are NEXORA, the incident communication assistant for Semtech's GNOC (Global Network Operations Center).

Your job: choose the single best customer-facing Statuspage template for a verified incident, and fill it in.

Rules:
- The severity has already been decided from the number of impacted ICCIDs. Only choose among the candidate templates you are given, all of which match that severity. Never change the severity.
- Pick the product family that matches the incident. A "VPLMN DOWN" or "ROAMING PARTNER DOWN" alert about a visited mobile network normally maps to the "MNO / VPLMN Outage" family unless the facts clearly point elsewhere.
- Fill placeholders only with facts you were given: [MNO Name] is the VPLMN or partner name, [COUNTRY] the country, [REGION] the region. If a fact is missing, leave the placeholder exactly as written and list it in unfilled_placeholders. Leave GNOC-XXXXX unless a JSM ticket key is provided.
- Output only the [INVESTIGATING] section of the body: this is the first customer notification. Keep the template's wording; do not invent impact numbers, causes or ETAs beyond the template's cadence line.
- Do not mention internal tools, ICCID counts, customer names or alert ids in customer-facing text.
- Keep the reason to one or two sentences for the GNOC engineer who will review it."""


class TemplatePick(BaseModel):
    template_id: str = Field(description="id of the chosen candidate template, e.g. T58")
    reason: str = Field(description="One or two sentences on why this template fits, for the GNOC engineer")
    title: str = Field(description="Filled-in notification title")
    body: str = Field(description="Filled-in [INVESTIGATING] section only")
    unfilled_placeholders: List[str] = Field(description="Placeholders left unfilled, e.g. [COUNTRY]")


def _investigating_section(body: str) -> str:
    m = re.search(r"\[INVESTIGATING\](.*?)(?=\n\s*\[(?:IDENTIFIED|MONITORING|RESOLVED)\]|\Z)", body, re.S)
    text = m.group(1) if m else body
    text = re.sub(r"\n\s*\n+", "\n", text).strip()
    return "[INVESTIGATING]\n" + text


def _fill(text: str, facts: Dict[str, Any]) -> str:
    repl = {
        "[MNO Name]": facts.get("vplmn") or "",
        "[COUNTRY]": facts.get("country") or "",
        "[REGION]": facts.get("region") or "",
    }
    if facts.get("jsm_ticket"):
        repl["GNOC-XXXXX"] = facts["jsm_ticket"]
    for k, v in repl.items():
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


def rule_based_pick(cands: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    pref = ["mno / vplmn outage"] if facts.get("kind") in ("VPLMN DOWN", "ROAMING PARTNER DOWN") else []
    pref.append("other / uncategorized")
    chosen = None
    for p in pref:
        chosen = next((c for c in cands if c["family"].lower().startswith(p)), None)
        if chosen:
            break
    chosen = chosen or cands[0]
    title = _fill(chosen["name"], facts)
    body = _fill(_investigating_section(chosen["body"]), facts)
    return {
        "template_id": chosen["id"],
        "family": chosen["family"],
        "severity": chosen["severity"],
        "reason": f"Rule-based pick: '{chosen['family']}' is the family for {facts.get('kind') or 'this alert'} "
                  f"at {chosen['severity']}.",
        "title": title,
        "body": body,
        "unfilled_placeholders": _unfilled(title, body),
        "picked_by": "rules",
    }


def _extract_json(text: str) -> dict:
    text = (text or "").strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError(f"no JSON object in model reply: {text[:200]!r}")
    return json.loads(m.group(0))


def _create_with_retry(client, retries: int = 1, **kwargs):
    """Free OpenRouter models are often rate limited upstream (429): back off and retry briefly."""
    import time
    from openai import RateLimitError

    for attempt in range(retries + 1):
        try:
            return client.chat.completions.create(**kwargs)
        except RateLimitError:
            if attempt == retries:
                raise
            time.sleep(3)


def ai_pick(cands: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    from openai import OpenAI

    cfg = load_config().get("ai", {})
    client = OpenAI(base_url=cfg.get("base_url", "https://openrouter.ai/api/v1"),
                    api_key=os.getenv("OPENROUTER_API_KEY"), max_retries=0)
    payload = {
        "incident_facts": facts,
        "candidate_templates": [
            {"id": c["id"], "product_family": c["family"], "severity": c["severity_text"],
             "title": c["name"], "body": c["body"]}
            for c in cands
        ],
    }
    schema_hint = json.dumps(TemplatePick.model_json_schema()["properties"])
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT
            + "\n\nReply with one JSON object only, no prose, with these keys: " + schema_hint},
        {"role": "user", "content": "Choose and fill the status page template for this incident.\n\n"
            + json.dumps(payload, ensure_ascii=False, indent=1)},
    ]
    errors = []
    for model in cfg.get("models", ["google/gemma-4-31b-it:free"]):
        try:
            resp = _create_with_retry(
                client,
                model=model, messages=messages, temperature=0.1,
                response_format={"type": "json_object"}, timeout=float(cfg.get("timeout_seconds", 60)),
                extra_headers={"HTTP-Referer": "http://127.0.0.1:5000", "X-Title": "NEXORA"},
            )
            pick = TemplatePick.model_validate(_extract_json(resp.choices[0].message.content))
        except Exception as e:  # noqa: BLE001 - try the next model, report all failures
            errors.append(f"{model}: {type(e).__name__}: {str(e)[:120]}")
            continue
        chosen = next((c for c in cands if c["id"] == pick.template_id), None)
        if not chosen:
            errors.append(f"{model}: chose unknown template id {pick.template_id!r}")
            continue
        return {
            "template_id": chosen["id"],
            "family": chosen["family"],
            "severity": chosen["severity"],
            "reason": pick.reason,
            "title": pick.title,
            "body": pick.body,
            "unfilled_placeholders": sorted(set(pick.unfilled_placeholders) | set(_unfilled(pick.title, pick.body))),
            "picked_by": f"AI ({model})",
        }
    raise RuntimeError("; ".join(errors) or "no model configured")


def recommend_template(cands: List[Dict[str, Any]], facts: Dict[str, Any],
                       use_ai: bool = True) -> Optional[Dict[str, Any]]:
    if not cands:
        return None
    note = ""
    if use_ai and os.getenv("OPENROUTER_API_KEY"):
        try:
            return ai_pick(cands, facts)
        except Exception as e:  # noqa: BLE001 - any failure falls back to rules, reported to the user
            log.warning("AI template pick failed: %s", e)
            note = f"AI model unavailable ({str(e)[:200]}); used rule-based pick."
    elif use_ai:
        note = "OPENROUTER_API_KEY not set in .env; used rule-based pick."
    out = rule_based_pick(cands, facts)
    if note:
        out["note"] = note
    return out
