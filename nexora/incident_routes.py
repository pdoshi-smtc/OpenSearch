"""
NEXORA incident workflow endpoints (registered on the nexora blueprint).

  GET  /nexora/incident             -> page
  GET  /nexora/api/alerts           -> recent VPLMN / roaming-partner-down alerts from JSM
  POST /nexora/api/analyze          -> full analysis for one tinyId
  POST /nexora/api/approve          -> record the engineer's approval (does NOT publish anything)
  GET  /nexora/api/config           -> thresholds + template source, for display
"""
import json
import os
from datetime import datetime, timezone

from flask import jsonify, render_template, request

from .engine import severity, templates
from .engine.alerts import list_incident_alerts
from .engine.pipeline import run_analysis, to_markdown
from .engine.settings import reload_config, root_path
from .routes import nexora_bp

APPROVALS_LOG = root_path("data", "nexora_approvals.jsonl")


@nexora_bp.route("/incident")
def incident_page():
    return render_template("incident.html")


@nexora_bp.route("/api/alerts", methods=["GET"])
def api_alerts():
    live = request.args.get("source", "jsm") != "cache"
    return jsonify(list_incident_alerts(limit=int(request.args.get("limit", 100)), use_live=live))


@nexora_bp.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(force=True, silent=True) or {}
    tiny_id = str(data.get("tiny_id") or "").strip()
    manual_alert = data.get("manual_alert") if data.get("alert_source") == "manual" else None
    if not tiny_id and not (manual_alert and manual_alert.get("vplmn")):
        return jsonify({"ok": False, "error": "Enter a tinyId, or the VPLMN for a manual alert."}), 400

    def as_int(v):
        try:
            return int(str(v).strip()) if v is not None and str(v).strip() != "" else None
        except ValueError:
            return None

    reload_config()  # pick up threshold edits without restarting
    result = run_analysis(
        tiny_id=tiny_id,
        mode=data.get("mode") if data.get("mode") in ("snapshot", "manual") else "browser",
        use_live_jsm=data.get("alert_source", "jsm") != "cache",
        use_ai=bool(data.get("use_ai", True)),
        jsm_ticket=(data.get("jsm_ticket") or "").strip() or None,
        wait_for_login_seconds=int(data.get("wait_for_login_seconds", 0)),
        manual_iccids=as_int(data.get("manual_iccids")),
        duration_minutes=as_int(data.get("duration_minutes")),
        manual_alert=manual_alert,
        country=data.get("country"),
    )
    result["markdown"] = to_markdown(result)
    return jsonify(result)


@nexora_bp.route("/api/approve", methods=["POST"])
def api_approve():
    """Log that an engineer reviewed the draft. Publishing on Statuspage stays a manual step."""
    data = request.get_json(force=True, silent=True) or {}
    rec = {
        "at": datetime.now(timezone.utc).isoformat(),
        "tiny_id": data.get("tiny_id"),
        "decision": data.get("decision"),  # approved | rejected
        "engineer": data.get("engineer"),
        "template_id": data.get("template_id"),
        "severity": data.get("severity"),
        "title": data.get("title"),
        "body": data.get("body"),
    }
    os.makedirs(os.path.dirname(APPROVALS_LOG), exist_ok=True)
    with open(APPROVALS_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return jsonify({"ok": True})


@nexora_bp.route("/api/config", methods=["GET"])
def api_config():
    reload_config()
    return jsonify({
        "thresholds": severity.thresholds_table(),
        "template_source": templates.template_source(),
        "template_count": len(templates.load_templates()),
        "ai_enabled": bool(os.getenv("OPENROUTER_API_KEY")),
    })
