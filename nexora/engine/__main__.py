"""
CLI:  python -m nexora.engine --tiny-id 65928
      python -m nexora.engine --tiny-id 992744 --snapshot --cache-only
      python -m nexora.engine --list
"""
import argparse
import json
import sys

from .alerts import list_incident_alerts
from .pipeline import run_analysis, to_markdown


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nexora", description="NEXORA incident analysis")
    ap.add_argument("--tiny-id", help="JSM alert tinyId to analyse")
    ap.add_argument("--list", action="store_true", help="List recent VPLMN / partner-down alerts")
    ap.add_argument("--snapshot", action="store_true", help="Use data/data.json instead of live OpenSearch")
    ap.add_argument("--cache-only", action="store_true", help="Use data/alerts.json instead of the JSM API")
    ap.add_argument("--no-ai", action="store_true", help="Rule-based template pick only")
    ap.add_argument("--ticket", help="JSM ticket key (e.g. GNOC-12345) to put in the template")
    ap.add_argument("--wait-login", type=int, default=180,
                    help="Seconds to wait for you to log in to OpenSearch in Chrome (default 180)")
    ap.add_argument("--iccids", type=int, help="Manual mode: impacted device (ICCID) count; skips OpenSearch")
    ap.add_argument("--duration", type=int, help="Impact duration in minutes")
    ap.add_argument("--country", help="Country for the template, e.g. Sweden")
    ap.add_argument("--vplmn", help="Manual alert: VPLMN name (when JSM cannot be used)")
    ap.add_argument("--error", default="Lost-Service", help="Manual alert: error type")
    ap.add_argument("--scope", default="MVNO-EU", help="Manual alert: MVNO-EU, MVNO-US or Diameter/Sigtran")
    ap.add_argument("--start", help="Manual alert: start time UTC 'YYYY-MM-DD HH:MM'")
    ap.add_argument("--json", action="store_true", help="Print raw JSON instead of a report")
    a = ap.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if a.list:
        res = list_incident_alerts(limit=100, use_live=not a.cache_only)
        if res["note"]:
            print(res["note"])
        for r in res["alerts"]:
            print(f"{r['tiny_id']:>8}  {r['created_readable']}  {r['vplmn']}  [{r['scope']} - {r['error_type']}]")
        return 0
    if not a.tiny_id and not a.vplmn:
        ap.error("--tiny-id, --vplmn or --list is required")
    manual_alert = ({"vplmn": a.vplmn, "error_type": a.error, "scope": a.scope, "start_time_utc": a.start or ""}
                    if a.vplmn else None)

    r = run_analysis(
        tiny_id=a.tiny_id,
        mode="manual" if a.iccids is not None else ("snapshot" if a.snapshot else "browser"),
        manual_iccids=a.iccids, duration_minutes=a.duration, manual_alert=manual_alert, country=a.country,
        use_live_jsm=not a.cache_only, use_ai=not a.no_ai, jsm_ticket=a.ticket,
        wait_for_login_seconds=a.wait_login,
    )
    print(json.dumps(r, indent=2, default=str) if a.json else to_markdown(r))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
