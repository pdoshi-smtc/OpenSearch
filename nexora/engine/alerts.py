"""
JSM alerts: fetch via API key, extract alert start time / VPLMN / error type, validate.

Alert messages look like:
  kibana: VPLMN DOWN -Hi3G Access AB [MVNO-EU - Lost-Service] - Radius Terminated sessions increase | ...
  kibana: VPLMN DOWN - Orange France [ Diameter/Sigtran  - System failure / Unable to comply ] | ...
  kibana: ROAMING PARTNER DOWN - SPARKLE [ Diameter/Sigtran  - System failure / Unable to comply ] | ...
"""
import json
import logging
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import requests
from requests.auth import HTTPBasicAuth

from .settings import load_config, root_path

log = logging.getLogger("nexora.alerts")

DEFAULT_ALERTS_ENDPOINT = "/gateway/api/jsm/ops/web/3a7467b6-6c2f-4bfc-a2d9-21020a74bee4/v1/alerts"

ALERT_RE = re.compile(
    r"(?P<kind>VPLMN\s+DOWN|ROAMING\s+PARTNER\s+DOWN)\s*-\s*"
    r"(?P<name>[^\[\]]+?)\s*"
    r"\[\s*(?P<scope>[^\]]*?)\s+-\s+(?P<error>[^\]]+?)\s*\]",
    re.IGNORECASE,
)


class JSMError(RuntimeError):
    pass


# ─────────────────────────────────────────────────────────────────────────────
# Fetching
# ─────────────────────────────────────────────────────────────────────────────
class JSMAlertClient:
    """Thin client for the JSM Ops alerts API (email + API token)."""

    def __init__(self) -> None:
        self.email = os.getenv("JIRA_USER_EMAIL")
        self.token = os.getenv("JIRA_API_TOKEN")
        self.base = (os.getenv("JIRA_BASE_URL") or "https://sierrawireless.atlassian.net").rstrip("/")
        self.endpoint = os.getenv("JSM_ALERTS_ENDPOINT") or DEFAULT_ALERTS_ENDPOINT
        if not self.email or not self.token:
            raise JSMError("Set JIRA_USER_EMAIL and JIRA_API_TOKEN in .env to fetch JSM alerts.")
        self.session = requests.Session()
        self.session.auth = HTTPBasicAuth(self.email, self.token)
        self.session.headers.update({"Accept": "application/json"})

    def _get(self, path: str = "", params: Optional[dict] = None) -> dict:
        url = f"{self.base}{self.endpoint}{path}"
        try:
            r = self.session.get(url, params=params, timeout=30)
        except requests.RequestException as e:
            raise JSMError(f"JSM request failed: {e}") from e
        if r.status_code == 401:
            raise JSMError("JSM rejected the credentials (HTTP 401). Renew JIRA_API_TOKEN, or set "
                           "JSM_ALERT_API_KEY (integration API key) in .env.")
        if r.status_code != 200:
            raise JSMError(f"JSM returned HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def list_alerts(self, limit: int = 100, query: Optional[str] = None) -> List[dict]:
        out: List[dict] = []
        offset = 0
        page = min(limit, 100)
        while len(out) < limit:
            params = {"sort": "insertedAt", "limit": page, "offset": offset,
                      "applyVisibilityFilter": "false"}
            if query:
                params["query"] = query
            data = self._get(params=params)
            vals = data.get("values") or []
            out.extend(vals)
            if len(vals) < page:
                break
            offset += page
        return out[:limit]

    def find_by_tiny_id(self, tiny_id: str, scan_limit: int = 500) -> Optional[dict]:
        tiny_id = str(tiny_id).strip()
        # Try a server-side query first; always confirm client side.
        try:
            for a in self.list_alerts(limit=20, query=f"tinyId:{tiny_id}"):
                if str(a.get("tinyId")) == tiny_id:
                    return a
        except JSMError as e:
            log.info("JSM query filter not accepted (%s); scanning recent alerts", e)
        for a in self.list_alerts(limit=scan_limit):
            if str(a.get("tinyId")) == tiny_id:
                return a
        return None


class JSMIntegrationClient:
    """
    JSM Ops integration API with an API key (Authorization: GenieKey <key>).
    Set JSM_ALERT_API_KEY in .env (API integration key from JSM > Operations > Integrations).
    """

    def __init__(self) -> None:
        self.key = os.getenv("JSM_ALERT_API_KEY")
        self.base = (os.getenv("JSM_OPS_API_URL") or "https://api.atlassian.com/jsm/ops/integration").rstrip("/")
        if not self.key:
            raise JSMError("JSM_ALERT_API_KEY is not set.")
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "Authorization": f"GenieKey {self.key}"})

    def _get(self, path: str, params: Optional[dict] = None) -> dict:
        try:
            r = self.session.get(f"{self.base}{path}", params=params, timeout=30)
        except requests.RequestException as e:
            raise JSMError(f"JSM request failed: {e}") from e
        if r.status_code == 404:
            return {}
        if r.status_code != 200:
            raise JSMError(f"JSM returned HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def list_alerts(self, limit: int = 100, query: Optional[str] = None) -> List[dict]:
        out: List[dict] = []
        offset = 0
        while len(out) < limit:
            params = {"limit": min(100, limit - len(out)), "offset": offset, "sort": "createdAt", "order": "desc"}
            if query:
                params["query"] = query
            vals = self._get("/v2/alerts", params).get("data") or []
            out.extend(vals)
            if len(vals) < params["limit"]:
                break
            offset += len(vals)
        return out[:limit]

    def find_by_tiny_id(self, tiny_id: str, scan_limit: int = 500) -> Optional[dict]:
        data = self._get(f"/v2/alerts/{tiny_id}", {"identifierType": "tiny"}).get("data")
        return data or None


def make_jsm_client():
    """API key (integration) if configured, else email + API token."""
    if os.getenv("JSM_ALERT_API_KEY"):
        return JSMIntegrationClient()
    return JSMAlertClient()


def load_cached_alerts() -> List[dict]:
    """Alerts already exported by scripts/extract_alerts_data.py (offline fallback)."""
    path = root_path("data", "alerts.json")
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return (json.load(f) or {}).get("alerts", []) or []


def get_alert(tiny_id: str, use_live: bool = True) -> Dict[str, Any]:
    """Return {'alert': dict|None, 'source': 'jsm'|'cache', 'note': str}."""
    note = ""
    if use_live:
        try:
            a = make_jsm_client().find_by_tiny_id(tiny_id)
            if a:
                return {"alert": a, "source": "jsm", "note": ""}
            note = f"tinyId {tiny_id} not found in recent JSM alerts; checked local cache."
        except JSMError as e:
            note = f"Live JSM fetch failed ({e}); used local cache."
    for a in load_cached_alerts():
        if str(a.get("tinyId")) == str(tiny_id).strip():
            return {"alert": a, "source": "cache", "note": note}
    return {"alert": None, "source": "none", "note": note or f"tinyId {tiny_id} not found."}


def list_incident_alerts(limit: int = 100, use_live: bool = True) -> Dict[str, Any]:
    """Recent alerts that NEXORA can analyse (VPLMN / roaming partner down)."""
    note = ""
    alerts: List[dict] = []
    source = "jsm"
    if use_live:
        try:
            alerts = make_jsm_client().list_alerts(limit=limit)
        except JSMError as e:
            note = f"Live JSM fetch failed ({e}); showing local cache."
    if not alerts:
        alerts, source = load_cached_alerts(), "cache"
    rows = []
    for a in alerts:
        facts = extract_alert_facts(a)
        if facts.kind:
            rows.append(asdict(facts))
    return {"alerts": rows, "source": source, "note": note}


# ─────────────────────────────────────────────────────────────────────────────
# Extraction
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class AlertFacts:
    tiny_id: str = ""
    alert_id: str = ""
    message: str = ""
    status: str = ""
    priority: str = ""
    source: str = ""
    kind: str = ""                 # "VPLMN DOWN" | "ROAMING PARTNER DOWN" | ""
    target_type: str = ""          # "vplmn" | "roaming_partner"
    vplmn: str = ""                # network name (or partner name for partner alerts)
    scope: str = ""                # "MVNO-EU" | "MVNO-US" | "Diameter/Sigtran"
    error_type: str = ""           # "Lost-Service", "System failure / Unable to comply"
    start_time_utc: str = ""       # ISO, UTC
    created_readable: str = ""


def _ms_to_utc(ms: Any) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def alert_start_time(alert: dict) -> Optional[datetime]:
    """Alert start = createdAt (epoch ms); falls back to the readable string."""
    raw = alert.get("createdAt")
    if isinstance(raw, str) and "T" in raw:  # ISO string (integration API)
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            pass
    dt = _ms_to_utc(raw)
    if dt:
        return dt
    s = str(alert.get("createdAt_readable") or "").replace(" UTC", "").strip()
    try:
        return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _clean(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def extract_alert_facts(alert: dict) -> AlertFacts:
    msg = alert.get("message") or ""
    f = AlertFacts(
        tiny_id=str(alert.get("tinyId") or ""),
        alert_id=str(alert.get("id") or ""),
        message=msg,
        status=str(alert.get("status") or ""),
        priority=str(alert.get("priority") or ""),
        source=str(alert.get("source") or ""),
    )
    st = alert_start_time(alert)
    if st:
        f.start_time_utc = st.strftime("%Y-%m-%dT%H:%M:%SZ")
        f.created_readable = st.strftime("%Y-%m-%d %H:%M:%S UTC")
    m = ALERT_RE.search(msg)
    if m:
        kind = _clean(m.group("kind")).upper()
        f.kind = kind
        f.target_type = "roaming_partner" if kind.startswith("ROAMING") else "vplmn"
        f.vplmn = _clean(m.group("name")).strip(" -")
        f.scope = _clean(m.group("scope"))
        f.error_type = _clean(m.group("error"))
    return f


# ─────────────────────────────────────────────────────────────────────────────
# Validation
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class ValidationResult:
    ok: bool
    checks: List[Dict[str, str]] = field(default_factory=list)
    profile: Optional[Dict[str, Any]] = None   # resolved alert profile (indices, error values)


def resolve_profile(scope: str, error_type: str) -> Optional[Dict[str, Any]]:
    profiles = {k: v for k, v in load_config()["alert_profiles"].items() if not k.startswith("_")}
    for key, prof in profiles.items():
        if key.lower() == (scope or "").lower():
            values = None
            for ek, ev in prof.get("error_values", {}).items():
                if ek.lower() == (error_type or "").lower():
                    values = ev
            return {
                "profile_key": key,
                "indices": prof["indices"],
                "error_values": values or [error_type],
                "error_mapped": values is not None,
            }
    return None


def validate_alert_facts(f: AlertFacts, now: Optional[datetime] = None) -> ValidationResult:
    now = now or datetime.now(timezone.utc)
    checks: List[Dict[str, str]] = []
    ok = True

    def add(cid: str, label: str, status: str, detail: str) -> None:
        nonlocal ok
        if status == "fail":
            ok = False
        checks.append({"id": cid, "label": label, "status": status, "detail": detail})

    if f.kind:
        add("pattern", "Alert format recognised", "ok", f"{f.kind} alert.")
    else:
        add("pattern", "Alert format recognised", "fail",
            "Message is not a 'VPLMN DOWN' / 'ROAMING PARTNER DOWN' alert, so there is no VPLMN to query.")

    if f.vplmn:
        add("vplmn", "VPLMN extracted", "ok", f.vplmn)
    else:
        add("vplmn", "VPLMN extracted", "fail", "No VPLMN / partner name found in the message.")

    if f.error_type:
        add("error_type", "Error type extracted", "ok", f"{f.error_type} (scope {f.scope or 'n/a'})")
    else:
        add("error_type", "Error type extracted", "fail", "No error type found in the [scope - error] block.")

    start = None
    if f.start_time_utc:
        start = datetime.strptime(f.start_time_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if not start:
        add("start_time", "Alert start time", "fail", "createdAt missing or unreadable.")
    elif start > now + timedelta(minutes=5):
        add("start_time", "Alert start time", "fail", f"{f.created_readable} is in the future.")
    elif now - start > timedelta(days=30):
        add("start_time", "Alert start time", "warn",
            f"{f.created_readable} is more than 30 days old; OpenSearch may no longer hold that data.")
    else:
        add("start_time", "Alert start time", "ok", f.created_readable)

    profile = None
    if f.kind:
        profile = resolve_profile(f.scope, f.error_type)
        if not profile:
            add("profile", "Query profile", "fail",
                f"No index mapping for scope '{f.scope}'. Add it under alert_profiles in nexora_config.json.")
        elif not profile["error_mapped"]:
            add("profile", "Query profile", "warn",
                f"Error '{f.error_type}' has no mapping; querying result_detail = '{f.error_type}' as written.")
        else:
            add("profile", "Query profile", "ok", f"Indices {profile['indices']}")

    if f.status and f.status.lower() != "open":
        add("status", "Alert status", "warn", f"Alert is '{f.status}', not open.")
    elif f.status:
        add("status", "Alert status", "ok", "open")

    return ValidationResult(ok=ok, checks=checks, profile=profile)
