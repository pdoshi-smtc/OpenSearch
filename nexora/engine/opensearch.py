"""
Impact query: distinct ICCIDs for a VPLMN + error type in the alert time window.

Backend:
  * BrowserBackend  - drives the user's pre-logged-in OpenSearch Dashboards in Chrome and sends
                      the query through the Dev Tools console proxy (/api/console/proxy), exactly
                      what Dev Tools does when you press "play". No credentials are handled here:
                      the request rides on the browser's own login session.
"""
import json
import logging
import os
import subprocess
import sys
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

from .settings import load_config, root_path

log = logging.getLogger("nexora.opensearch")


class OpenSearchError(RuntimeError):
    pass


class NotLoggedInError(OpenSearchError):
    pass


@dataclass
class ImpactQuery:
    target_type: str          # "vplmn" | "roaming_partner"
    target_name: str
    error_values: List[str]
    indices: str
    start: datetime           # naive UTC
    end: datetime             # naive UTC


# ─────────────────────────────────────────────────────────────────────────────
# Query building
# ─────────────────────────────────────────────────────────────────────────────
def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def build_filter(q: ImpactQuery) -> Dict[str, Any]:
    os_cfg = load_config()["opensearch"]
    target_field = os_cfg["roaming_partner_field"] if q.target_type == "roaming_partner" else os_cfg["vplmn_field"]
    return {
        "bool": {
            "filter": [
                {"match_phrase": {target_field: q.target_name}},
                {"bool": {
                    "should": [{"match_phrase": {os_cfg["result_field"]: v}} for v in q.error_values],
                    "minimum_should_match": 1,
                }},
                {"range": {os_cfg["timestamp_field"]: {"gte": _fmt(q.start), "lt": _fmt(q.end)}}},
            ]
        }
    }


def build_summary_body(q: ImpactQuery) -> Dict[str, Any]:
    os_cfg = load_config()["opensearch"]
    aggs: Dict[str, Any] = {
        "impacted_iccids": {"cardinality": {"field": os_cfg["iccid_field"], "precision_threshold": 40000}},
    }
    for name, fld in os_cfg["breakdown_fields"].items():
        aggs[name] = {"terms": {"field": fld, "size": 15}}
    return {"size": 0, "track_total_hits": True, "query": build_filter(q), "aggs": aggs}


def build_exact_body(q: ImpactQuery, after: Optional[dict] = None) -> Dict[str, Any]:
    os_cfg = load_config()["opensearch"]
    comp: Dict[str, Any] = {
        "size": os_cfg.get("exact_count_page_size", 10000),
        "sources": [{"iccid": {"terms": {"field": os_cfg["iccid_field"]}}}],
    }
    if after:
        comp["after"] = after
    return {"size": 0, "query": build_filter(q), "aggs": {"iccids": {"composite": comp}}}


def devtools_text(q: ImpactQuery) -> str:
    """The query as you would paste it into OpenSearch Dev Tools."""
    return f"GET {q.indices}/_search\n" + json.dumps(build_summary_body(q), indent=2)


# ─────────────────────────────────────────────────────────────────────────────
# Active-device count (GNOC "impacted device count" query)
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class ActiveDeviceQuery:
    target_type: str          # "vplmn" | "roaming_partner"
    target_name: str
    result_value: str         # exact doc.result_detail.keyword, e.g. "Lost-Service"
    start: datetime           # naive UTC: alert start - minutes_before_alert
    end: datetime             # naive UTC: alert start + minutes_after_alert


def active_result_value(error_type: str) -> str:
    """Alert error type -> the exact result_detail value ("Lost-Service", "System failure / Unable to comply")."""
    values = load_config()["active_device_count"]["result_values"]
    e = (error_type or "").strip().lower()
    for k, v in values.items():
        if k.lower() == e:
            return v
    if "lost" in e:
        return values.get("lost-service", "Lost-Service")
    if "system failure" in e or "unable to comply" in e:
        return values.get("system failure / unable to comply", "System failure / Unable to comply")
    return error_type


def _active_filter(q: ActiveDeviceQuery) -> Dict[str, Any]:
    c = load_config()["active_device_count"]
    target_field = c["roaming_partner_field"] if q.target_type == "roaming_partner" else c["vplmn_field"]
    return {"bool": {"filter": [
        {"match_phrase": {c["sim_status_field"]: c["sim_status_value"]}},
        {"match_phrase": {target_field: q.target_name}},
        {"match_phrase": {c["result_field"]: q.result_value}},
        {"range": {load_config()["opensearch"]["timestamp_field"]: {"gte": _fmt(q.start), "lte": _fmt(q.end)}}},
    ]}}


def build_active_body(q: ActiveDeviceQuery) -> Dict[str, Any]:
    """The GNOC Dev Tools query (per service type unique devices), shown to the engineer."""
    c = load_config()["active_device_count"]
    unique = {"cardinality": {"field": load_config()["opensearch"]["iccid_field"], "precision_threshold": 40000}}
    return {
        "size": 0,
        "track_total_hits": False,
        "query": _active_filter(q),
        "aggs": {
            "by_service_type": {
                "terms": {"field": c["service_type_field"], "size": 100},
                "aggs": {"unique_device_count": unique},
            },
        },
    }


def active_devtools_text(q: ActiveDeviceQuery) -> str:
    return f"GET {load_config()['active_device_count']['indices']}/_search\n" + json.dumps(build_active_body(q), indent=2)


def window_summary(by_type: List[List[Any]], q: ActiveDeviceQuery) -> Dict[str, Any]:
    """One window's result. by_type: [[service_type, unique_devices, events], ...].
    The window's device count is the sum of the per-service-type counts."""
    return {
        "total_devices": sum(n for _, n, _ in by_type),
        "by_service_type": sorted(by_type, key=lambda x: -x[1]),
        "window_utc": [q.start.strftime("%Y-%m-%d %H:%M"), q.end.strftime("%Y-%m-%d %H:%M")],
        "devtools": active_devtools_text(q),
    }


# Keynotes query: the GNOC "unique ICCIDs + top 10 ICCIDs" query over the whole incident window,
# plus breakdowns used to fill the ticket key notes (VPLMN share, countries, device types, ...).
KEYNOTE_TRAFFIC_TYPES = [            # index prefix -> traffic type shown in the key notes
    ("radius-", "Radius"), ("hlr-hpe-notif-diameter-", "Diameter"), ("hlr-hpe-notif-sigtran-", "Sigtran"),
    ("ussd-", "USSD"), ("vssf-", "VSSF"), ("sms-", "SMS"), ("mss-", "MSS"),
]


def build_keynotes_body(q: ActiveDeviceQuery) -> Dict[str, Any]:
    c = load_config()["active_device_count"]
    iccid = load_config()["opensearch"]["iccid_field"]
    ts = load_config()["opensearch"]["timestamp_field"]
    unique = {"unique": {"cardinality": {"field": iccid, "precision_threshold": 40000}}}

    def by(field: str, size: int) -> Dict[str, Any]:
        return {"terms": {"field": field, "size": size}, "aggs": unique}

    # Query: only ACTIVE + the error (and the time window) -> the key-notes Device Count.
    # The VPLMN / partner filter applies only inside "target", which fills the other key-note lines.
    filters = _active_filter(q)["bool"]["filter"]
    target_filter, query_filters = filters[1], [filters[0], filters[2], filters[3]]
    return {
        "size": 0,
        "track_total_hits": False,
        "query": {"bool": {"filter": query_filters}},
        "aggs": {
            "device_count": {"cardinality": {"field": iccid, "precision_threshold": 40000}},
            "device_count_by_type": by(c["service_type_field"], 100),
            "target": {"filter": target_filter, "aggs": {
            "total_unique_iccid_count": {"cardinality": {"field": iccid, "precision_threshold": 40000}},
            "top_10_unique_iccids": {
                "terms": {"field": iccid, "size": 10, "order": {"_key": "asc"}},
                "aggs": {
                    "country_name": {"terms": {"field": "doc.country_name.keyword", "size": 1}},
                    "vplmn": {"terms": {"field": "doc.vplmn.keyword", "size": 1}},
                    "roaming_partner": {"terms": {"field": c["roaming_partner_field"], "size": 1}},
                    "service_type": {"terms": {"field": c["service_type_field"], "size": 1}},
                },
            },
            "vplmns": by(c["vplmn_field"], 20),
            "countries": by("doc.country_name.keyword", 20),
            "roaming_partners": by(c["roaming_partner_field"], 10),
            "customers": by("doc.customer_name.keyword", 10),
            "service_types": by(c["service_type_field"], 50),
            "procedures": {"terms": {"field": "doc.procedure.keyword", "size": 10}},
            "indices": {"terms": {"field": "_index", "size": 50}},
            "first_event": {"min": {"field": ts}},
            "last_event": {"max": {"field": ts}},
            }},
        },
    }


def keynotes_devtools_text(q: ActiveDeviceQuery) -> str:
    return f"GET {load_config()['active_device_count']['indices']}/_search\n" + json.dumps(build_keynotes_body(q), indent=2)


def parse_keynotes(res: Dict[str, Any], q: ActiveDeviceQuery) -> Dict[str, Any]:
    """Raw keynote facts from the keynotes query response."""
    top = res.get("aggregations", {})
    a = top.get("target", {})          # the alert's VPLMN / partner only

    def rows(name: str, aggs: Optional[Dict[str, Any]] = None) -> List[List[Any]]:
        a = aggs if aggs is not None else top.get("target", {})
        return [[b["key"], int(b.get("unique", {}).get("value", b.get("doc_count", 0)))]
                for b in a.get(name, {}).get("buckets", []) if str(b.get("key", "")).strip()]

    def first(b: Dict[str, Any], name: str) -> str:
        bk = b.get(name, {}).get("buckets", [])
        return bk[0]["key"] if bk else ""

    traffic: List[str] = []
    for b in a.get("indices", {}).get("buckets", []):
        t = next((label for prefix, label in KEYNOTE_TRAFFIC_TYPES if b["key"].startswith(prefix)), b["key"])
        if t not in traffic:
            traffic.append(t)

    def ts(name: str) -> str:
        v = a.get(name, {})
        return (v.get("value_as_string") or "")[:19] if v.get("value") is not None else ""

    return {
        "window_utc": [q.start.strftime("%Y-%m-%d %H:%M"), q.end.strftime("%Y-%m-%d %H:%M")],
        "result_value": q.result_value,
        "total_unique_iccids": int(a.get("total_unique_iccid_count", {}).get("value", 0)),
        # Device Count: ACTIVE + error only (all VPLMNs / partners)
        "device_count": int(top.get("device_count", {}).get("value", 0)),
        "device_count_by_type": rows("device_count_by_type", top),
        "sample_iccids": [{"iccid": b["key"], "country": first(b, "country_name"), "vplmn": first(b, "vplmn"),
                           "roaming_partner": first(b, "roaming_partner"), "service_type": first(b, "service_type")}
                          for b in a.get("top_10_unique_iccids", {}).get("buckets", [])],
        "vplmns": rows("vplmns"),
        "countries": rows("countries"),
        "roaming_partners": rows("roaming_partners"),
        "customers": rows("customers"),
        "service_types": rows("service_types"),
        "procedures": [b["key"] for b in a.get("procedures", {}).get("buckets", []) if b.get("key")],
        "traffic_types": traffic,
        "first_event_utc": ts("first_event"),
        "last_event_utc": ts("last_event"),
        "devtools": keynotes_devtools_text(q),
    }


# Fault side (VPLMN vs roaming partner): Lost-Service EVENTS on ACTIVE SIMs, no VPLMN/partner filter,
# top VPLMNs split by roaming partner, in the alert window and in the same window one day earlier.
@dataclass
class FaultSideQuery:
    indices: str
    result_value: str
    start: datetime
    end: datetime
    vplmns: Optional[List[str]] = None   # baseline: count exactly these VPLMNs (the alert window's top N)


def build_fault_body(q: FaultSideQuery) -> Dict[str, Any]:
    c = load_config()["active_device_count"]
    f = load_config().get("fault_side", {})
    top = int(f.get("top_vplmns", 10))
    vplmn_terms: Dict[str, Any] = {"field": c["vplmn_field"], "size": top}
    if q.vplmns is not None:
        vplmn_terms = {"field": c["vplmn_field"], "size": max(len(q.vplmns), 1), "include": q.vplmns or ["-"]}
    partners = {"terms": {"field": c["roaming_partner_field"], "size": int(f.get("partners_per_vplmn", 20))}}
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [
            {"match_phrase": {c["sim_status_field"]: c["sim_status_value"]}},
            {"match_phrase": {c["result_field"]: q.result_value}},
            {"range": {load_config()["opensearch"]["timestamp_field"]: {"gte": _fmt(q.start), "lte": _fmt(q.end)}}},
        ]}},
        "aggs": {
            "by_vplmn": {"terms": vplmn_terms, "aggs": {"by_partner": partners}},
            "by_partner": {"terms": {"field": c["roaming_partner_field"], "size": 100}},
            "timeline": {"date_histogram": {"field": load_config()["opensearch"]["timestamp_field"],
                                            "fixed_interval": f.get("timeline_interval", "1m"),
                                            "min_doc_count": 0,
                                            "extended_bounds": {"min": _fmt(q.start), "max": _fmt(q.end)}}},
        },
    }


def fault_devtools_text(q: FaultSideQuery) -> str:
    return f"GET {q.indices}/_search\n" + json.dumps(build_fault_body(q), indent=2)


def parse_fault(res: Dict[str, Any], q: FaultSideQuery) -> Dict[str, Any]:
    a = res.get("aggregations", {})
    total = res.get("hits", {}).get("total", {})
    return {
        "window_utc": [q.start.strftime("%Y-%m-%d %H:%M"), q.end.strftime("%Y-%m-%d %H:%M")],
        "total_events": total.get("value", 0) if isinstance(total, dict) else int(total or 0),
        "vplmns": {b["key"]: {"count": b["doc_count"],
                              "partners": {p["key"]: p["doc_count"] for p in b.get("by_partner", {}).get("buckets", [])}}
                   for b in a.get("by_vplmn", {}).get("buckets", [])},
        "partners": {b["key"]: b["doc_count"] for b in a.get("by_partner", {}).get("buckets", [])},
        "timeline": [[(b.get("key_as_string") or "")[:16], b["doc_count"]]
                     for b in a.get("timeline", {}).get("buckets", [])],
        "devtools": fault_devtools_text(q),
    }


def compare_active(today: Dict[str, Any], q: ActiveDeviceQuery,
                   baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Impacted devices = |alert-window device count - same window one day earlier|."""
    out: Dict[str, Any] = {"result_value": q.result_value, "alert_window": today}
    if baseline is None:
        out["impacted_devices"] = today["total_devices"]
        out["impacted_by_service_type"] = [[t, n] for t, n, _ in today["by_service_type"]]
        out["method"] = "alert window count (no previous-day baseline)"
        return out
    diff = today["total_devices"] - baseline["total_devices"]
    now_t = {t: n for t, n, _ in today["by_service_type"]}
    before = {t: n for t, n, _ in baseline["by_service_type"]}
    per_type = [[t, abs(now_t.get(t, 0) - before.get(t, 0))] for t in set(now_t) | set(before)]
    out.update({
        "previous_day_window": baseline,
        "count_difference": diff,
        "impacted_devices": abs(diff),
        "impacted_by_service_type": sorted((x for x in per_type if x[1]), key=lambda x: -x[1]),
        "method": "absolute difference between the alert window count and the same window one day earlier",
    })
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Browser backend (Chrome DevTools Protocol)
# ─────────────────────────────────────────────────────────────────────────────
def _cdp_alive(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


def ensure_chrome(open_url: Optional[str] = None) -> int:
    """Start NEXORA's Chrome (own profile, remote debugging on) if it is not running."""
    cfg = load_config()["chrome"]
    port = int(cfg["cdp_port"])
    if _cdp_alive(port):
        return port
    exe = cfg["executable"]
    if not os.path.isfile(exe):
        raise OpenSearchError(f"Chrome not found at {exe}. Fix chrome.executable in nexora_config.json.")
    profile = cfg["profile_dir"]
    if not os.path.isabs(profile):
        profile = root_path(profile)
    os.makedirs(profile, exist_ok=True)
    args = [exe, f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
            "--no-first-run", "--no-default-browser-check"]
    if open_url:
        args.append(open_url)
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen(args, creationflags=flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(40):
        if _cdp_alive(port):
            return port
        time.sleep(0.5)
    raise OpenSearchError(
        f"Chrome did not open its debugging port {port}. Close any Chrome window that uses the NEXORA "
        "profile and try again.")


_FETCH_JS = """
(async () => {
  try {
    const r = await fetch(%(url)s, {
      method: 'POST',
      credentials: 'include',
      headers: {'Content-Type': 'application/json', 'osd-xsrf': 'true', 'kbn-xsrf': 'true'},
      body: %(body)s,
    });
    return JSON.stringify({status: r.status, contentType: r.headers.get('content-type') || '',
                           text: await r.text()});
  } catch (e) {
    return JSON.stringify({status: 0, contentType: '', text: String(e)});
  }
})()
"""


# Logs in the way the Dashboards login form does: POST <base>/auth/login from inside the page, so
# the session cookie lands in this Chrome profile. Returns the HTTP status (200 = logged in).
_LOGIN_JS = """
(async () => {
  try {
    const r = await fetch(%(url)s, {
      method: 'POST',
      credentials: 'include',
      headers: {'Content-Type': 'application/json', 'osd-xsrf': 'true'},
      body: JSON.stringify({username: %(user)s, password: %(password)s}),
    });
    return r.status;
  } catch (e) {
    return 0;
  }
})()
"""


def _login_credentials() -> Tuple[str, str]:
    """OPENSEARCH_USERNAME / OPENSEARCH_PASSWORD (both empty = log in by hand).
    Read from .env on every login, so a long-running Flask server picks up edits to .env
    (load_dotenv never overwrites a variable it already set, even an empty one)."""
    values: Dict[str, Optional[str]] = {}
    try:
        from dotenv import dotenv_values
        values = dotenv_values(root_path(".env"))
    except ImportError:
        pass
    user = values.get("OPENSEARCH_USERNAME") or os.getenv("OPENSEARCH_USERNAME", "")
    password = values.get("OPENSEARCH_PASSWORD") or os.getenv("OPENSEARCH_PASSWORD", "")
    return (user or "").strip(), password or ""


class _CDPTab:
    """Minimal Chrome DevTools Protocol client for one tab (Runtime.evaluate / Page.navigate)."""

    def __init__(self, ws_url: str, timeout: float) -> None:
        try:
            import websocket  # websocket-client
        except ImportError as e:
            raise OpenSearchError("Missing package: pip install websocket-client") from e
        self.ws = websocket.create_connection(ws_url, timeout=timeout, suppress_origin=True)
        self._id = 0

    def call(self, method: str, params: Optional[dict] = None) -> dict:
        self._id += 1
        mid = self._id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise OpenSearchError(f"Chrome {method} failed: {msg['error']}")
                return msg.get("result", {})

    def evaluate(self, expression: str) -> Any:
        res = self.call("Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                             "returnByValue": True})
        if res.get("exceptionDetails"):
            raise OpenSearchError(f"Page script error: {res['exceptionDetails'].get('text')}")
        return res.get("result", {}).get("value")

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


class BrowserBackend:
    """
    Uses NEXORA's Chrome (own profile, remote debugging on port chrome.cdp_port). The OpenSearch
    login lives in that Chrome profile: sign in once and it is reused for every run.
    """
    name = "OpenSearch Dev Tools proxy in Chrome"

    def __init__(self, wait_for_login_seconds: int = 0) -> None:
        cfg = load_config()
        self.base = cfg["opensearch"]["dashboards_url"].rstrip("/")
        self.base_path = urlparse(self.base).path.rstrip("/")
        self.host = urlparse(self.base).netloc
        self.console_url = f"{self.base}/app/dev_tools#/console"
        self.timeout = float(cfg["chrome"].get("query_timeout_seconds", 90))
        self.wait_for_login = wait_for_login_seconds

    def _tab_ws(self, port: int) -> str:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
            tabs = [t for t in json.load(r) if t.get("type") == "page"]
        for t in tabs:
            if t.get("url", "").startswith(self.base):
                return t["webSocketDebuggerUrl"]
        for t in tabs:  # a tab that failed to load earlier shows the host as its title
            if self.host in t.get("title", ""):
                return t["webSocketDebuggerUrl"]
        req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new", method="PUT")
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)["webSocketDebuggerUrl"]

    def _page_state(self, tab: "_CDPTab") -> dict:
        raw = tab.evaluate("JSON.stringify({url: location.href, ready: document.readyState,"
                           " text: document.body ? document.body.innerText.slice(0, 300) : ''})")
        return json.loads(raw or "{}")

    def _wait_ready(self, tab: "_CDPTab") -> None:
        load_deadline = time.time() + 25          # always allow the page time to load
        deadline = time.time() + max(self.wait_for_login, 0)
        reloaded = False
        auto_login_tried = False
        while True:
            st = self._page_state(tab)
            url, text = st.get("url", ""), st.get("text", "")
            if not reloaded and (url in ("", "about:blank") or url.startswith("chrome-error://")):
                tab.call("Page.navigate", {"url": self.console_url})
                reloaded = True
                time.sleep(6)
                continue
            if url.startswith("chrome-error://"):
                if not reloaded:
                    tab.call("Page.navigate", {"url": self.console_url})
                    reloaded = True
                    time.sleep(6)
                    continue
                code = next((w for w in text.split() if w.startswith("ERR_")), "")
                raise OpenSearchError(
                    f"Chrome cannot reach OpenSearch ({code or 'network error'}). It is a VPC endpoint: "
                    "connect the company VPN, then retry.")
            loaded = st.get("ready") == "complete"
            if url.startswith(self.base) and loaded and "login" not in url.lower():
                return
            on_login_page = loaded and "/app/login" in url
            if on_login_page and not auto_login_tried:
                user, password = _login_credentials()
                if user and password:
                    # One attempt only, so a wrong password cannot lock the account.
                    auto_login_tried = True
                    # Give the freshly opened OpenSearch page time to settle before logging in.
                    delay = float(load_config()["chrome"].get("login_delay_seconds", 10))
                    log.info("OpenSearch login page open; waiting %.0f s before entering credentials", delay)
                    time.sleep(delay)
                    if "/app/login" not in self._page_state(tab).get("url", ""):
                        continue  # the page moved on by itself (already logged in)
                    status = tab.evaluate(_LOGIN_JS % {
                        "url": json.dumps(f"{self.base_path}/auth/login"),
                        "user": json.dumps(user), "password": json.dumps(password)})
                    log.info("OpenSearch auto-login as %s: HTTP %s", user, status)
                    if status != 200:
                        why = ("wrong username or password" if status == 401
                               else "request failed, check the VPN" if not status else f"HTTP {status}")
                        raise NotLoggedInError(
                            f"Automatic OpenSearch login as '{user}' failed ({why}). "
                            "Check OPENSEARCH_USERNAME / OPENSEARCH_PASSWORD in .env.")
                    tab.call("Page.navigate", {"url": self.console_url})
                    time.sleep(4)
                    continue
            elif on_login_page and auto_login_tried:
                raise NotLoggedInError("Automatic OpenSearch login did not stick (back on the login page). "
                                       "Check OPENSEARCH_USERNAME / OPENSEARCH_PASSWORD in .env.")
            if not loaded and time.time() < load_deadline:
                time.sleep(1)
                continue
            if time.time() >= max(deadline, load_deadline if not loaded else 0):
                raise NotLoggedInError(
                    "OpenSearch is not logged in. Sign in in the NEXORA Chrome window "
                    f"({self.base}), then run the analysis again. (Current page: {url[:120]})")
            time.sleep(3)

    @contextmanager
    def session(self):
        """Attach to NEXORA's Chrome once and yield send(index, body) -> parsed JSON."""
        port = ensure_chrome(open_url=self.console_url)
        tab = _CDPTab(self._tab_ws(port), timeout=self.timeout)
        try:
            self._wait_ready(tab)

            def send(index: str, body: Dict[str, Any]) -> Dict[str, Any]:
                url = f"{self.base_path}/api/console/proxy?path={quote(index + '/_search', safe='')}&method=POST"
                raw = tab.evaluate(_FETCH_JS % {"url": json.dumps(url), "body": json.dumps(json.dumps(body))})
                resp = json.loads(raw or "{}")
                status, text = resp.get("status", 0), resp.get("text", "")
                if status == 0:
                    raise OpenSearchError(f"Request from Chrome failed ({text}). Check the VPN connection.")
                if status in (401, 403) or "json" not in resp.get("contentType", "").lower():
                    raise NotLoggedInError(
                        f"OpenSearch refused the query (HTTP {status}). Your login may have expired: sign in "
                        "again in the NEXORA Chrome window and retry.")
                try:
                    data = json.loads(text)
                except ValueError as e:
                    raise OpenSearchError(f"Unreadable OpenSearch response: {text[:300]}") from e
                if status >= 400 or data.get("error"):
                    err = data.get("error")
                    reason = err.get("root_cause", [{}])[0].get("reason") if isinstance(err, dict) else err
                    raise OpenSearchError(f"OpenSearch error (HTTP {status}): {reason or text[:300]}")
                return data

            yield send
        finally:
            tab.close()  # disconnect only; Chrome and the logged-in tab stay open

    def impact(self, q: ImpactQuery) -> Dict[str, Any]:
        return self.impact_many([q])[0]

    def impact_many(self, qs: List[ImpactQuery]) -> List[Dict[str, Any]]:
        with self.session() as send:
            return [self._impact(send, q) for q in qs]

    def active_devices(self, q: ActiveDeviceQuery, baseline: Optional[ActiveDeviceQuery] = None,
                       keynotes: Optional[ActiveDeviceQuery] = None,
                       fault: Optional[FaultSideQuery] = None) -> Dict[str, Any]:
        """Impacted-device count, then (same Chrome session) the keynotes and fault-side queries if
        asked for. Their failures are recorded as keynotes_error / fault_error and never lose the count."""
        with self.session() as send:
            out_fault: Dict[str, Any] = {}
            if fault is not None:
                try:
                    now = parse_fault(send(fault.indices, build_fault_body(fault)), fault)
                    day = timedelta(days=1)
                    bq = FaultSideQuery(fault.indices, fault.result_value, fault.start - day, fault.end - day,
                                        vplmns=list(now["vplmns"]))
                    out_fault = {"fault_raw": {"now": now, "before": parse_fault(send(bq.indices, build_fault_body(bq)), bq)}}
                except OpenSearchError as e:
                    out_fault = {"fault_error": str(e)[:300]}
            today = self._window(send, q)
            before = self._window(send, baseline) if baseline else None
            out = compare_active(today, q, before)
            if keynotes is not None:
                try:
                    out["keynotes"] = parse_keynotes(
                        send(load_config()["active_device_count"]["indices"], build_keynotes_body(keynotes)), keynotes)
                except OpenSearchError as e:
                    out["keynotes_error"] = str(e)[:300]
            out.update(out_fault)
        return out

    @staticmethod
    def _window(send, q: ActiveDeviceQuery) -> Dict[str, Any]:
        """Run the GNOC query for one window: unique devices per service type + overall."""
        res = send(load_config()["active_device_count"]["indices"], build_active_body(q))
        aggs = res.get("aggregations", {})
        by_type = [[b["key"], int(b.get("unique_device_count", {}).get("value", 0)), b.get("doc_count", 0)]
                   for b in aggs.get("by_service_type", {}).get("buckets", [])]
        return window_summary(by_type, q)

    def _impact(self, send, q: ImpactQuery) -> Dict[str, Any]:
        summary = send(q.indices, build_summary_body(q))
        aggs = summary.get("aggregations", {})
        approx = int(aggs.get("impacted_iccids", {}).get("value", 0))
        total = summary.get("hits", {}).get("total", {})
        events = total.get("value", 0) if isinstance(total, dict) else int(total or 0)

        exact, exact_ok = approx, False
        os_cfg = load_config()["opensearch"]
        if approx > 0:
            seen, after, pages = 0, None, 0
            while pages < os_cfg.get("exact_count_max_pages", 30):
                res = send(q.indices, build_exact_body(q, after))
                comp = res.get("aggregations", {}).get("iccids", {})
                buckets = comp.get("buckets", [])
                seen += len(buckets)
                pages += 1
                after = comp.get("after_key")
                if not after or not buckets:
                    exact, exact_ok = seen, True
                    break
        breakdown = {
            name: [[b["key"], b["doc_count"]] for b in aggs.get(name, {}).get("buckets", [])]
            for name in os_cfg["breakdown_fields"]
        }
        return {
            "impacted_iccids": exact if exact_ok else approx,
            "count_method": "exact (composite aggregation)" if exact_ok else "approximate (cardinality)",
            "matching_events": events,
            "breakdown": breakdown,
        }


def get_backend(mode: str = "browser", wait_for_login_seconds: int = 0):
    """Live OpenSearch through NEXORA's Chrome is the only backend (the data.json snapshot was removed)."""
    return BrowserBackend(wait_for_login_seconds=wait_for_login_seconds)


def window_for(start_utc: datetime) -> Tuple[datetime, datetime]:
    tw = load_config()["time_window"]
    s = start_utc.replace(tzinfo=None) - timedelta(minutes=int(tw["minutes_before"]))
    e = start_utc.replace(tzinfo=None) + timedelta(minutes=int(tw["minutes_after"]))
    return s, min(e, datetime.utcnow())
