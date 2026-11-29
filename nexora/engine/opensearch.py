"""
Impact query: distinct ICCIDs for a VPLMN + error type in the alert time window.

Two backends:
  * BrowserBackend  - drives the user's pre-logged-in OpenSearch Dashboards in Chrome and sends
                      the query through the Dev Tools console proxy (/api/console/proxy), exactly
                      what Dev Tools does when you press "play". No credentials are handled here:
                      the request rides on the browser's own login session.
  * SnapshotBackend - runs the same filters over data/data.json (offline testing / demos).
"""
import json
import logging
import os
import subprocess
import sys
import time
import urllib.request
from contextlib import contextmanager
from collections import Counter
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


def build_active_devices_page(q: ActiveDeviceQuery, after: Optional[dict] = None) -> Dict[str, Any]:
    """Every (iccid, service type) pair in the window, page by page, so the alert window and the
    previous-day window can be compared device by device."""
    c = load_config()["active_device_count"]
    comp: Dict[str, Any] = {
        "size": load_config()["opensearch"].get("exact_count_page_size", 10000),
        "sources": [{"iccid": {"terms": {"field": load_config()["opensearch"]["iccid_field"]}}},
                    {"service_type": {"terms": {"field": c["service_type_field"], "missing_bucket": True}}}],
    }
    if after:
        comp["after"] = after
    return {"size": 0, "query": _active_filter(q), "aggs": {"devices": {"composite": comp}}}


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
            # One device can only be counted once overall, even if it shows up under two service types.
            "total_unique_devices": unique,
        },
    }


def active_devtools_text(q: ActiveDeviceQuery) -> str:
    return f"GET {load_config()['active_device_count']['indices']}/_search\n" + json.dumps(build_active_body(q), indent=2)


DeviceMap = Dict[str, Tuple[str, int]]   # iccid -> (service type, events)


def _window_summary(devices: DeviceMap, q: ActiveDeviceQuery) -> Dict[str, Any]:
    per_type: Dict[str, List[int]] = {}
    for st, ev in devices.values():
        row = per_type.setdefault(st, [0, 0])
        row[0] += 1
        row[1] += ev
    return {
        "total_devices": len(devices),
        "by_service_type": sorted(([t, n, ev] for t, (n, ev) in per_type.items()), key=lambda x: -x[1]),
        "window_utc": [q.start.strftime("%Y-%m-%d %H:%M"), q.end.strftime("%Y-%m-%d %H:%M")],
        "devtools": active_devtools_text(q),
    }


def compare_active(today: DeviceMap, q: ActiveDeviceQuery,
                   baseline: Optional[DeviceMap], qb: Optional[ActiveDeviceQuery]) -> Dict[str, Any]:
    """Impacted devices = failing in the alert window and NOT failing in the same window a day earlier."""
    out: Dict[str, Any] = {"result_value": q.result_value, "alert_window": _window_summary(today, q)}
    if baseline is None:
        out["impacted_devices"] = len(today)
        out["impacted_by_service_type"] = [[t, n] for t, n, _ in out["alert_window"]["by_service_type"]]
        out["method"] = "alert window only (no previous-day baseline)"
        return out
    new = {i: v for i, v in today.items() if i not in baseline}
    per_type = Counter(st for st, _ in new.values())
    out.update({
        "previous_day_window": _window_summary(baseline, qb),
        "count_difference": len(today) - len(baseline),
        "also_failing_previous_day": len(today) - len(new),
        "impacted_devices": len(new),
        "impacted_by_service_type": [[t, n] for t, n in per_type.most_common()],
        "method": "devices in the alert window that were not failing in the same window one day earlier",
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
    """OPENSEARCH_USERNAME / OPENSEARCH_PASSWORD from .env (both empty = log in by hand)."""
    try:
        from dotenv import load_dotenv
        load_dotenv(root_path(".env"))
    except ImportError:
        pass
    return os.getenv("OPENSEARCH_USERNAME", "").strip(), os.getenv("OPENSEARCH_PASSWORD", "")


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

    def active_devices(self, q: ActiveDeviceQuery, baseline: Optional[ActiveDeviceQuery] = None) -> Dict[str, Any]:
        with self.session() as send:
            today = self._device_map(send, q)
            before = self._device_map(send, baseline) if baseline else None
        return compare_active(today, q, before, baseline)

    @staticmethod
    def _device_map(send, q: ActiveDeviceQuery) -> DeviceMap:
        index = load_config()["active_device_count"]["indices"]
        max_pages = load_config()["opensearch"].get("exact_count_max_pages", 30)
        devices: DeviceMap = {}
        after = None
        for _ in range(max_pages):
            comp = send(index, build_active_devices_page(q, after)).get("aggregations", {}).get("devices", {})
            for b in comp.get("buckets", []):
                iccid, st = b["key"]["iccid"], b["key"].get("service_type") or "(none)"
                prev_st, prev_ev = devices.get(iccid, (st, 0))
                devices[iccid] = (prev_st, prev_ev + b.get("doc_count", 0))
            after = comp.get("after_key")
            if not after or not comp.get("buckets"):
                break
        return devices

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


# ─────────────────────────────────────────────────────────────────────────────
# Snapshot backend (data/data.json export)
# ─────────────────────────────────────────────────────────────────────────────
_snapshot_cache: Optional[List[dict]] = None


def _snapshot_docs() -> List[dict]:
    global _snapshot_cache
    if _snapshot_cache is None:
        path = root_path("data", "data.json")
        if not os.path.isfile(path):
            _snapshot_cache = []
        else:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                blob = json.load(f)
            _snapshot_cache = [
                dict(h.get("_source", {}).get("doc", {}), _index=h.get("_index", ""))
                for h in blob.get("hits", {}).get("hits", [])
            ]
    return _snapshot_cache


def _index_match(index_name: str, patterns: str) -> bool:
    import fnmatch
    return any(fnmatch.fnmatch(index_name, p.strip()) for p in patterns.split(","))


class SnapshotBackend:
    name = "snapshot"

    def impact_many(self, qs: List[ImpactQuery]) -> List[Dict[str, Any]]:
        return [self.impact(q) for q in qs]

    def active_devices(self, q: ActiveDeviceQuery, baseline: Optional[ActiveDeviceQuery] = None) -> Dict[str, Any]:
        return compare_active(self._device_map(q), q, self._device_map(baseline) if baseline else None, baseline)

    @staticmethod
    def _device_map(q: ActiveDeviceQuery) -> DeviceMap:
        c = load_config()["active_device_count"]
        key = "roaming_partner" if q.target_type == "roaming_partner" else "vplmn"
        devices: DeviceMap = {}
        for d in _snapshot_docs():
            if not _index_match(d.get("_index", ""), c["indices"]):
                continue
            if str(d.get(key, "")) != q.target_name or str(d.get("result_detail", "")) != q.result_value:
                continue
            if str(d.get("sim_status", "")).upper() != str(c["sim_status_value"]).upper():
                continue
            raw = str(d.get("Event-Timestamp") or d.get("timestamp") or "")[:19]
            try:
                ts = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                continue
            if not (q.start <= ts <= q.end) or not d.get("iccid"):
                continue
            st, ev = devices.get(d["iccid"], (d.get("service_type") or "(none)", 0))
            devices[d["iccid"]] = (st, ev + 1)
        return devices

    def impact(self, q: ImpactQuery) -> Dict[str, Any]:
        key = "roaming_partner" if q.target_type == "roaming_partner" else "vplmn"
        needle = q.target_name.lower()
        wanted = {v.lower() for v in q.error_values}
        iccids, events = set(), 0
        counters = {n: Counter() for n in load_config()["opensearch"]["breakdown_fields"]}
        doc_key = {"customers": "customer_name", "roaming_partners": "roaming_partner",
                   "countries": "country_name", "service_types": "service_type", "mccs": "mcc"}
        for d in _snapshot_docs():
            if not _index_match(d.get("_index", ""), q.indices):
                continue
            if needle not in str(d.get(key, "")).lower():
                continue
            if str(d.get("result_detail", "")).lower() not in wanted:
                continue
            raw = str(d.get("Event-Timestamp") or d.get("timestamp") or "")[:19]
            try:
                ts = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                continue
            if not (q.start <= ts < q.end):
                continue
            events += 1
            if d.get("iccid"):
                iccids.add(d["iccid"])
            for n, c in counters.items():
                v = d.get(doc_key.get(n, n))
                if v:
                    c[v] += 1
        return {
            "impacted_iccids": len(iccids),
            "count_method": "exact (local snapshot data/data.json)",
            "matching_events": events,
            "breakdown": {n: [list(x) for x in c.most_common(15)] for n, c in counters.items()},
        }


def get_backend(mode: str, wait_for_login_seconds: int = 0):
    if mode == "snapshot":
        return SnapshotBackend()
    return BrowserBackend(wait_for_login_seconds=wait_for_login_seconds)


def window_for(start_utc: datetime) -> Tuple[datetime, datetime]:
    tw = load_config()["time_window"]
    s = start_utc.replace(tzinfo=None) - timedelta(minutes=int(tw["minutes_before"]))
    e = start_utc.replace(tzinfo=None) + timedelta(minutes=int(tw["minutes_after"]))
    return s, min(e, datetime.utcnow())
