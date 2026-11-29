"""
Status page template library.

Reads either
  * an Excel workbook (.xlsx) with columns like Product Family | Severity | Generic Name | Generic Body
  * the Confluence "Sub-Category Templates" export (.doc, which is MIME/HTML)
"""
import email
import html
import os
import re
from functools import lru_cache
from typing import Any, Dict, List, Optional

from .settings import load_config, root_path

SEV_RE = re.compile(r"\bP\s*([1-4])\b", re.IGNORECASE)


def _norm_sev(text: str) -> Optional[str]:
    m = SEV_RE.search(text or "")
    if m:
        return f"P{m.group(1)}"
    t = (text or "").lower()
    for word, sev in (("outage", "P1"), ("disruption", "P2"), ("degradation", "P3"), ("impairment", "P4")):
        if word in t:
            return sev
    return None


def _cell_text(raw_html: str) -> str:
    s = re.sub(r"(?is)<br\s*/?>|</p>|</li>|</div>", "\n", raw_html)
    s = re.sub(r"(?is)<li[^>]*>", "• ", s)
    s = html.unescape(re.sub(r"(?s)<[^>]+>", "", s))
    s = s.replace("\xa0", " ")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in s.splitlines()]
    out: List[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return "\n".join(out).strip()


def _from_confluence_doc(path: str) -> List[Dict[str, Any]]:
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f)
    body = ""
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            body = part.get_payload(decode=True).decode("utf-8", "ignore")
            break
    rows: List[Dict[str, Any]] = []
    for tr in re.findall(r"(?is)<tr[^>]*>(.*?)</tr>", body):
        cells = [_cell_text(c) for c in re.findall(r"(?is)<t[dh][^>]*>(.*?)</t[dh]>", tr)]
        if len(cells) < 5 or not cells[0].strip().isdigit():
            continue
        sev = _norm_sev(cells[2])
        if not sev:
            continue
        rows.append({
            "id": f"T{int(cells[0]):02d}",
            "family": cells[1],
            "severity": sev,
            "severity_text": cells[2],
            "name": cells[3],
            "body": cells[4],
            "reviewer": cells[5] if len(cells) > 5 else "",
        })
    return rows


def _from_excel(path: str) -> List[Dict[str, Any]]:
    import pandas as pd

    rows: List[Dict[str, Any]] = []
    sheets = pd.read_excel(path, sheet_name=None, dtype=str)
    for sheet_name, df in sheets.items():
        cols = {c: str(c).strip().lower() for c in df.columns}

        def pick(*keys):
            for c, lc in cols.items():
                if any(k in lc for k in keys):
                    return c
            return None

        c_fam = pick("product family", "family", "category")
        c_sev = pick("severity", "incident type")
        c_name = pick("generic name", "title", "name", "subject")
        c_body = pick("generic body", "body", "template", "message")
        if not (c_sev and c_body):
            continue
        for i, r in df.iterrows():
            sev = _norm_sev(str(r.get(c_sev, "")))
            body = str(r.get(c_body, "") or "").strip()
            if not sev or not body or body.lower() == "nan":
                continue
            rows.append({
                "id": f"X{len(rows) + 1:02d}",
                "family": str(r.get(c_fam, "") or "").strip() if c_fam else sheet_name,
                "severity": sev,
                "severity_text": str(r.get(c_sev, "")),
                "name": str(r.get(c_name, "") or "").strip() if c_name else "",
                "body": body,
                "reviewer": "",
            })
    return rows


def template_source() -> Optional[str]:
    for p in load_config()["templates"]["search_paths"]:
        full = p if os.path.isabs(p) else root_path(p)
        if os.path.isfile(full):
            return full
    return None


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> List[Dict[str, Any]]:
    if path.lower().endswith((".xlsx", ".xlsm", ".xls")):
        return _from_excel(path)
    return _from_confluence_doc(path)


def load_templates() -> List[Dict[str, Any]]:
    path = template_source()
    if not path:
        return []
    return _load(path, os.path.getmtime(path))


def candidates(severity: Optional[str]) -> List[Dict[str, Any]]:
    rows = load_templates()
    if severity:
        rows = [r for r in rows if r["severity"] == severity]
    return rows
