"""Map impacted ICCID count -> severity using nexora_config.json thresholds."""
from typing import Any, Dict

from .settings import load_config


def classify(iccid_count: int) -> Dict[str, Any]:
    cfg = load_config()["severity_thresholds"]
    rules = sorted(cfg["rules"], key=lambda r: -int(r["min_iccids"]))
    for r in rules:
        if iccid_count >= int(r["min_iccids"]):
            return {
                "severity": r["severity"],
                "label": r["label"],
                "display": f"{r['severity']} – {r['label']}",
                "rule": f">= {r['min_iccids']} impacted ICCIDs",
                "impacted": True,
            }
    return {
        "severity": None,
        "label": cfg.get("no_impact_label", "No customer impact found"),
        "display": cfg.get("no_impact_label", "No customer impact found"),
        "rule": f"< {min(int(r['min_iccids']) for r in rules)} impacted ICCIDs",
        "impacted": False,
    }


def thresholds_table() -> list:
    rules = sorted(load_config()["severity_thresholds"]["rules"], key=lambda r: -int(r["min_iccids"]))
    out, upper = [], None
    for r in rules:
        rng = f">= {r['min_iccids']}" if upper is None else f"{r['min_iccids']} – {upper - 1}"
        out.append({"severity": r["severity"], "label": r["label"], "range": rng})
        upper = int(r["min_iccids"])
    return out
