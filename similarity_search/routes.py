"""
Similar-incident search over past GNOC Jira tickets, stored in Qdrant.

Replaces the old ChromaDB engine. Public API kept the same for nexora/routes.py:
    get_rag_engine().search_similar_tickets_advanced(query=..., search_type=..., ...)

search_type:
    "fusion"   - meaning (dense) + exact words (BM25) fused with RRF, then recency-weighted  (best)
    "semantic" - meaning only
    "keyword"  - BM25 only (good for error codes, network names, IDs)
    "hybrid"   - returns both lists separately (used by the Similar Incident page)
"""
import json
import logging
import os
import re
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from flask import Blueprint, jsonify, render_template, request

from .qdrant_store import get_store

load_dotenv()
log = logging.getLogger("nexora.similarity")

similarity_bp = Blueprint('similarity', __name__,
                          template_folder='templates',
                          static_folder='static')

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TICKETS_JSON = os.path.join(ROOT, "data", "raw", "jira_tickets.json")
COLLECTION = os.getenv("QDRANT_TICKETS_COLLECTION", "gnoc_tickets")
# Ticket summaries starting with these are routine logs, not incidents, so they are not indexed.
SKIP_PREFIXES = [p.strip().lower() for p in
                 os.getenv("SKIP_SUMMARY_PREFIXES", "SHIFT REPORT").split(",") if p.strip()]

STOPWORDS = {
    'the', 'is', 'at', 'which', 'on', 'a', 'an', 'as', 'are', 'was', 'were', 'been', 'be', 'have',
    'has', 'had', 'do', 'does', 'did', 'will', 'would', 'should', 'may', 'might', 'must', 'can',
    'could', 'to', 'of', 'in', 'for', 'with', 'by', 'from', 'up', 'about', 'into', 'through',
    'during', 'before', 'after', 'above', 'below', 'between', 'under', 'again', 'further', 'then',
    'once', 'that', 'this', 'these', 'those', 'am', 'being', 'having', 'doing', 'and', 'or', 'not',
    'no', 'nor', 'but', 'if', 'else', 'when', 'where', 'why', 'how', 'all', 'many', 'some', 'much',
    'few', 'most', 'other', 'such', 'only', 'own', 'same', 'so', 'than', 'too', 'very',
}

_JIRA_MARKUP = [
    (re.compile(r"\{(code|noformat|quote|panel|color)[^}]*\}", re.I), " "),
    (re.compile(r"\[~[^\]]+\]"), " "),                       # [~user] mentions
    (re.compile(r"\[([^|\]]+)\|[^\]]+\]"), r"\1"),            # [text|link] -> text
    (re.compile(r"https?://\S+"), " "),
    (re.compile(r"!\S+\.(png|jpg|jpeg|gif)[^!]*!", re.I), " "),  # inline images
    (re.compile(r"\s+"), " "),
]


def clean_text(text: Any) -> str:
    s = str(text or "")
    for rx, rep in _JIRA_MARKUP:
        s = rx.sub(rep, s)
    return s.strip()


def _as_list(v: Any) -> List[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, str) and v.strip().startswith("["):
        try:
            return [str(x) for x in json.loads(v.replace("'", '"'))]
        except Exception:  # noqa: BLE001
            return []
    return []


def _parse_dt(s: str) -> Optional[datetime]:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).replace('Z', '+00:00').replace('+0000', '+00:00'))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _days_ago(created: str) -> Optional[int]:
    dt = _parse_dt(created)
    return (datetime.now(timezone.utc) - dt).days if dt else None


def ticket_to_item(t: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Turn one extracted Jira ticket into what gets stored in Qdrant."""
    key = t.get("key")
    if not key:
        return None
    summary = clean_text(t.get("summary"))
    if any(summary.lower().startswith(p) for p in SKIP_PREFIXES):
        return None
    description = clean_text(t.get("description"))
    comments = t.get("comments") if isinstance(t.get("comments"), list) else []
    last_comment = clean_text(comments[-1].get("body", "")) if comments else ""
    labels, components = _as_list(t.get("labels")), _as_list(t.get("components"))

    # What gets embedded: the symptom side of the ticket (what a new alert will look like).
    text = " | ".join(x for x in [summary, description[:1500],
                                  ("Components: " + ", ".join(components)) if components else "",
                                  ("Labels: " + ", ".join(labels)) if labels else ""] if x)
    created_dt = _parse_dt(t.get("created", ""))
    meta = t.get("metadata") if isinstance(t.get("metadata"), dict) else {}
    return {
        "key": key,
        "text": text,
        "payload": {
            "issue_id": t.get("issue_id"),
            "type": t.get("type"),
            "summary": summary,
            "description": description[:2000],
            "status": t.get("status", "Unknown"),
            "priority": t.get("priority", "Unknown"),
            "assignee": t.get("assignee", "Unassigned"),
            "reporter": t.get("reporter", ""),
            "created": t.get("created", ""),
            "created_ts": created_dt.timestamp() if created_dt else 0.0,
            "updated": t.get("updated", ""),
            "labels": labels,
            "components": components,
            "comments_count": len(comments),
            "last_comment": last_comment[:1500],
            "url": meta.get("url", ""),
        },
    }


INDEX_ARGS = dict(keyword_fields=("status", "priority", "type", "components"), float_fields=("created_ts",))


class EnhancedJiraRAG:
    """Similar GNOC ticket search backed by Qdrant (dense + BM25)."""

    def __init__(self):
        self.store = get_store()
        self.store.ensure_collection(COLLECTION, **INDEX_ARGS)
        self.model = self.store.dense_model  # kept for code that read rag_engine.model

    # ── indexing ───────────────────────────────────────────────────────────
    def load_and_index_tickets_incremental(self, json_file_path: str = TICKETS_JSON,
                                           force_full_reindex: bool = False) -> Dict:
        try:
            with open(json_file_path, 'r', encoding='utf-8') as f:
                tickets = json.load(f)
        except Exception as e:  # noqa: BLE001
            return {'status': 'error', 'message': f"Could not read {json_file_path}: {e}"}

        if force_full_reindex:
            self.store.recreate_collection(COLLECTION, **INDEX_ARGS)
            existing = {}
        else:
            existing = {p.get("key"): p.get("updated")
                        for p in self.store.scroll_payloads(COLLECTION, ["key", "updated"])}

        items, skipped_same, skipped_routine = [], 0, 0
        current = set()  # keys that belong in the index after this run
        for t in tickets:
            item = ticket_to_item(t)
            if item is None:
                skipped_routine += 1
                continue
            current.add(item["key"])
            if existing.get(item["key"]) == item["payload"]["updated"]:
                skipped_same += 1
                continue
            items.append(item)  # new ticket, or changed since last index (upsert overwrites)

        indexed = self.store.upsert(COLLECTION, items) if items else 0
        # Tickets no longer in the export (JQL changed, ticket moved, now skipped as routine)
        # are removed, so search only returns what the current query covers.
        stale = [k for k in existing if k and k not in current]
        removed = self.store.delete_keys(COLLECTION, stale) if stale else 0
        result = {
            'status': 'success',
            'new_indexed': indexed,
            'removed_stale': removed,
            'skipped_duplicates': skipped_same,
            'skipped_routine': skipped_routine,
            'total_in_db': self.store.count(COLLECTION),
            'indexed_at': datetime.now().isoformat(),
        }
        log.info("Ticket indexing: %s", result)
        return result

    # ── helpers ────────────────────────────────────────────────────────────
    def get_available_statuses(self) -> List[str]:
        return sorted({p.get("status") for p in self.store.scroll_payloads(COLLECTION, ["status"])
                       if p.get("status")})

    @staticmethod
    def extract_keywords(text: str, top_n: int = 5) -> List[str]:
        words = [w for w in re.findall(r'\b[a-z][a-z0-9\-]+\b', (text or "").lower())
                 if len(w) > 2 and w not in STOPWORDS]
        return [w for w, _ in Counter(words).most_common(top_n)]

    @staticmethod
    def _filter(status_filter: Optional[List[str]], max_days_back: Optional[int]):
        from qdrant_client import models
        must = []
        if status_filter:
            must.append(models.FieldCondition(key="status", match=models.MatchAny(any=list(status_filter))))
        if max_days_back:
            since = (datetime.now(timezone.utc) - timedelta(days=int(max_days_back))).timestamp()
            must.append(models.FieldCondition(key="created_ts", range=models.Range(gte=since)))
        return models.Filter(must=must) if must else None

    def _format(self, hit: Dict[str, Any], query: str, similarity: float, date_score: float,
                combined: float, similarity_weight: float, date_weight: float) -> Dict[str, Any]:
        p = hit["payload"]
        doc = f"{p.get('summary', '')} {p.get('description', '')}"
        q_words = {w for w in re.findall(r'\b\w+\b', query.lower()) if w not in STOPWORDS}
        t_words = set(re.findall(r'\b\w+\b', doc.lower()))
        return {
            'issue_key': p.get('key'),
            'summary': p.get('summary', ''),
            'description': p.get('description', ''),
            'status': p.get('status', ''),
            'priority': p.get('priority', ''),
            'assignee': p.get('assignee', ''),
            'created': p.get('created', ''),
            'url': p.get('url', ''),
            'last_comment': p.get('last_comment', ''),
            'days_ago': _days_ago(p.get('created', '')),
            'similarity_score': f"{similarity:.3f}",
            'date_score': f"{date_score:.3f}",
            'combined_score': f"{combined:.3f}",
            'match_score': f"{similarity:.2f}",
            'keyword_matches': len(q_words & t_words),
            'key_terms': ', '.join(self.extract_keywords(doc)),
            'scoring_info': {
                'raw_similarity': f"{similarity:.3f}",
                'raw_date_score': f"{date_score:.3f}",
                'similarity_weight': similarity_weight,
                'date_weight': date_weight,
            },
        }

    def _ranked(self, query: str, top_k: int, mode: str, status_filter, date_weight: float,
                similarity_weight: float, max_days_back: int) -> List[Dict[str, Any]]:
        hits = self.store.search(COLLECTION, query, limit=max(top_k * 3, 20), mode=mode,
                                 query_filter=self._filter(status_filter, max_days_back))
        if not hits:
            return []
        # Scores differ per mode (cosine, BM25, RRF), so BM25/RRF are scaled to 0..1 within this result set.
        top = max(h["score"] for h in hits) or 1.0
        out = []
        for h in hits:
            sim = h["score"] if mode == "semantic" else h["score"] / top
            days = _days_ago(h["payload"].get("created", ""))
            date_score = 0.5 if days is None else max(0.0, 1 - days / max(1, max_days_back))
            combined = sim * similarity_weight + date_score * date_weight
            out.append(self._format(h, query, sim, date_score, combined, similarity_weight, date_weight))
        out.sort(key=lambda r: float(r['combined_score']), reverse=True)
        return out[:top_k]

    # ── public search ──────────────────────────────────────────────────────
    def search_similar_tickets_advanced(self, query: str, top_k: int = 10, search_type: str = "fusion",
                                        status_filter: List[str] = None, date_weight: float = 0.3,
                                        similarity_weight: float = 0.7, max_days_back: int = 365) -> Dict:
        results: Dict[str, Any] = {
            'query': query,
            'search_type': search_type,
            'results': [],
            'scoring_parameters': {'date_weight': date_weight, 'similarity_weight': similarity_weight,
                                   'max_days_back': max_days_back},
        }
        args = (status_filter, date_weight, similarity_weight, max_days_back)
        if search_type == "hybrid":
            results['results'] = {
                'semantic': self._ranked(query, top_k, "semantic", *args),
                'keyword': self._ranked(query, top_k, "keyword", *args),
            }
        else:
            mode = {"fusion": "hybrid", "semantic": "semantic", "keyword": "keyword"}.get(search_type, "hybrid")
            results['results'] = self._ranked(query, top_k, mode, *args)
        return results

    def get_statistics(self) -> Dict:
        try:
            total = self.store.count(COLLECTION)
            sample = self.store.scroll_payloads(COLLECTION, ["status", "priority", "type", "created"], limit=5000)
            dates = sorted(p["created"] for p in sample if p.get("created"))
            return {
                'total_tickets': total,
                'status_counts': dict(Counter(p.get('status') for p in sample if p.get('status')).most_common()),
                'priority_counts': dict(Counter(p.get('priority') for p in sample if p.get('priority')).most_common()),
                'type_counts': dict(Counter(p.get('type') for p in sample if p.get('type')).most_common()),
                'vector_dimensions': [total, self.store.dense_dim],
                'date_range': {'oldest': dates[0] if dates else None, 'newest': dates[-1] if dates else None},
                'sample_size': len(sample),
                'store': 'qdrant',
                'store_location': self.store.location,
                'embedding_model': self.store.dense_name,
                'timestamp': datetime.now().isoformat(),
            }
        except Exception as e:  # noqa: BLE001
            return {'error': str(e), 'total_tickets': 0, 'status_counts': {}, 'vector_dimensions': [0, 0]}


# ── lazy engine (created on first use, so Flask's reloader parent never opens Qdrant) ──
rag_engine: Optional[EnhancedJiraRAG] = None
_engine_lock = threading.Lock()


def get_rag_engine() -> EnhancedJiraRAG:
    global rag_engine
    if rag_engine is None:
        with _engine_lock:
            if rag_engine is None:
                engine = EnhancedJiraRAG()
                if engine.store.count(COLLECTION) == 0 and os.path.exists(TICKETS_JSON):
                    log.info("Qdrant ticket collection empty; indexing %s", TICKETS_JSON)
                    engine.load_and_index_tickets_incremental(TICKETS_JSON)
                rag_engine = engine
    return rag_engine


def _engine_or_error():
    try:
        return get_rag_engine(), None
    except Exception as e:  # noqa: BLE001
        log.exception("Similarity engine failed to start")
        return None, (jsonify({'success': False, 'error': f'Search engine not available: {e}'}), 500)


# ── routes ──────────────────────────────────────────────────────────────────
@similarity_bp.route('/')
def similarity_home():
    return render_template('similarity_search.html')


@similarity_bp.route('/search', methods=['POST'])
def search_similar_tickets():
    engine, err = _engine_or_error()
    if err:
        return err
    try:
        data = request.get_json() or {}
        query = data.get('query', '').strip()
        top_k = int(data.get('top_k', 10))
        search_type = data.get('search_type', 'fusion')
        status_filter = data.get('status_filter', [])
        date_weight = float(data.get('date_weight', 0.3))
        similarity_weight = float(data.get('similarity_weight', 0.7))
        max_days_back = int(data.get('max_days_back', 365))

        if not query:
            return jsonify({'error': 'Please provide a search query'}), 400
        if status_filter and not isinstance(status_filter, list):
            return jsonify({'error': 'status_filter must be a list'}), 400
        total_w = similarity_weight + date_weight
        if total_w <= 0:
            similarity_weight, date_weight = 0.7, 0.3
        elif abs(total_w - 1.0) > 0.001:
            similarity_weight, date_weight = similarity_weight / total_w, date_weight / total_w

        results = engine.search_similar_tickets_advanced(
            query=query, top_k=top_k, search_type=search_type,
            status_filter=status_filter or None, date_weight=date_weight,
            similarity_weight=similarity_weight, max_days_back=max_days_back)
        r = results['results']
        total = len(r) if isinstance(r, list) else len(r.get('semantic', [])) + len(r.get('keyword', []))
        return jsonify({'success': True, **results, 'total_results': total,
                        'timestamp': datetime.now().isoformat()})
    except Exception as e:  # noqa: BLE001
        return jsonify({'success': False, 'error': str(e)}), 500


@similarity_bp.route('/statuses', methods=['GET'])
def get_available_statuses():
    engine, err = _engine_or_error()
    if err:
        return err
    statuses = engine.get_available_statuses()
    return jsonify({'success': True, 'statuses': statuses, 'total_count': len(statuses),
                    'timestamp': datetime.now().isoformat()})


@similarity_bp.route('/stats', methods=['GET'])
def get_stats():
    engine, err = _engine_or_error()
    if err:
        return err
    return jsonify(engine.get_statistics())


@similarity_bp.route('/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'healthy',
                    'engine_status': 'initialized' if rag_engine else 'not started yet (starts on first search)',
                    'timestamp': datetime.now().isoformat()})


@similarity_bp.route('/index', methods=['POST'])
def index_tickets():
    engine, err = _engine_or_error()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    # Only files inside data/ may be indexed through the API.
    rel = data.get('file_path') or os.path.join('data', 'raw', 'jira_tickets.json')
    path = os.path.abspath(os.path.join(ROOT, rel))
    if not path.startswith(os.path.join(ROOT, 'data') + os.sep):
        return jsonify({'status': 'error', 'message': 'file_path must be inside data/'}), 400
    return jsonify(engine.load_and_index_tickets_incremental(
        path, force_full_reindex=bool(data.get('force_reindex'))))


@similarity_bp.route('/kb/search', methods=['POST'])
def kb_search():
    """Knowledge base search: {"query": "...", "kind": "templates" | "actions", "top_k": 5, "severity": "P2"}"""
    from . import knowledge_base as kb
    data = request.get_json(silent=True) or {}
    query = (data.get('query') or '').strip()
    if not query:
        return jsonify({'error': 'Please provide a query'}), 400
    top_k = int(data.get('top_k', 5))
    try:
        if data.get('kind') == 'templates':
            hits = kb.search_templates(query, severity=data.get('severity'), top_k=top_k)
        else:
            hits = kb.search_actions(query, top_k=top_k)
        return jsonify({'success': True, 'results': hits})
    except Exception as e:  # noqa: BLE001
        return jsonify({'success': False, 'error': str(e)}), 500


@similarity_bp.route('/kb/reindex', methods=['POST'])
def kb_reindex():
    from . import knowledge_base as kb
    try:
        return jsonify({'success': True, **kb.build_knowledge_base()})
    except Exception as e:  # noqa: BLE001
        return jsonify({'success': False, 'error': str(e)}), 500
