"""
Shared Qdrant store for NEXORA.

One Qdrant client per process, used by:
  * gnoc_tickets       - past GNOC Jira tickets (similar-incident search)
  * status_templates   - Statuspage master + sub-category templates (knowledge base)
  * alert_actions      - Alert_Action_Mapping CSV: what to do for each alert pattern

Every point has two vectors:
  * "dense" - sentence-transformers model (meaning)       default BAAI/bge-base-en-v1.5
  * "bm25"  - FastEmbed Qdrant/bm25 sparse vector (exact words, IDs, network names)
Searches fuse both with Reciprocal Rank Fusion inside Qdrant.

Storage:
  * QDRANT_URL set (e.g. http://localhost:6333)  -> Qdrant server (Docker), safe for many workers
  * otherwise embedded local mode in ./qdrant_data (QDRANT_PATH). Only ONE process may open it,
    so run Flask with the reloader off or keep the store lazy (see get_store()).
"""
import atexit
import logging
import os
import threading
import uuid
from typing import Any, Dict, Iterable, List, Optional

from dotenv import load_dotenv

load_dotenv()

log = logging.getLogger("nexora.qdrant")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DENSE = "dense"
SPARSE = "bm25"
ID_NAMESPACE = uuid.UUID("6f1c3c2e-6a4b-4c51-9d7e-6e65786f7261")


def point_id(key: str) -> str:
    """Stable Qdrant point id (UUID) from any string key such as GNOC-10140."""
    return str(uuid.uuid5(ID_NAMESPACE, str(key)))


class QdrantStore:
    def __init__(self) -> None:
        from fastembed import SparseTextEmbedding
        from qdrant_client import QdrantClient
        from sentence_transformers import SentenceTransformer

        url = os.getenv("QDRANT_URL", "").strip()
        self.is_server = bool(url)
        if url:
            self.client = QdrantClient(url=url, api_key=os.getenv("QDRANT_API_KEY") or None)
            self.location = url
        else:
            path = os.getenv("QDRANT_PATH", os.path.join(ROOT, "qdrant_data"))
            self.client = QdrantClient(path=path)
            self.location = path
        # Close cleanly at exit (releases the embedded-mode folder lock, avoids a shutdown traceback).
        atexit.register(self.client.close)
        model_name = os.getenv("EMBED_MODEL", "BAAI/bge-base-en-v1.5")
        log.info("Loading embedding model %s", model_name)
        self.dense_model = SentenceTransformer(model_name)
        dim_fn = (getattr(self.dense_model, "get_embedding_dimension", None)
                  or self.dense_model.get_sentence_embedding_dimension)
        self.dense_dim = dim_fn()
        self.dense_name = model_name
        self.sparse_model = SparseTextEmbedding(model_name="Qdrant/bm25")
        self._lock = threading.Lock()
        log.info("Qdrant store ready at %s (dense dim %s)", self.location, self.dense_dim)

    # ── collections ────────────────────────────────────────────────────────
    def ensure_collection(self, name: str, keyword_fields: Iterable[str] = (),
                          float_fields: Iterable[str] = ()) -> None:
        from qdrant_client import models

        if not self.client.collection_exists(name):
            self.client.create_collection(
                collection_name=name,
                vectors_config={DENSE: models.VectorParams(size=self.dense_dim,
                                                           distance=models.Distance.COSINE)},
                sparse_vectors_config={SPARSE: models.SparseVectorParams(modifier=models.Modifier.IDF)},
            )
            log.info("Created Qdrant collection %s", name)
        # Payload indexes speed up filters on a server; embedded mode has none (and warns), so skip there.
        if not self.is_server:
            return
        for f in keyword_fields:
            try:
                self.client.create_payload_index(name, f, models.PayloadSchemaType.KEYWORD)
            except Exception:  # noqa: BLE001 - already exists / not supported in local mode
                pass
        for f in float_fields:
            try:
                self.client.create_payload_index(name, f, models.PayloadSchemaType.FLOAT)
            except Exception:  # noqa: BLE001
                pass

    def recreate_collection(self, name: str, **kw) -> None:
        """Empty a collection (or create it). Points are deleted rather than the collection being
        dropped: on Windows, embedded mode leaves a dropped collection's folder behind, and the
        old points come back when the same name is created again."""
        from qdrant_client import models

        if self.client.collection_exists(name):
            info = self.client.get_collection(name)
            vectors = info.config.params.vectors
            size = vectors[DENSE].size if isinstance(vectors, dict) and DENSE in vectors else None
            if size == self.dense_dim:
                with self._lock:
                    self.client.delete(name, points_selector=models.FilterSelector(filter=models.Filter()))
            else:  # embedding model changed: the vector size differs, so the schema must change
                log.warning("Dropping %s: dense size %s -> %s", name, size, self.dense_dim)
                self.client.delete_collection(name)
        self.ensure_collection(name, **kw)

    def delete_keys(self, name: str, keys: Iterable[str]) -> int:
        """Delete points by their string key (e.g. tickets no longer in the export)."""
        from qdrant_client import models

        ids = [point_id(k) for k in keys]
        for i in range(0, len(ids), 1000):
            with self._lock:
                self.client.delete(name, points_selector=models.PointIdsList(points=ids[i:i + 1000]))
        return len(ids)

    def count(self, name: str) -> int:
        if not self.client.collection_exists(name):
            return 0
        return self.client.count(name, exact=True).count

    # ── encoding ───────────────────────────────────────────────────────────
    def _dense(self, texts: List[str]) -> List[List[float]]:
        return self.dense_model.encode(texts, normalize_embeddings=True,
                                       batch_size=32, show_progress_bar=False).tolist()

    def _sparse_docs(self, texts: List[str]):
        from qdrant_client import models
        return [models.SparseVector(indices=e.indices.tolist(), values=e.values.tolist())
                for e in self.sparse_model.embed(texts)]

    def _sparse_query(self, text: str):
        from qdrant_client import models
        e = next(iter(self.sparse_model.query_embed(text)))
        return models.SparseVector(indices=e.indices.tolist(), values=e.values.tolist())

    # ── write ──────────────────────────────────────────────────────────────
    def upsert(self, name: str, items: List[Dict[str, Any]], batch_size: int = 64) -> int:
        """items: [{"key": str, "text": str (what gets embedded), "payload": dict}]"""
        from qdrant_client import models

        done = 0
        for i in range(0, len(items), batch_size):
            batch = items[i:i + batch_size]
            texts = [it["text"] or "" for it in batch]
            dense = self._dense(texts)
            sparse = self._sparse_docs(texts)
            points = [
                models.PointStruct(
                    id=point_id(it["key"]),
                    vector={DENSE: d, SPARSE: s},
                    payload={**it.get("payload", {}), "key": it["key"], "text": it["text"]},
                )
                for it, d, s in zip(batch, dense, sparse)
            ]
            with self._lock:
                self.client.upsert(collection_name=name, points=points)
            done += len(points)
        return done

    def existing_keys(self, name: str) -> set:
        if not self.client.collection_exists(name):
            return set()
        keys, offset = set(), None
        while True:
            pts, offset = self.client.scroll(name, limit=1000, offset=offset,
                                             with_payload=["key"], with_vectors=False)
            keys.update(p.payload.get("key") for p in pts)
            if offset is None:
                return keys

    def scroll_payloads(self, name: str, fields: Optional[List[str]] = None,
                        limit: Optional[int] = None) -> List[Dict[str, Any]]:
        if not self.client.collection_exists(name):
            return []
        out, offset = [], None
        while True:
            pts, offset = self.client.scroll(name, limit=1000, offset=offset,
                                             with_payload=fields if fields else True, with_vectors=False)
            out.extend(p.payload for p in pts)
            if offset is None or (limit and len(out) >= limit):
                return out[:limit] if limit else out

    # ── search ─────────────────────────────────────────────────────────────
    def search(self, name: str, query: str, limit: int = 10, mode: str = "hybrid",
               query_filter=None, prefetch_limit: int = 50) -> List[Dict[str, Any]]:
        """
        mode: "hybrid" (dense + BM25 fused with RRF), "semantic" (dense only), "keyword" (BM25 only).
        Returns [{"key", "score", "payload"}] best first.
        """
        from qdrant_client import models

        if not query.strip() or not self.client.collection_exists(name):
            return []
        if mode == "semantic":
            res = self.client.query_points(name, query=self._dense([query])[0], using=DENSE,
                                           query_filter=query_filter, limit=limit, with_payload=True)
        elif mode == "keyword":
            res = self.client.query_points(name, query=self._sparse_query(query), using=SPARSE,
                                           query_filter=query_filter, limit=limit, with_payload=True)
        else:
            res = self.client.query_points(
                name,
                prefetch=[
                    models.Prefetch(query=self._dense([query])[0], using=DENSE,
                                    filter=query_filter, limit=prefetch_limit),
                    models.Prefetch(query=self._sparse_query(query), using=SPARSE,
                                    filter=query_filter, limit=prefetch_limit),
                ],
                query=models.FusionQuery(fusion=models.Fusion.RRF),
                limit=limit,
                with_payload=True,
            )
        return [{"key": p.payload.get("key"), "score": float(p.score), "payload": p.payload}
                for p in res.points]


_store: Optional[QdrantStore] = None
_store_lock = threading.Lock()


def get_store() -> QdrantStore:
    """Lazily create the single store for this process (first request, not at import time)."""
    global _store
    if _store is None:
        with _store_lock:
            if _store is None:
                _store = QdrantStore()
    return _store
