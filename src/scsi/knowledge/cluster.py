"""
Group unique findings into recurring issue types, locally and for free.

    findings -> embeddings (sentence-transformers, cached by uid + text hash)
             -> k-means on normalized vectors
             -> per-cluster profile: size, severity mix, distinct protocols,
                cohesion, distinctive terms, most typical titles
             -> priority = impact x generality x cohesion

Clusters are the input to card distillation: one card is written per
useful cluster by reading its representative findings. Assignments are
stored by finding uid, which survives re-parsing, unlike finding ids.
"""

import hashlib
import json
import math
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from scsi.config import PROJECT_ROOT
from scsi.knowledge.dedup import protocol_key


MODEL = "sentence-transformers/all-MiniLM-L6-v2"
CACHE = PROJECT_ROOT / "data" / "ml" / "kb_embeddings.npz"
SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_WEIGHT = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 0.5}
FENCE_RE = re.compile(r"```.*?```", re.DOTALL)

SCHEMA = """
CREATE TABLE IF NOT EXISTS cluster_runs (
 run TEXT PRIMARY KEY,
 created_at TEXT NOT NULL,
 model TEXT NOT NULL,
 k INTEGER NOT NULL,
 findings INTEGER NOT NULL,
 params TEXT
);

CREATE TABLE IF NOT EXISTS clusters (
 run TEXT NOT NULL REFERENCES cluster_runs(run) ON DELETE CASCADE,
 cluster INTEGER NOT NULL,
 size INTEGER NOT NULL,
 protocols INTEGER NOT NULL,
 critical INTEGER NOT NULL,
 high INTEGER NOT NULL,
 medium INTEGER NOT NULL,
 low INTEGER NOT NULL,
 cohesion REAL NOT NULL,
 priority REAL NOT NULL,
 terms TEXT,
 typical_titles TEXT,
 tags TEXT,
 categories TEXT,
 first_date TEXT,
 last_date TEXT,
 PRIMARY KEY (run, cluster)
);

CREATE TABLE IF NOT EXISTS finding_clusters (
 run TEXT NOT NULL REFERENCES cluster_runs(run) ON DELETE CASCADE,
 finding_uid TEXT NOT NULL,
 cluster INTEGER NOT NULL,
 similarity REAL NOT NULL,
 PRIMARY KEY (run, finding_uid)
);

CREATE INDEX IF NOT EXISTS finding_clusters_cluster ON finding_clusters(run, cluster);
"""


@dataclass
class Row:
    uid: str
    title: str
    text: str
    severity: str
    protocol: str
    tags: list[str]
    categories: list[str]
    date: str | None


LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
URL_RE = re.compile(r"https?://\S+")


def embedding_text(title: str, description: str | None, limit: int = 1200) -> str:
    # Keep meaning, drop what isn't: code blocks, link targets, bare URLs.
    body = URL_RE.sub(" ", LINK_RE.sub(r"\1", FENCE_RE.sub(" ", description or "")))
    return re.sub(r"\s+", " ", f"{title}. {body}").strip()[:limit]


def load_rows(conn: sqlite3.Connection) -> list[Row]:
    rows = conn.execute(
        f"""
        SELECT f.uid, f.title, f.description, f.severity, f.tags, r.protocol, r.categories, r.report_date, r.id AS rid
        FROM findings f JOIN reports r ON r.id = f.report_id
        WHERE f.duplicate_of IS NULL AND f.severity IN ({",".join("?" * len(SEVERITIES))})
        ORDER BY f.uid
        """,
        SEVERITIES,
    )
    return [
        Row(
            uid=row["uid"],
            title=row["title"],
            text=embedding_text(row["title"], row["description"]),
            severity=row["severity"],
            protocol=protocol_key(row["protocol"], f"report-{row['rid']}"),
            tags=json.loads(row["tags"]) if row["tags"] else [],
            categories=json.loads(row["categories"]) if row["categories"] else [],
            date=row["report_date"],
        )
        for row in rows
    ]


def _text_hash(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]


def embed(rows: list[Row], cache: Path = CACHE, batch_size: int = 128) -> np.ndarray:
    """Normalized embeddings, reusing cached vectors whose text is unchanged."""
    cached: dict[str, np.ndarray] = {}
    if cache.exists():
        data = np.load(cache, allow_pickle=False)
        if str(data["model"]) == MODEL:
            cached = dict(zip(data["keys"].tolist(), data["vectors"]))

    keys = [f"{row.uid}|{_text_hash(row.text)}" for row in rows]
    missing = [i for i, key in enumerate(keys) if key not in cached]

    if missing:
        from sentence_transformers import SentenceTransformer
        import torch

        device = "mps" if torch.backends.mps.is_available() else "cpu"
        model = SentenceTransformer(MODEL, device=device)
        print(f"embedding {len(missing)} findings on {device} ({len(rows) - len(missing)} cached)")
        vectors = model.encode([rows[i].text for i in missing], batch_size=batch_size,
                               normalize_embeddings=True, show_progress_bar=True)
        for i, vector in zip(missing, vectors):
            cached[keys[i]] = vector.astype(np.float32)

        cache.parent.mkdir(parents=True, exist_ok=True)
        np.savez(cache, model=MODEL, keys=np.array(keys), vectors=np.stack([cached[k] for k in keys]))

    return np.stack([cached[key] for key in keys]).astype(np.float32)


def _distinctive_terms(rows: list[Row], labels: np.ndarray, k: int, top: int = 8) -> list[list[str]]:
    """Class-based TF-IDF over titles: terms frequent in a cluster, rare elsewhere."""
    from sklearn.feature_extraction.text import CountVectorizer

    documents = [""] * k
    for row, label in zip(rows, labels):
        documents[label] += " " + row.title
    # Each "document" is a whole cluster, so no min_df: a term found in only
    # one cluster is the most distinctive kind.
    vectorizer = CountVectorizer(stop_words="english", ngram_range=(1, 2),
                                 token_pattern=r"(?u)\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b")  # noqa: S106 - a regex, not a password
    counts = vectorizer.fit_transform(documents).astype(np.float64)
    tf = counts.multiply(1.0 / np.maximum(counts.sum(axis=1), 1)).tocsr()
    idf = np.log(1 + k / np.maximum((counts > 0).sum(axis=0).A1, 1))
    scores = tf.multiply(idf).tocsr()
    vocab = vectorizer.get_feature_names_out()
    result = []
    for label in range(k):
        row = scores.getrow(label)
        order = row.indices[np.argsort(-row.data)][:top]
        result.append([vocab[i] for i in order])
    return result


def cluster(conn: sqlite3.Connection, k: int = 500, seed: int = 0) -> str:
    from datetime import datetime, timezone
    from sklearn.cluster import KMeans

    conn.executescript(SCHEMA)
    rows = load_rows(conn)
    vectors = embed(rows)

    print(f"clustering {len(rows)} findings into {k} clusters")
    model = KMeans(n_clusters=k, n_init=4, random_state=seed).fit(vectors)
    labels = model.labels_
    centroids = model.cluster_centers_ / np.linalg.norm(model.cluster_centers_, axis=1, keepdims=True)
    similarity = np.einsum("ij,ij->i", vectors, centroids[labels])
    terms = _distinctive_terms(rows, labels, k)

    run = f"kmeans-{k}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}"
    conn.execute(
        "INSERT INTO cluster_runs (run, created_at, model, k, findings, params) VALUES (?, ?, ?, ?, ?, ?)",
        (run, datetime.now(timezone.utc).isoformat(), MODEL, k, len(rows), json.dumps({"seed": seed})),
    )
    conn.executemany(
        "INSERT INTO finding_clusters (run, finding_uid, cluster, similarity) VALUES (?, ?, ?, ?)",
        [(run, row.uid, int(label), float(sim)) for row, label, sim in zip(rows, labels, similarity)],
    )

    for label in range(k):
        members = np.flatnonzero(labels == label)
        if len(members) == 0:
            continue
        member_rows = [rows[i] for i in members]
        severities = Counter(row.severity for row in member_rows)
        protocols = len({row.protocol for row in member_rows})
        cohesion = float(similarity[members].mean())
        impact = sum(SEVERITY_WEIGHT[s] * n for s, n in severities.items())
        # Impact rewards serious, frequent issues; log(protocols) rewards issues
        # that recur across codebases (a pattern) over one audit's quirks.
        priority = impact * math.log1p(protocols) * cohesion / math.sqrt(len(members))
        typical = [rows[i].title for i in members[np.argsort(-similarity[members])][:5]]
        dates = sorted(row.date for row in member_rows if row.date)

        conn.execute(
            """
            INSERT INTO clusters (run, cluster, size, protocols, critical, high, medium, low, cohesion, priority,
                                  terms, typical_titles, tags, categories, first_date, last_date)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (run, label, len(members), protocols, severities["critical"], severities["high"],
             severities["medium"], severities["low"], cohesion, priority, json.dumps(terms[label]),
             json.dumps(typical), json.dumps(Counter(t for r in member_rows for t in r.tags).most_common(6)),
             json.dumps(Counter(c for r in member_rows for c in r.categories).most_common(4)),
             dates[0] if dates else None, dates[-1] if dates else None),
        )
    conn.commit()
    return run


def latest_run(conn: sqlite3.Connection) -> str | None:
    conn.executescript(SCHEMA)
    row = conn.execute("SELECT run FROM cluster_runs ORDER BY created_at DESC LIMIT 1").fetchone()
    return row["run"] if row else None
