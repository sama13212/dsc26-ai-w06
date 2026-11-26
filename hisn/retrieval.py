
"""Runbook search over hisn/data/runbooks."""
from __future__ import annotations

import re
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


RUNBOOK_DIR = Path(__file__).resolve().parent / "data" / "runbooks"


def _load_runbooks() -> list[dict]:
    runbooks = []

    for path in sorted(RUNBOOK_DIR.glob("RB-*.md")):
        content = path.read_text(encoding="utf-8")

        match = re.match(r"\s*---\s*\n(.*?)\n---\s*\n?(.*)", content, re.DOTALL)

        metadata = {}
        body = content

        if match:
            for line in match.group(1).splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    metadata[key.strip()] = value.strip().strip("\"'")

            body = match.group(2).strip()

        runbook_id = metadata.get("id", path.stem)
        title = metadata.get("title", path.stem)

        runbooks.append({
            "id": runbook_id,
            "title": title,
            "body": body,
        })

    return runbooks


def search_runbooks(query: str, k: int = 3) -> list[dict]:
    """Search Hisn's SOC runbooks using TF-IDF."""

    if not isinstance(query, str) or not query.strip():
        return []

    k = max(1, min(10, int(k)))

    runbooks = _load_runbooks()

    if not runbooks:
        return []

    documents = [
        f"{rb['title']} {rb['title']} {rb['body']}"
        for rb in runbooks
    ]

    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2),
        sublinear_tf=True,
    )

    matrix = vectorizer.fit_transform(documents)
    query_vector = vectorizer.transform([query.strip()])

    scores = cosine_similarity(query_vector, matrix).flatten()

    results = []

    for rb, score in zip(runbooks, scores):
        body = rb["body"]
        snippet = re.sub(r"\s+", " ", body).strip()[:240]

        results.append({
            "id": rb["id"],
            "title": rb["title"],
            "snippet": snippet,
            "score": float(score),
        })

    results.sort(key=lambda x: (-x["score"], x["id"]))

    return results[:k]
