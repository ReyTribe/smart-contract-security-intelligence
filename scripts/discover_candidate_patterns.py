import json
from pathlib import Path

import numpy as np
from sklearn.neighbors import NearestNeighbors


EMBEDDINGS_PATH = Path("data/ml/findings_embeddings.npy")
FINDINGS_PATH = Path("data/ml/findings_cleaned.jsonl")
OUTPUT_PATH = Path("data/ml/candidate_patterns.json")


def main() -> None:
    print("==========================================")
    print("CANDIDATE PATTERN DISCOVERY")
    print("==========================================")

    embeddings = np.load(EMBEDDINGS_PATH)

    with FINDINGS_PATH.open("r", encoding="utf-8") as f:
        findings = [json.loads(line) for line in f]

    print(f"Findings loaded: {len(findings):,}")
    print(f"Embedding shape: {embeddings.shape}")
    print()

    # Find the nearest semantic neighbors.
    # We request 11 because the finding itself is normally
    # returned as the first neighbor.
    nn = NearestNeighbors(
        n_neighbors=11,
        metric="cosine",
        algorithm="brute",
    )

    nn.fit(embeddings)

    distances, indices = nn.kneighbors(embeddings)

    # Build a lookup so we can identify findings quickly.
    finding_lookup = {
        finding["id"]: finding
        for finding in findings
    }

    # Store unique relationships as undirected pairs.
    # (A, B) and (B, A) become the same relationship.
    relationships = {}

    for i, finding in enumerate(findings):
        source_id = finding["id"]

        for neighbor_index, distance in zip(
            indices[i],
            distances[i],
        ):
            neighbor_id = findings[neighbor_index]["id"]

            # Never create a finding -> itself relationship.
            if source_id == neighbor_id:
                continue

            similarity = 1.0 - float(distance)

            # Only retain reasonably strong semantic relationships.
            if similarity < 0.50:
                continue

            pair = tuple(sorted((source_id, neighbor_id)))

            # Keep the strongest similarity if the same pair
            # appears more than once.
            if (
                pair not in relationships
                or similarity > relationships[pair]["similarity"]
            ):
                relationships[pair] = {
                    "finding_a": pair[0],
                    "finding_b": pair[1],
                    "similarity": round(similarity, 4),
                }

    # Build a clean neighborhood for every finding.
    neighborhoods = {
        finding["id"]: []
        for finding in findings
    }

    for relationship in relationships.values():
        finding_a = relationship["finding_a"]
        finding_b = relationship["finding_b"]
        similarity = relationship["similarity"]

        title_a = finding_lookup[finding_a]["text"].split(
            "\n",
            1,
        )[0].replace("Title: ", "")

        title_b = finding_lookup[finding_b]["text"].split(
            "\n",
            1,
        )[0].replace("Title: ", "")

        neighborhoods[finding_a].append(
            {
                "finding_id": finding_b,
                "similarity": similarity,
                "title": title_b,
            }
        )

        neighborhoods[finding_b].append(
            {
                "finding_id": finding_a,
                "similarity": similarity,
                "title": title_a,
            }
        )

    candidates = []

    for finding in findings:
        finding_id = finding["id"]
        neighbors = neighborhoods[finding_id]

        neighbors.sort(
            key=lambda item: item["similarity"],
            reverse=True,
        )

        # Keep the strongest 10 neighbors for each finding.
        neighbors = neighbors[:10]

        if not neighbors:
            continue

        candidates.append(
            {
                "finding_id": finding_id,
                "severity": finding["severity"],
                "title": finding["text"].split(
                    "\n",
                    1,
                )[0].replace("Title: ", ""),
                "strong_neighbor_count": len(neighbors),
                "neighbors": neighbors,
            }
        )

    candidates.sort(
        key=lambda item: (
            item["strong_neighbor_count"],
            max(
                [n["similarity"] for n in item["neighbors"]],
                default=0,
            ),
        ),
        reverse=True,
    )

    with OUTPUT_PATH.open("w", encoding="utf-8") as f:
        json.dump(
            candidates,
            f,
            indent=2,
            ensure_ascii=False,
        )

    print(f"Unique semantic relationships: {len(relationships):,}")
    print(f"Candidates generated:          {len(candidates):,}")
    print(f"Saved to:                       {OUTPUT_PATH}")
    print()
    print("Status: SUCCESS")
    print("==========================================")


if __name__ == "__main__":
    main()
