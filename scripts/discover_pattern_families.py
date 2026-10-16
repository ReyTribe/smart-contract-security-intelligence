import json
from collections import defaultdict
from pathlib import Path

import numpy as np


CANDIDATES_PATH = Path("data/ml/candidate_patterns.json")
FINDINGS_PATH = Path("data/ml/findings_cleaned.jsonl")
OUTPUT_PATH = Path("data/ml/pattern_family_candidates.json")


def main() -> None:
    print("==========================================")
    print("SECURITY PATTERN FAMILY DISCOVERY")
    print("==========================================")

    with FINDINGS_PATH.open("r", encoding="utf-8") as f:
        findings = [json.loads(line) for line in f]

    with CANDIDATES_PATH.open("r", encoding="utf-8") as f:
        candidates = json.load(f)

    finding_lookup = {
        finding["id"]: finding
        for finding in findings
    }

    # Build an undirected graph from strong semantic relationships.
    graph = defaultdict(set)

    for item in candidates:
        source_id = item["finding_id"]

        for neighbor in item["neighbors"]:
            target_id = neighbor["finding_id"]
            similarity = neighbor["similarity"]

            # For family discovery we use a stronger threshold
            # than the broad neighborhood threshold.
            if similarity >= 0.70:
                graph[source_id].add(target_id)
                graph[target_id].add(source_id)

    visited = set()
    families = []

    for finding_id in finding_lookup:
        if finding_id in visited:
            continue

        # Discover a connected semantic component.
        stack = [finding_id]
        component = set()

        while stack:
            current = stack.pop()

            if current in visited:
                continue

            visited.add(current)
            component.add(current)

            for neighbor in graph.get(current, set()):
                if neighbor not in visited:
                    stack.append(neighbor)

        # Only keep components with at least 3 findings.
        if len(component) < 3:
            continue

        members = []

        for member_id in component:
            finding = finding_lookup[member_id]

            title = finding["text"].split(
                "\n",
                1,
            )[0].replace("Title: ", "")

            members.append(
                {
                    "finding_id": member_id,
                    "severity": finding["severity"],
                    "title": title,
                }
            )

        members.sort(
            key=lambda item: item["finding_id"]
        )

        families.append(
            {
                "size": len(members),
                "findings": members,
            }
        )

    families.sort(
        key=lambda family: family["size"],
        reverse=True,
    )

    with OUTPUT_PATH.open("w", encoding="utf-8") as f:
        json.dump(
            families,
            f,
            indent=2,
            ensure_ascii=False,
        )

    print(f"Findings loaded:       {len(findings):,}")
    print(f"Candidate families:    {len(families):,}")
    print(f"Output:                {OUTPUT_PATH}")
    print()
    print("Status: SUCCESS")
    print("==========================================")


if __name__ == "__main__":
    main()
