import json
from pathlib import Path

import numpy as np
import torch
from sentence_transformers import SentenceTransformer


INPUT_PATH = Path("data/ml/findings_cleaned.jsonl")
EMBEDDINGS_PATH = Path("data/ml/findings_embeddings.npy")
METADATA_PATH = Path("data/ml/findings_metadata.json")


def main() -> None:
    records = []

    with INPUT_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            records.append(json.loads(line))

    texts = [record["text"] for record in records]

    device = "mps" if torch.backends.mps.is_available() else "cpu"

    print("==========================================")
    print("SECURITY FINDING EMBEDDINGS")
    print("==========================================")
    print(f"Findings:       {len(records):,}")
    print(f"Device:         {device}")
    print("Model:          all-MiniLM-L6-v2")
    print("Embedding size: 384")
    print("------------------------------------------")

    model = SentenceTransformer(
        "all-MiniLM-L6-v2",
        device=device,
    )

    print("Generating embeddings...")

    embeddings = model.encode(
        texts,
        batch_size=32,
        show_progress_bar=True,
        normalize_embeddings=True,
    )

    embeddings = np.asarray(embeddings, dtype=np.float32)

    np.save(EMBEDDINGS_PATH, embeddings)

    metadata = [
        {
            "id": record["id"],
            "severity": record["severity"],
        }
        for record in records
    ]

    with METADATA_PATH.open("w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print("------------------------------------------")
    print(f"Embedding matrix: {embeddings.shape}")
    print(f"Saved embeddings: {EMBEDDINGS_PATH}")
    print(f"Saved metadata:   {METADATA_PATH}")
    print("Status:            SUCCESS")
    print("==========================================")


if __name__ == "__main__":
    main()
