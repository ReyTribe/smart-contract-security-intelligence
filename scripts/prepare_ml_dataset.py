import re
import sqlite3
from pathlib import Path

DB_PATH = "data/security_intelligence.db"
OUTPUT_PATH = "data/ml/findings_cleaned.jsonl"


def clean_text(text: str | None) -> str:
    if not text:
        return ""

    # Remove fenced code blocks.
    text = re.sub(r"```.*?```", " ", text, flags=re.DOTALL)

    # Remove inline Markdown emphasis/backticks.
    text = text.replace("`", "")
    text = re.sub(r"\*\*(.*?)\*\*", r"\1", text)
    text = re.sub(r"\*(.*?)\*", r"\1", text)

    # Normalize whitespace.
    text = re.sub(r"\s+", " ", text)

    return text.strip()


def build_embedding_text(row: tuple) -> str:
    (
        title,
        description,
        impact,
        recommendation,
    ) = row

    parts = []

    if title:
        parts.append(f"Title: {clean_text(title)}")

    if description:
        parts.append(f"Description: {clean_text(description)}")

    if impact:
        parts.append(f"Impact: {clean_text(impact)}")

    if recommendation:
        parts.append(f"Recommendation: {clean_text(recommendation)}")

    return "\n".join(parts)


def main() -> None:
    output = Path(OUTPUT_PATH)
    output.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)

    rows = conn.execute(
        """
        SELECT
            id,
            severity,
            title,
            description,
            impact,
            recommendation
        FROM findings
        ORDER BY id
        """
    ).fetchall()

    conn.close()

    with output.open("w", encoding="utf-8") as f:
        for finding_id, severity, title, description, impact, recommendation in rows:
            text = build_embedding_text(
                (
                    title,
                    description,
                    impact,
                    recommendation,
                )
            )

            record = {
                "id": finding_id,
                "severity": severity,
                "text": text,
            }

            import json

            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    print("==========================================")
    print("ML DATASET PREPARATION")
    print("==========================================")
    print(f"Findings processed: {len(rows):,}")
    print(f"Output file:        {OUTPUT_PATH}")
    print("Status:              SUCCESS")


if __name__ == "__main__":
    main()
