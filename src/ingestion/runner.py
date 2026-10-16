from pathlib import Path

from src.ingestion.sources.pashov import PashovAdapter
from src.storage.db import connect, sha256_text


def ingest_pashov():
    adapter = PashovAdapter()
    conn = connect()

    raw_root = Path("data/raw/pashov")
    raw_root.mkdir(parents=True, exist_ok=True)

    discovered = list(adapter.discover())

    print(f"Discovered: {len(discovered)} reports")

    downloaded = 0
    skipped = 0
    failed = 0

    for number, item in enumerate(discovered, start=1):
        try:
            fetched = adapter.fetch(item)

            if fetched.content is None:
                print(f"[{number}/{len(discovered)}] EMPTY: {item.title}")
                failed += 1
                continue

            content_hash = sha256_text(fetched.content)

            safe_name = item.external_id.replace("/", "__")
            raw_path = raw_root / safe_name
            raw_path.write_text(fetched.content, encoding="utf-8")

            existing = conn.execute(
                """
                SELECT id, content_hash
                FROM source_items
                WHERE source = ? AND external_id = ?
                """,
                (item.source, item.external_id),
            ).fetchone()

            if existing and existing[1] == content_hash:
                skipped += 1
                print(f"[{number}/{len(discovered)}] unchanged: {item.title}")
                continue

            now = fetched.discovered_at.isoformat()

            conn.execute(
                """
                INSERT INTO source_items
                (
                    source,
                    external_id,
                    title,
                    url,
                    content_hash,
                    raw_path,
                    first_seen,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source, external_id)
                DO UPDATE SET
                    title = excluded.title,
                    url = excluded.url,
                    content_hash = excluded.content_hash,
                    raw_path = excluded.raw_path,
                    last_seen = excluded.last_seen
                """,
                (
                    fetched.source,
                    fetched.external_id,
                    fetched.title,
                    fetched.url,
                    content_hash,
                    str(raw_path),
                    now,
                    now,
                ),
            )

            conn.commit()

            downloaded += 1
            print(f"[{number}/{len(discovered)}] saved: {item.title}")

        except Exception as exc:
            failed += 1
            print(f"[{number}/{len(discovered)}] FAILED: {item.title} -> {exc}")

    conn.close()

    print()
    print("=== PASHOV INGESTION COMPLETE ===")
    print(f"Discovered : {len(discovered)}")
    print(f"Downloaded : {downloaded}")
    print(f"Unchanged  : {skipped}")
    print(f"Failed     : {failed}")


if __name__ == "__main__":
    ingest_pashov()
