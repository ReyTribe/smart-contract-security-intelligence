# Smart Contract Security Intelligence — V0

A Python-first foundation for continuously collecting public smart-contract audit evidence, preserving provenance, normalizing findings, and progressively turning recurring findings into security patterns and heuristics.

Core progression:

**Evidence → Finding → Pattern → Heuristic → Hypothesis → Verification → Evaluation**

V0 intentionally focuses on ingestion and evidence management before ML.

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
python -m src.cli.main init-db
python -m src.cli.main sources
python -m src.cli.main ingest --dry-run
pytest
```

See `PROJECT_ROADMAP.md` for the complete staged plan.
