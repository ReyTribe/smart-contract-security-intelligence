"""
Validity model: P(a contest judge rules a write-up VALID) from its text.

Trained on Sherlock judging repos (github.com/sherlock-audit/<contest>-judging)
in the older one-file-per-submission layout:
  invalid/NNN.md          judged invalid                     -> label 0
  invalid/<family>/NNN.md judged invalid, grouped duplicates  -> label 0
  NNN-H/ or NNN-M/*.md    judged valid; one folder per issue  -> label 1
                          family, the files are duplicates
Each file is "<handle>\\n\\n<claimed severity>\\n\\n# <title>\\n<write-up>".
Newer repos keep submissions as GitHub issues and have no `invalid/` folder;
they are skipped. Contests in knowledge/families/holdout.json are excluded.

The cloned repos are untrusted data: only their .md files are read, nothing in
them is executed. Clones live in data/learn/judged-repos/ (not versioned).

Evaluation is grouped by contest (GroupKFold), never random rows, because
duplicates of one issue would leak across a random split.

Advisory only: `score` writes probabilities for an audit's hypotheses; nothing
is dropped or regraded.
"""

import json
import math
import os
import re
import subprocess
import time
from datetime import date
from pathlib import Path

from scsi.config import PROJECT_ROOT
from scsi.learn.triage import LEARN_DIR

ORG = "sherlock-audit"
REPOS_DIR = LEARN_DIR / "judged-repos"
JUDGED = LEARN_DIR / "judged.jsonl"
HOLDOUT = PROJECT_ROOT / "knowledge" / "families" / "holdout.json"
STATE = "_state.json"
TITLE_MAX = 200
TEXT_MAX = 8000
FAMILY_RE = re.compile(r"^\d+-([HMhm])$")
FILE_RE = re.compile(r"^\d+(?:-best|-[hmlc])?\.md$")  # 012.md, 012-best.md, 002-m.md; not 1-report.md, extra.md
SEVERITY_RE = re.compile(r"^(critical|high|medium|low|info|informational|none|false)\b", re.I)  # "false": old form
CUT_RE = re.compile(r"^#{1,3}\s*Discussion\s*$", re.M)  # judge discussion, if a file carries one

# Structure features, in model order. Keep in sync with `structure()`.
STRUCT = [
    "claimed_high", "claimed_medium", "claimed_low", "has_code_block", "n_code_blocks", "has_poc_code",
    "has_poc_heading", "n_line_refs", "has_line_ref", "n_github_links", "log_len",
    "has_impact", "has_mitigation", "has_summary", "n_headings",
]
CODE_BLOCK_RE = re.compile(r"```")
POC_CODE_RE = re.compile(r"function\s+test\w*\s*\(|forge test|vm\.(prank|startPrank|warp|expectRevert|deal)\b"
                         r"|console\.log|def test_|#\[test\]")
POC_HEAD_RE = re.compile(r"^#+\s*(coded\s+)?(poc|proof of concept)\b", re.I | re.M)
LINE_REF_RE = re.compile(r"#L\d+|\.(sol|vy|rs|move|go|cairo)[:#]L?\d+", re.I)
GITHUB_RE = re.compile(r"https?://github\.com/\S+")
HEADING_RE = re.compile(r"^#{1,4}\s+\S", re.M)


# ---------------------------------------------------------------- collection

def holdout_contests(path: Path = HOLDOUT) -> set[str]:
    try:
        docs = json.loads(path.read_text()).get("documents", [])
    except (OSError, ValueError, AttributeError):
        return set()
    out = set()
    for d in docs:
        if d.get("source") == "sherlock":
            out.add(str(d.get("external_id", "")).removesuffix("-judging"))
            out.add(str(d.get("repo", "")).split("/")[-1].removesuffix("-judging"))
    return out - {""}


def contest_name(repo: str) -> str:
    return repo.removesuffix("-judging")


def parse_submission(raw: str) -> dict:
    """Handle, claimed severity, title and write-up body of one submission file."""
    raw = CUT_RE.split(raw, 1)[0]
    lines = raw.splitlines()
    i, handle, severity = 0, "", ""
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i < len(lines) and not lines[i].lstrip().startswith("#"):
        handle = lines[i].strip()
        i += 1
        while i < len(lines) and not lines[i].strip():
            i += 1
        m = SEVERITY_RE.match(lines[i].strip()) if i < len(lines) else None
        if m and len(lines[i].strip()) < 20:
            severity = m.group(1).lower().replace("informational", "info")
            i += 1
    rest = lines[i:]
    title = ""
    for j, line in enumerate(rest):
        if line.strip():
            if line.lstrip().startswith("#"):
                title = line.strip().lstrip("#").strip()
                rest = rest[j + 1:]
            break
    body = "\n".join(rest).strip()
    return {"handle": handle, "claimed_severity": severity, "title": title[:TITLE_MAX], "text": body[:TEXT_MAX]}


def _md_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.iterdir()
                  if p.is_file() and not p.is_symlink() and FILE_RE.match(p.name.lower()))


def repo_rows(contest: str, repo_dir: Path) -> list[dict]:
    """One row per submission file of a judging repo with an `invalid/` folder (else [])."""
    invalid = repo_dir / "invalid"
    if not invalid.is_dir() or invalid.is_symlink():
        return []
    # Invalid files sit in invalid/ directly, or in invalid/<family>/ when the judge grouped duplicates.
    groups: list[tuple[Path, int, str]] = [(invalid, 0, "")]
    groups += [(d, 0, "") for d in sorted(invalid.iterdir()) if d.is_dir() and not d.is_symlink()]
    for d in sorted(repo_dir.iterdir()):
        m = FAMILY_RE.match(d.name)
        if m and d.is_dir() and not d.is_symlink():
            groups.append((d, 1, m.group(1).upper()))
    rows = []
    for folder, label, judged in groups:
        files = _md_files(folder)
        size = 1 if folder == invalid else len(files)
        for f in files:
            try:
                sub = parse_submission(f.read_text(errors="replace"))
            except OSError:
                continue
            if not (sub["title"] or sub["text"]):
                continue
            rows.append({
                "contest": contest, "path": str(f.relative_to(repo_dir)),
                "claimed_severity": sub["claimed_severity"], "judged_severity": judged,
                "label": label, "family_size": size,
                "title": sub["title"], "text": sub["text"],
            })
    return rows


def build_rows(repos_dir: Path = REPOS_DIR, holdout: set[str] | None = None) -> tuple[list[dict], dict]:
    """Rows from every cloned repo under repos_dir; holdout contests are excluded."""
    holdout = holdout_contests() if holdout is None else holdout
    rows, stats = [], {"repos": 0, "used": 0, "no_invalid_folder": 0, "holdout": 0}
    for d in sorted(p for p in repos_dir.iterdir() if p.is_dir() and not p.name.startswith(("_", "."))) \
            if repos_dir.is_dir() else []:
        stats["repos"] += 1
        contest = contest_name(d.name)
        if contest in holdout:
            stats["holdout"] += 1
            continue
        got = repo_rows(contest, d)
        if got:
            stats["used"] += 1
            rows += got
        else:
            stats["no_invalid_folder"] += 1
    return rows, stats


def _gh_items(path: str) -> list[dict]:
    """Every element of a (paginated) GitHub API list, one JSON object per line via --jq."""
    out = subprocess.run(["gh", "api", "--paginate", path, "--jq", ".[]"], capture_output=True, text=True,
                         timeout=120)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:300])
    return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def list_repos() -> list[str]:
    repos = _gh_items(f"orgs/{ORG}/repos?per_page=100")
    return sorted(r["name"] for r in repos if r["name"].endswith("-judging"))


def has_invalid_folder(repo: str) -> bool:
    try:
        items = _gh_items(f"repos/{ORG}/{repo}/contents/")
    except RuntimeError:
        return False
    return any(i.get("type") == "dir" and i.get("name") == "invalid" for i in items)


def clone(repo: str, dest: Path) -> bool:
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    out = subprocess.run(["git", "-c", "core.symlinks=false", "clone", "--quiet", "--depth", "1",
                          "--no-tags", f"https://github.com/{ORG}/{repo}.git", str(dest)],
                         capture_output=True, text=True, timeout=600, env=env)
    return out.returncode == 0


def collect(repos_dir: Path = REPOS_DIR, out: Path = JUDGED, limit: int | None = None,
            pause: float = 2.0) -> dict:
    """
    List the -judging repos, check each for an `invalid/` folder (one API call,
    cached in _state.json), shallow-clone the ones that have it (sequentially,
    skipping ones already cloned), then write judged.jsonl from all clones.
    """
    repos_dir.mkdir(parents=True, exist_ok=True)
    state_path = repos_dir / STATE
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError):
        state = {}
    holdout = holdout_contests()
    repos = list_repos()
    fetched = 0
    for repo in repos:
        dest = repos_dir / repo
        if contest_name(repo) in holdout:
            state[repo] = "holdout"
            continue
        if dest.is_dir() or state.get(repo) in {"no-invalid", "clone-failed"}:
            continue
        if limit is not None and fetched >= limit:
            break
        if not has_invalid_folder(repo):
            state[repo] = "no-invalid"
        else:
            fetched += 1
            ok = clone(repo, dest)
            state[repo] = "cloned" if ok else "clone-failed"
            print(f"{'cloned' if ok else 'FAILED'} {repo}", flush=True)
            time.sleep(pause)
        state_path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    state_path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    rows, stats = build_rows(repos_dir, holdout)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(json.dumps(r) + "\n" for r in rows))
    counts = {s: sum(v == s for v in state.values()) for s in ("cloned", "no-invalid", "holdout", "clone-failed")}
    pending = sum(1 for r in repos if r not in state and not (repos_dir / r).is_dir())
    return {"listed": len(repos), "state": counts, "not_yet_checked": pending, **stats,
            "rows": len(rows), "valid": sum(r["label"] for r in rows)}


def read(path: Path = JUDGED) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------- features

def structure(title: str, text: str, severity: str) -> dict:
    sev = (severity or "").lower()
    blocks = len(CODE_BLOCK_RE.findall(text)) // 2
    lower = text.lower()
    refs = len(LINE_REF_RE.findall(text))
    return {
        "claimed_high": int(sev in {"high", "critical"}),
        "claimed_medium": int(sev == "medium"),
        "claimed_low": int(sev in {"low", "info", "none"}),
        "has_code_block": int(blocks > 0),
        "n_code_blocks": min(blocks, 20),
        "has_poc_code": int(bool(POC_CODE_RE.search(text))),
        "has_poc_heading": int(bool(POC_HEAD_RE.search(text))),
        "n_line_refs": min(refs, 30),
        "has_line_ref": int(refs > 0),
        "n_github_links": min(len(GITHUB_RE.findall(text)), 30),
        "log_len": round(math.log1p(len(title) + len(text)), 3),
        "has_impact": int("impact" in lower),
        "has_mitigation": int("mitigation" in lower or "recommend" in lower),
        "has_summary": int("summary" in lower),
        "n_headings": min(len(HEADING_RE.findall(text)), 30),
    }


URL_RE = re.compile(r"https?://\S+|\b[\w.-]+\.(?:sol|rs|vy|move|go|ts|js)#L\d+(?:-L\d+)?\b")


def doc(title: str, text: str, severity: str) -> str:
    """The text the vectorizer sees: title twice (it is the claim), severity token, write-up. Links and file#line
    anchors are dropped: their path fragments are protocol names, not a reason a finding is valid."""
    text = URL_RE.sub(" ", text)
    return f"{title}\n{title}\nseverity_{(severity or 'none').lower()}\n{text}"


WORD_PATTERN = r"(?u)\b[a-zA-Z_][a-zA-Z0-9_]{1,30}\b"


def _vocab(rows: list[dict], min_contests: int) -> list[str]:
    """Terms that appear in at least `min_contests` contests: general language, not protocol names."""
    from sklearn.feature_extraction.text import CountVectorizer

    per_contest: dict[str, list[str]] = {}
    for r in rows:
        per_contest.setdefault(r["contest"], []).append(doc(r["title"], r["text"], r["claimed_severity"]))
    cv = CountVectorizer(token_pattern=WORD_PATTERN, lowercase=True, ngram_range=(1, 2), binary=True,
                         min_df=min(min_contests, len(per_contest)), max_features=30000)
    cv.fit(["\n".join(docs) for docs in per_contest.values()])
    return sorted(cv.vocabulary_)


def _vectorizer(vocab: list[str]):
    from sklearn.feature_extraction.text import TfidfVectorizer

    return TfidfVectorizer(token_pattern=WORD_PATTERN, lowercase=True, ngram_range=(1, 2), sublinear_tf=True,
                           vocabulary=vocab)


def _struct_matrix(rows: list[dict]):
    import numpy as np

    return np.array([[float(structure(r["title"], r["text"], r["claimed_severity"])[n]) for n in STRUCT]
                     for r in rows])


class Model:
    """TF-IDF + standardised structure features -> logistic regression."""

    def __init__(self, C: float = 1.0, min_contests: int = 5):
        self.C, self.min_contests = C, min_contests

    def _X(self, rows: list[dict]):
        from scipy.sparse import csr_matrix, hstack

        T = self.vec.transform([doc(r["title"], r["text"], r["claimed_severity"]) for r in rows])
        S = (_struct_matrix(rows) - self.mean) / self.scale
        return hstack([T, csr_matrix(S)]).tocsr()

    def fit(self, rows: list[dict]) -> "Model":
        import numpy as np
        from sklearn.linear_model import LogisticRegression

        self.vocab = _vocab(rows, self.min_contests)
        self.vec = _vectorizer(self.vocab)
        self.vec.fit([doc(r["title"], r["text"], r["claimed_severity"]) for r in rows])
        S = _struct_matrix(rows)
        self.mean = S.mean(axis=0)
        self.scale = np.where(S.std(axis=0) > 0, S.std(axis=0), 1.0)
        y = np.array([r["label"] for r in rows])
        self.lr = LogisticRegression(C=self.C, max_iter=3000, class_weight="balanced", solver="liblinear")
        self.lr.fit(self._X(rows), y)
        return self

    def predict(self, rows: list[dict]):
        return self.lr.predict_proba(self._X(rows))[:, 1]

    def to_json(self) -> dict:
        n = len(self.vocab)
        coef = self.lr.coef_[0]
        return {
            "kind": "tfidf-logistic-regression",
            "vocab": self.vocab, "idf": [round(float(v), 5) for v in self.vec.idf_],
            "term_coef": [round(float(v), 5) for v in coef[:n]],
            "struct": STRUCT, "struct_mean": [round(float(v), 5) for v in self.mean],
            "struct_scale": [round(float(v), 5) for v in self.scale],
            "struct_coef": [round(float(v), 5) for v in coef[n:]],
            "intercept": round(float(self.lr.intercept_[0]), 5),
            "C": self.C, "min_contests": self.min_contests,
        }


def predict_one(model: dict, title: str, text: str, severity: str) -> tuple[float, list]:
    """Probability and the top contributing terms/features (log-odds) for one write-up."""
    import numpy as np

    vec = model.get("_vectorizer")
    if vec is None:
        vec = _vectorizer(model["vocab"])
        vec.fit(["x"])  # sets up the analyzer; the fixed vocabulary stays, idf is replaced below
        vec.idf_ = np.array(model["idf"])
        model["_vectorizer"] = vec
    t = vec.transform([doc(title, text, severity)])
    coef = model["term_coef"]
    contrib = [(model["vocab"][j], float(v) * coef[j]) for j, v in zip(t.indices, t.data)]
    feats = structure(title, text, severity)
    for name, mean, scale, c in zip(model["struct"], model["struct_mean"], model["struct_scale"],
                                    model["struct_coef"]):
        contrib.append((f"[{name}={feats[name]:g}]", c * (feats[name] - mean) / (scale or 1.0)))
    z = model["intercept"] + sum(c for _, c in contrib)
    contrib.sort(key=lambda t: -abs(t[1]))
    return 1 / (1 + math.exp(-z)), contrib


# ---------------------------------------------------------------- evaluation

def grouped_probs(rows: list[dict], n_splits: int = 5, **kw) -> list[float]:
    """Held-out probability for every row; folds are whole contests (GroupKFold)."""
    from sklearn.model_selection import GroupKFold

    groups = [r["contest"] for r in rows]
    n_splits = min(n_splits, len(set(groups)))
    probs = [0.0] * len(rows)
    for train_idx, test_idx in GroupKFold(n_splits=n_splits).split(rows, groups=groups):
        model = Model(**kw).fit([rows[i] for i in train_idx])
        for i, p in zip(test_idx, model.predict([rows[i] for i in test_idx])):
            probs[i] = float(p)
    return probs


THRESHOLDS = (0.3, 0.5, 0.7, 0.8, 0.9)
BUDGETS = (0.25, 0.5, 0.75, 0.9)


def evaluate(rows: list[dict], probs: list[float]) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = [r["label"] for r in rows]
    base = sum(y) / len(y)
    by_contest: dict[str, list[int]] = {}
    for i, r in enumerate(rows):
        by_contest.setdefault(r["contest"], []).append(i)
    per_contest_auc = [roc_auc_score([y[i] for i in it], [probs[i] for i in it])
                       for it in by_contest.values() if 0 < sum(y[i] for i in it) < len(it)]
    thresholds = {}
    for t in THRESHOLDS:
        kept = [i for i, p in enumerate(probs) if p >= t]
        tp = sum(y[i] for i in kept)
        dropped_invalid = sum(1 - y[i] for i, p in enumerate(probs) if p < t)
        thresholds[str(t)] = {"kept": len(kept), "precision": round(tp / len(kept), 3) if kept else None,
                              "recall": round(tp / sum(y), 3),
                              "invalid_dropped": round(dropped_invalid / (len(y) - sum(y)), 3)}
    budget = {}
    for k in BUDGETS:
        kept = []
        for it in by_contest.values():
            n = max(1, round(k * len(it)))
            kept += sorted(it, key=lambda i: -probs[i])[:n]
        tp = sum(y[i] for i in kept)
        budget[f"top_{int(k * 100)}pct"] = {"kept": len(kept), "precision": round(tp / len(kept), 3),
                                            "lift": round(tp / len(kept) / base, 3)}
    return {
        "rows": len(rows), "valid": sum(y), "contests": len(by_contest), "base_valid_rate": round(base, 3),
        "auc": round(float(roc_auc_score(y, probs)), 3),
        "auc_per_contest_mean": round(sum(per_contest_auc) / len(per_contest_auc), 3) if per_contest_auc else None,
        "average_precision_invalid": round(float(average_precision_score([1 - v for v in y],
                                                                          [-p for p in probs])), 3),
        "invalid_base_rate": round(1 - base, 3),
        "thresholds": thresholds, "precision_at_budget": budget,
    }


def structure_only_auc(rows: list[dict], n_splits: int = 5) -> float:
    """Baseline: the same grouped evaluation with structure features only (no words)."""
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import GroupKFold
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    X, y = _struct_matrix(rows), np.array([r["label"] for r in rows])
    groups = [r["contest"] for r in rows]
    probs = np.zeros(len(rows))
    for tr, te in GroupKFold(n_splits=min(n_splits, len(set(groups)))).split(X, groups=groups):
        m = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced"))
        probs[te] = m.fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
    return round(float(roc_auc_score(y, probs)), 3)


def train(rows: list[dict], out_dir: Path = LEARN_DIR, C: float = 1.0, min_contests: int = 5) -> tuple[dict, Path]:
    probs = grouped_probs(rows, C=C, min_contests=min_contests)
    metrics = evaluate(rows, probs)
    metrics["auc_structure_only"] = structure_only_auc(rows)
    model = Model(C=C, min_contests=min_contests).fit(rows)
    payload = model.to_json()
    terms = sorted(zip(payload["vocab"], payload["term_coef"]), key=lambda t: t[1])
    payload |= {
        "trained_at": date.today().isoformat(),
        "data": {"rows": len(rows), "valid": sum(r["label"] for r in rows),
                 "contests": len({r["contest"] for r in rows})},
        "metrics": metrics,
        "top_valid_terms": [[t, c] for t, c in terms[::-1][:40]],
        "top_invalid_terms": [[t, c] for t, c in terms[:40]],
        "struct_readable": sorted(zip(STRUCT, payload["struct_coef"]), key=lambda t: -abs(t[1])),
        "note": "Advisory validity model. Label: Sherlock judged the submission valid (in a NNN-H/M family "
                "folder) or invalid (invalid/). Evaluated grouped by contest. Class-balanced, so probabilities "
                "are rank scores more than calibrated rates; compare against the per-contest ordering.",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"judged-model-{payload['trained_at']}.json"
    path.write_text(json.dumps(payload) + "\n")
    summary = {k: payload[k] for k in ("trained_at", "data", "metrics", "top_valid_terms", "top_invalid_terms",
                                       "struct_readable")}
    (out_dir / f"judged-metrics-{payload['trained_at']}.json").write_text(json.dumps(summary, indent=1) + "\n")
    return payload, path


def format_metrics(m: dict) -> str:
    lines = [f"grouped by contest ({m['contests']} contests, {m['rows']} rows, base valid rate "
             f"{m['base_valid_rate']}): AUC {m['auc']} (mean per contest {m['auc_per_contest_mean']}); "
             f"structure-only AUC {m.get('auc_structure_only')}; AP for invalid {m['average_precision_invalid']} "
             f"vs invalid base rate {m['invalid_base_rate']}"]
    for t, v in m["thresholds"].items():
        lines.append(f"  p>={t}: keep {v['kept']}, precision {v['precision']}, recall {v['recall']}, "
                     f"invalid dropped {v['invalid_dropped']}")
    for k, v in m["precision_at_budget"].items():
        lines.append(f"  {k} per contest: keep {v['kept']}, precision {v['precision']} "
                     f"(base {m['base_valid_rate']}, lift {v['lift']})")
    return "\n".join(lines)


# ---------------------------------------------------------------- scoring

def latest_model(directory: Path = LEARN_DIR) -> Path | None:
    models = sorted(directory.glob("judged-model-*.json"))
    return models[-1] if models else None


def hypothesis_text(h) -> tuple[str, str, str]:
    """A hypothesis as a write-up: title, body (sections like a submission), claimed severity."""
    parts = ["## Summary", h.description, "## Root Cause", *[f"- {loc}" for loc in h.locations]]
    if h.preconditions:
        parts += ["## Internal Pre-conditions", *[f"- {p}" for p in h.preconditions]]
    if h.attack_path:
        parts += ["## Attack Path", *[f"{i}. {s}" for i, s in enumerate(h.attack_path, 1)]]
    parts += ["## Impact", h.impact]
    if h.poc_plan:
        parts += ["## PoC", h.poc_plan]
    if h.recommendation:
        parts += ["## Mitigation", h.recommendation]
    sev = h.final_severity
    return h.title, "\n\n".join(p for p in parts if p), "high" if sev == "critical" else sev


def score(audit_dir: Path, model_path: Path | None = None) -> dict:
    """Write AUDIT/validity-model.json: P(valid) and top contributing terms per merged hypothesis."""
    from scsi.learn import dataset

    model_path = model_path or latest_model()
    if not model_path:
        raise FileNotFoundError("no validity model in data/learn (run `scsi learn judged train`)")
    model = json.loads(model_path.read_text())
    merged, _, _, _ = dataset.load_audit(audit_dir)
    items = []
    for h in merged:
        title, text, sev = hypothesis_text(h)
        p, contrib = predict_one(model, title, text, sev)
        items.append({
            "id": h.id, "title": h.title[:160], "tier": h.tier, "final_severity": h.final_severity,
            "probability": round(p, 3),
            "toward_valid": [[n, round(c, 3)] for n, c in contrib if c > 0][:5],
            "toward_invalid": [[n, round(c, 3)] for n, c in contrib if c < 0][:5],
        })
    items.sort(key=lambda it: it["probability"])
    result = {
        "model": model_path.name,
        "advisory": "Validity scores from a text model trained on Sherlock judged submissions. A low score is a "
                    "reason for the skeptic to look harder, never a reason to drop or regrade a finding without the "
                    "PoC or skeptic process. Scores rank; they are not calibrated rates.",
        "held_out_auc": model.get("metrics", {}).get("auc"),
        "hypotheses": items,
    }
    (audit_dir / "validity-model.json").write_text(json.dumps(result, indent=1) + "\n")
    return result
