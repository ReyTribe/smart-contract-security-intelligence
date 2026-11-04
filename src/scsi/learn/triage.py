"""
Triage ranker: P(hypothesis matches a real Medium+) from audit-time features.

Trained with logistic regression (readable coefficients, saved as JSON) and
evaluated leave-one-contest-out against the current rules ("reported" = the
report's Confirmed/Likely tiers at Medium or above, or severity-disputed).

The questions the evaluation answers:
  - ranking quality on held-out contests (AUC, model vs a rule score);
  - "second look": among hypotheses the report left below Medium, do the
    model's top-k per contest contain the real ones (found but unreported)?
  - precision at the rules' own budget (as many flags as the report has).

Advisory only: `score` writes probabilities; nothing is dropped or regraded.
"""

import json
import math
from datetime import date
from pathlib import Path

from scsi.config import PROJECT_ROOT
from scsi.learn import dataset

LEARN_DIR = PROJECT_ROOT / "data" / "learn"
SECOND_LOOK_K = 3
SECOND_LOOK_MIN_PROB = 0.2
TIER_RANK = {"confirmed": 3, "likely": 2, "informational": 1, "rejected": 0}


def _xy(rows: list[dict], names: list[str]):
    import numpy as np

    X = np.array([[float(r["features"].get(n, 0)) for n in names] for r in rows])
    y = np.array([int(r["label"]) for r in rows])
    return X, y


def rule_score(r: dict) -> float:
    """The current rules as a ranking: report tier first, then graded severity."""
    f = r["features"]
    return 10 * int(r["reported"]) + 3 * TIER_RANK.get(r["tier"], 0) + f["final_sev"]


def second_look_baseline(r: dict) -> float:
    """A hand rule for the second-look list: hunters' severity, then how many hunters agreed."""
    f = r["features"]
    return 10 * f["hunter_sev_max"] + f["n_hunters"] - 5 * f["poc_failed"]


def _lr(C: float = 0.3):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    return make_pipeline(StandardScaler(), LogisticRegression(C=C, max_iter=2000))


def _gb():
    from sklearn.ensemble import GradientBoostingClassifier

    return GradientBoostingClassifier(n_estimators=150, max_depth=2, learning_rate=0.05, subsample=0.8, random_state=0)


def _auc(y, s) -> float | None:
    from sklearn.metrics import roc_auc_score

    return round(float(roc_auc_score(y, s)), 3) if 0 < sum(y) < len(y) else None


def loco(rows: list[dict], names: list[str], make=_lr) -> dict[int, float]:
    """Held-out probability for every labelled row, one contest left out at a time."""
    groups = sorted({r["group"] for r in rows})
    out: dict[int, float] = {}
    for g in groups:
        train = [r for r in rows if r["group"] != g]
        test_idx = [i for i, r in enumerate(rows) if r["group"] == g]
        X, y = _xy(train, names)
        if len(set(y)) < 2:
            continue
        model = make().fit(X, y)
        Xt, _ = _xy([rows[i] for i in test_idx], names)
        for i, p in zip(test_idx, model.predict_proba(Xt)[:, 1]):
            out[i] = float(p)
    return out


def evaluate(rows: list[dict], probs: dict[int, float], k: int = SECOND_LOOK_K) -> dict:
    """Model vs current rules on held-out predictions (rows = labelled rows, probs from `loco`)."""
    idx = [i for i in range(len(rows)) if i in probs]
    y = [rows[i]["label"] for i in idx]
    by_group: dict[str, list[int]] = {}
    for i in idx:
        by_group.setdefault(rows[i]["group"], []).append(i)

    second = {"k": k, "missed_real": 0, "model_hits": 0, "model_flags": 0, "baseline_hits": 0, "per_contest": {}}
    budget = {"rules_tp": 0, "rules_flags": 0, "model_tp": 0, "model_flags": 0, "positives": 0}
    for g, items in by_group.items():
        pool = [i for i in items if not rows[i]["reported"] and not rows[i]["features"]["poc_failed"]]
        real = {i for i in pool if rows[i]["label"] == 1}
        top = sorted(pool, key=lambda i: -probs[i])[:k]
        top = [i for i in top if probs[i] >= SECOND_LOOK_MIN_PROB]
        base = sorted(pool, key=lambda i: -second_look_baseline(rows[i]))[:k]
        second["missed_real"] += len(real)
        second["model_hits"] += len(real & set(top))
        second["model_flags"] += len(top)
        second["baseline_hits"] += len(real & set(base))
        second["per_contest"][g] = {"unreported_real": len(real), "model_top_k_real": len(real & set(top)),
                                    "flagged": len(top), "baseline_top_k_real": len(real & set(base))}
        # Same budget as the rules: as many flags as the report has.
        n = sum(rows[i]["reported"] for i in items)
        ranked = sorted(items, key=lambda i: -probs[i])[:n]
        budget["rules_tp"] += sum(rows[i]["label"] for i in items if rows[i]["reported"])
        budget["rules_flags"] += n
        budget["model_tp"] += sum(rows[i]["label"] for i in ranked)
        budget["model_flags"] += n
        budget["positives"] += sum(rows[i]["label"] for i in items)
    for side in ("rules", "model"):
        flags = budget[f"{side}_flags"]
        budget[f"{side}_precision"] = round(budget[f"{side}_tp"] / flags, 3) if flags else None
        budget[f"{side}_recall"] = round(budget[f"{side}_tp"] / budget["positives"], 3) if budget["positives"] else None
    return {
        "rows": len(idx), "positives": sum(y), "contests": len(by_group),
        "auc_model": _auc(y, [probs[i] for i in idx]),
        "auc_rules": _auc(y, [rule_score(rows[i]) for i in idx]),
        "auc_model_per_contest": {g: _auc([rows[i]["label"] for i in it], [probs[i] for i in it])
                                  for g, it in by_group.items()},
        "second_look": second,
        "same_budget": budget,
    }


def fit_lr(rows: list[dict], names: list[str]) -> dict:
    X, y = _xy(rows, names)
    pipe = _lr().fit(X, y)
    scaler, lr = pipe.steps[0][1], pipe.steps[1][1]
    return {
        "kind": "logistic-regression",
        "features": names,
        "mean": [round(float(v), 6) for v in scaler.mean_],
        "scale": [round(float(v), 6) if v else 1.0 for v in scaler.scale_],
        "coef": [round(float(v), 6) for v in lr.coef_[0]],
        "intercept": round(float(lr.intercept_[0]), 6),
    }


def predict(model: dict, feats: dict) -> tuple[float, list[tuple[str, float]]]:
    """Probability and per-feature contributions (log-odds) for one hypothesis."""
    contributions = []
    z = model["intercept"]
    for name, mean, scale, coef in zip(model["features"], model["mean"], model["scale"], model["coef"]):
        c = coef * (float(feats.get(name, 0)) - mean) / (scale or 1.0)
        z += c
        contributions.append((name, c))
    contributions.sort(key=lambda t: -abs(t[1]))
    return 1 / (1 + math.exp(-z)), contributions


def train(rows: list[dict], out_dir: Path = LEARN_DIR, with_gb: bool = True) -> tuple[dict, Path]:
    labelled = [r for r in rows if r["label"] is not None]
    names = dataset.FEATURES
    metrics = {"lr": evaluate(labelled, loco(labelled, names))}
    sherlock = [r for r in labelled if r.get("platform") == "Sherlock"]
    if sherlock:
        # Trained on everything else, scored on Sherlock contests only.
        all_probs = loco(labelled, names)
        idx = [i for i, r in enumerate(labelled) if r.get("platform") == "Sherlock"]
        metrics["lr_sherlock"] = evaluate([labelled[i] for i in idx],
                                          {j: all_probs[i] for j, i in enumerate(idx) if i in all_probs})
    if with_gb:
        gb = evaluate(labelled, loco(labelled, names, _gb))
        metrics["gb"] = {k: gb[k] for k in ("auc_model", "auc_rules", "second_look", "same_budget")}
    model = fit_lr(labelled, names)
    per_contest = {}
    for r in labelled:
        c = per_contest.setdefault(r["group"], {"rows": 0, "positives": 0, "platform": r.get("platform", "")})
        c["rows"] += 1
        c["positives"] += r["label"]
    payload = {
        **model,
        "trained_at": date.today().isoformat(),
        "data": {"rows": len(rows), "labelled": len(labelled), "positives": sum(r["label"] for r in labelled),
                 "per_contest": per_contest},
        "second_look": {"k": SECOND_LOOK_K, "min_prob": SECOND_LOOK_MIN_PROB},
        "metrics": metrics,
        "readable": sorted(zip(names, model["coef"]), key=lambda t: -abs(t[1])),
        "note": "Advisory ranker. Coefficients are per standardised feature (log-odds per standard deviation). "
                "Labels: matched an official Medium+ (judgments) or user triage; unmatched hypotheses in judged "
                "contests count as negatives even when they are real issues the contest did not list.",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"triage-{payload['trained_at']}.json"
    path.write_text(json.dumps(payload, indent=1) + "\n")
    return payload, path


def latest_model(directory: Path = LEARN_DIR) -> Path | None:
    models = sorted(directory.glob("triage-*.json"))
    return models[-1] if models else None


def score(audit_dir: Path, model_path: Path | None = None) -> dict:
    """Write AUDIT/triage-model.json: per-hypothesis probability, why, and the second-look list."""
    model_path = model_path or latest_model()
    if not model_path:
        raise FileNotFoundError("no trained model in data/learn (run `scsi learn train`)")
    model = json.loads(model_path.read_text())
    rows = dataset.audit_rows(audit_dir.parent.name, audit_dir)
    k = model.get("second_look", {}).get("k", SECOND_LOOK_K)
    min_prob = model.get("second_look", {}).get("min_prob", SECOND_LOOK_MIN_PROB)
    items = []
    for r in rows:
        p, contributions = predict(model, r["features"])
        why = [f"{name}={r['features'][name]:g} ({'+' if c > 0 else '-'}{abs(c):.2f})" for name, c in contributions[:3]]
        items.append({"id": r["id"], "title": r["title"], "tier": r["tier"], "final_severity": r["final_severity"],
                      "reported": r["reported"], "probability": round(p, 3), "why": why})
    items.sort(key=lambda it: -it["probability"])
    candidates = [it for it in items if not it["reported"] and it["probability"] >= min_prob
                  and not next(r for r in rows if r["id"] == it["id"])["features"]["poc_failed"]]
    result = {
        "model": model_path.name,
        "advisory": "Ranking only: no finding is dropped or regraded. Hypotheses on second_look were graded below "
                    "Medium but the model rates them likely real; give them a PoC attempt if budget allows.",
        "held_out_auc": model.get("metrics", {}).get("lr", {}).get("auc_model"),
        "second_look": [it["id"] for it in candidates[:k]],
        "hypotheses": items,
    }
    (audit_dir / "triage-model.json").write_text(json.dumps(result, indent=1) + "\n")
    return result


def format_metrics(metrics: dict) -> str:
    lines = []
    for key, m in metrics.items():
        s, b = m["second_look"], m["same_budget"]
        lines.append(f"[{key}] AUC held-out: model {m['auc_model']} vs rules {m['auc_rules']}"
                     + (f" ({m.get('rows')} rows, {m.get('positives')} positives, {m.get('contests')} contests)"
                        if "rows" in m else ""))
        lines.append(f"  second look (top-{s['k']} per contest among below-Medium, p>={SECOND_LOOK_MIN_PROB}): "
                     f"model finds {s['model_hits']}/{s['missed_real']} found-but-unreported real issues with "
                     f"{s['model_flags']} flags; hand baseline (hunter severity) {s['baseline_hits']}/{s['missed_real']}")
        lines.append(f"  same budget as the report: rules precision {b['rules_precision']} recall {b['rules_recall']}"
                     f" | model precision {b['model_precision']} recall {b['model_recall']}")
    return "\n".join(lines)
