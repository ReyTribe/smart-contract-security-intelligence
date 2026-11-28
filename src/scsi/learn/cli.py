"""`scsi learn dataset|train|score <audit_dir>`: the advisory triage ranker;
`scsi learn judged collect|train|score`: the advisory validity model."""

import json
from pathlib import Path

from scsi.learn import dataset, judged, triage

DATASET = triage.LEARN_DIR / "dataset.jsonl"


def add_commands(sub) -> None:
    learn = sub.add_parser("learn", help="Advisory triage ranker trained on finished audits")
    learn_sub = learn.add_subparsers(dest="learn_cmd", required=True)
    ds = learn_sub.add_parser("dataset", help="Collect one row per merged hypothesis -> data/learn/dataset.jsonl")
    ds.add_argument("--root", action="append", help="Audit roots (default: data/eval and ~/.scsi/targets)")
    ds.add_argument("--out", default=str(DATASET))
    tr = learn_sub.add_parser("train", help="Leave-one-contest-out evaluation + save data/learn/triage-<date>.json")
    tr.add_argument("--dataset", default=str(DATASET))
    tr.add_argument("--no-gb", action="store_true", help="Skip the gradient-boosting comparison")
    sc = learn_sub.add_parser("score", help="Write AUDIT/triage-model.json (advisory probabilities)")
    sc.add_argument("audit_dir", help="The audit's .scsi-audit directory")
    sc.add_argument("--model", help="Model JSON (default: newest data/learn/triage-*.json)")
    jd = learn_sub.add_parser("judged", help="Validity model trained on Sherlock judged submissions")
    jd_sub = jd.add_subparsers(dest="judged_cmd", required=True)
    jc = jd_sub.add_parser("collect", help="Clone Sherlock -judging repos -> data/learn/judged.jsonl (resumable)")
    jc.add_argument("--limit", type=int, help="Clone at most this many new repos this run")
    jc.add_argument("--pause", type=float, default=2.0, help="Seconds between clones")
    jc.add_argument("--offline", action="store_true", help="Only rebuild judged.jsonl from existing clones")
    jt = jd_sub.add_parser("train", help="Grouped-by-contest evaluation + data/learn/judged-model-<date>.json")
    jt.add_argument("--dataset", default=str(judged.JUDGED))
    jt.add_argument("--C", type=float, default=1.0, help="Inverse regularisation strength")
    js = jd_sub.add_parser("score", help="Write AUDIT/validity-model.json (advisory P(valid) per hypothesis)")
    js.add_argument("audit_dir", help="The audit's .scsi-audit directory")
    js.add_argument("--model", help="Model JSON (default: newest data/learn/judged-model-*.json)")


def _audit_dir(path: str) -> Path:
    audit_dir = Path(path).expanduser().resolve()
    if audit_dir.name != ".scsi-audit" and (audit_dir / ".scsi-audit").is_dir():
        audit_dir = audit_dir / ".scsi-audit"
    return audit_dir


def run_judged(args) -> int:
    if args.judged_cmd == "collect":
        if args.offline:
            rows, stats = judged.build_rows()
            judged.JUDGED.parent.mkdir(parents=True, exist_ok=True)
            judged.JUDGED.write_text("".join(json.dumps(r) + "\n" for r in rows))
            stats |= {"rows": len(rows), "valid": sum(r["label"] for r in rows)}
        else:
            stats = judged.collect(limit=args.limit, pause=args.pause)
        print(json.dumps(stats, indent=1))
        if stats.get("rows"):
            print(f"base valid rate {stats['valid'] / stats['rows']:.3f}")
        print(f"wrote {judged.JUDGED}")
        return 0
    if args.judged_cmd == "train":
        path = Path(args.dataset)
        if not path.exists():
            print(f"no dataset at {path} (run `scsi learn judged collect`)")
            return 1
        payload, out = judged.train(judged.read(path), C=args.C)
        print(f"data: {payload['data']['rows']} rows, {payload['data']['valid']} valid, "
              f"{payload['data']['contests']} contests, {len(payload['vocab'])} terms")
        print(judged.format_metrics(payload["metrics"]))
        print("toward valid: " + ", ".join(f"{t} {c:+.2f}" for t, c in payload["top_valid_terms"][:25]))
        print("toward invalid: " + ", ".join(f"{t} {c:+.2f}" for t, c in payload["top_invalid_terms"][:25]))
        print("structure: " + ", ".join(f"{n} {c:+.2f}" for n, c in payload["struct_readable"]))
        print(f"wrote {out}")
        return 0
    audit_dir = _audit_dir(args.audit_dir)
    try:
        result = judged.score(audit_dir, Path(args.model) if args.model else None)
    except FileNotFoundError as exc:
        print(exc)
        return 1
    for item in result["hypotheses"][:15]:
        terms = ", ".join(n for n, _ in item["toward_invalid"][:3])
        print(f"{item['probability']:.2f}  {item['id']:10} {item['tier']:13} {item['final_severity']:8} {terms}")
    print(f"wrote {audit_dir / 'validity-model.json'}")
    return 0


def run(args) -> int:
    if args.learn_cmd == "judged":
        return run_judged(args)
    if args.learn_cmd == "dataset":
        rows = dataset.build([Path(r).expanduser() for r in args.root] if args.root else None)
        dataset.write(rows, Path(args.out))
        print(dataset.summary(rows))
        print(f"wrote {args.out}")
        return 0
    if args.learn_cmd == "train":
        path = Path(args.dataset)
        if not path.exists():
            dataset.write(dataset.build(), path)
        payload, out = triage.train(dataset.read(path), with_gb=not args.no_gb)
        print(f"data: {payload['data']['labelled']} labelled of {payload['data']['rows']} rows, "
              f"{payload['data']['positives']} positives")
        print(triage.format_metrics(payload["metrics"]))
        print("top coefficients: " + ", ".join(f"{n} {c:+.2f}" for n, c in payload["readable"][:8]))
        print(f"wrote {out}")
        return 0
    audit_dir = _audit_dir(args.audit_dir)
    try:
        result = triage.score(audit_dir, Path(args.model) if args.model else None)
    except FileNotFoundError as exc:
        print(exc)
        return 1
    for item in result["hypotheses"][:15]:
        print(f"{item['probability']:.2f}  {item['id']:10} {item['tier']:13} {item['final_severity']:8} "
              f"{'; '.join(item['why'])}")
    print(f"second look (advisory): {', '.join(result['second_look']) or 'none'}")
    print(f"wrote {audit_dir / 'triage-model.json'}")
    return 0
