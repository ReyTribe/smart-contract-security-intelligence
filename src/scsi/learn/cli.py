"""`scsi learn dataset|train|score <audit_dir>`: the advisory triage ranker."""

import json
from pathlib import Path

from scsi.learn import dataset, triage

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


def run(args) -> int:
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
    audit_dir = Path(args.audit_dir).expanduser().resolve()
    if audit_dir.name != ".scsi-audit" and (audit_dir / ".scsi-audit").is_dir():
        audit_dir = audit_dir / ".scsi-audit"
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
