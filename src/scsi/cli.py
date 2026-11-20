import argparse

from scsi import discover, leads, monitor
from scsi.audit import cli as audit_cli
from scsi.knowledge import cli as kb_cli
from scsi.learn import cli as learn_cli


def main() -> int:
    parser = argparse.ArgumentParser(description="Smart Contract Security Intelligence")
    sub = parser.add_subparsers(dest="cmd", required=True)
    kb_cli.add_commands(sub)
    audit_cli.add_commands(sub)
    monitor.add_commands(sub)
    discover.add_commands(sub)
    leads.add_commands(sub)
    learn_cli.add_commands(sub)

    args = parser.parse_args()
    if args.cmd == "kb":
        return kb_cli.run(args)
    if args.cmd == "learn":
        return learn_cli.run(args)
    if args.cmd == "leads":
        return leads.run(args)
    if args.cmd == "discover":
        return discover.run(args)
    if args.cmd == "monitor":
        return monitor.run(args)
    return audit_cli.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
