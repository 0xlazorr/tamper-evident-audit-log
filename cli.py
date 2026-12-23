"""CLI for Tamper-Evident Audit Log."""

import argparse
import json
import sys
from pathlib import Path

from audit_log import AuditLog


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tamper-Evident Audit Log CLI")
    parser.add_argument("--log", default="audit.jsonl", help="Audit log path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", help="Append an audit event")
    p_add.add_argument("actor")
    p_add.add_argument("action")
    p_add.add_argument("--data", default="{}", help="JSON object payload")

    sub.add_parser("verify", help="Verify hash chain integrity")
    sub.add_parser("show", help="Print log entries")

    args = parser.parse_args(argv)
    log = AuditLog(args.log)

    if args.cmd == "add":
        rec = log.append(args.actor, args.action, json.loads(args.data))
        print(f"Appended seq={rec['seq']} hash={rec['hash'][:16]}...")
    elif args.cmd == "verify":
        ok, bad_seq, msg = log.verify()
        if ok:
            print("VERIFIED: OK")
            return 0
        print(f"TAMPER DETECTED at seq={bad_seq}: {msg}", file=sys.stderr)
        return 1
    elif args.cmd == "show":
        p = Path(args.log)
        if p.exists():
            print(p.read_text(encoding="utf-8"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
