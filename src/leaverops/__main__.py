"""Command line: leaverops serve | demo | verify-audit"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .app import serve
from .core import DomainError, Store, seed_demo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="leaverops", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="run the web console + API")
    p_serve.add_argument("--host", default=os.environ.get("LEAVEROPS_HOST", "127.0.0.1"))
    p_serve.add_argument("--port", type=int,
                         default=int(os.environ.get("LEAVEROPS_PORT", "8080")))
    p_serve.add_argument("--db", default=os.environ.get("LEAVEROPS_DB", "leaverops.db"))

    p_demo = sub.add_parser("demo", help="seed a demo workspace (local only)")
    p_demo.add_argument("--db", default=os.environ.get("LEAVEROPS_DB", "leaverops.db"))

    p_verify = sub.add_parser("verify-audit", help="verify the audit hash chain")
    p_verify.add_argument("--db", default=os.environ.get("LEAVEROPS_DB", "leaverops.db"))
    p_verify.add_argument("--workspace-id", type=int, default=1)

    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            serve(args.db, args.host, args.port)
        elif args.command == "demo":
            result = seed_demo(Store(args.db))
            print(json.dumps(result, indent=2, ensure_ascii=False))
            print("\nStart it with:  leaverops serve --db " + args.db)
            print("Then open http://127.0.0.1:8080 and log in with the demo account.")
            print("WARNING: demo credentials are public knowledge. Never expose "
                  "a demo database to a network.")
        elif args.command == "verify-audit":
            result = Store(args.db).verify_audit(args.workspace_id)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
    except DomainError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
