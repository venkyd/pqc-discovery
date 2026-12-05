"""Command line entry point: pqc run | eval."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional

import pqc.collectors  # noqa: F401  (registers built-in collectors)
from pqc.cbom import build_cbom
from pqc.collectors.base import UnknownCollector, get
from pqc.engagement import EngagementError, load_engagement
from pqc.engine import run, write_outputs
from pqc.policy import PolicyError, load_policy


def _out_dir(engagement_path: str) -> Path:
    return Path(engagement_path).parent / "out"


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        engagement = load_engagement(Path(args.engagement))
        policy = load_policy(engagement.policy_profile)
        for name in engagement.collectors:
            get(name)
    except (EngagementError, PolicyError, UnknownCollector) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    result = run(engagement, policy, only=args.only)
    out_dir = _out_dir(args.engagement)
    write_outputs(result, out_dir)
    (out_dir / "cbom.json").write_text(
        json.dumps(build_cbom(result.findings, result.run_id), indent=2) + "\n"
    )

    for surface in result.surfaces:
        line = f"{surface.collector:8} {surface.target:40} {surface.status}"
        if surface.status == "ok":
            line += f"  {surface.findings} findings"
            if surface.dropped:
                line += f", {surface.dropped} dropped"
        else:
            line += f"  {surface.error}"
        print(line)
    print(f"{len(result.findings)} findings written to {out_dir}")
    return 0 if result.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqc")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run collectors for an engagement")
    run_parser.add_argument("engagement", help="path to engagement.yaml")
    run_parser.add_argument(
        "--only", action="append", help="run only this collector (repeatable)"
    )
    run_parser.set_defaults(func=_cmd_run)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
