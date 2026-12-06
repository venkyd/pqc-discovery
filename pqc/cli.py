"""Command line entry point: pqc run | eval | graph | drift | validate."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

import pqc.collectors  # noqa: F401  (registers built-in collectors)
from pqc import drift, graph
from pqc.accept import AcceptError, load_accepted
from pqc.agents import AgentLog, Runner, SdkRunner
from pqc.assess import assess
from pqc.cbom import build_cbom
from pqc.collectors.base import UnknownCollector, get
from pqc.commitments import load_commitments
from pqc.engagement import EngagementError, load_engagement
from pqc.engine import run, write_outputs
from pqc.evaluate import evaluate, load_ground_truth
from pqc.finding import Finding
from pqc.policy import PolicyError, load_policy
from pqc.report import build_report, draft_issues


def _out_dir(engagement_path: str) -> Path:
    return Path(engagement_path).parent / "out"


def make_runner(engagement, out_dir: Path, no_model: bool) -> Runner | None:
    """The model runner for this run, or None when the model is not to be used."""
    log_path = Path(out_dir) / "agent_log.jsonl"
    if no_model or engagement.model_mode == "off":
        log_path.unlink(missing_ok=True)
        return None
    return SdkRunner(engagement.model, engagement.model_budget_usd, AgentLog(log_path))


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        engagement = load_engagement(Path(args.engagement))
        policy = load_policy(engagement.policy_profile, beside=Path(args.engagement).parent)
        if policy.scoring is None:
            raise PolicyError(f"policy profile {policy.profile!r} has no scoring section")
        for name in engagement.collectors:
            get(name)
        acceptances = load_accepted(Path(args.engagement).parent / "accepted.yaml")
        pledges = load_commitments(Path(args.engagement).parent / "commitments.yaml")
        result = run(engagement, policy, only=args.only)
    except (EngagementError, PolicyError, UnknownCollector, AcceptError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    examined = {s.collector for s in result.surfaces if s.status == "ok"}
    marking = {"accepted": acceptances, "commitments": pledges, "examined": examined}
    out_dir = _out_dir(args.engagement)
    out_dir.mkdir(parents=True, exist_ok=True)
    interrupted = False
    try:
        assessment = assess(
            result.findings,
            engagement,
            policy,
            make_runner(engagement, out_dir, args.no_model),
            **marking,
        )
    except (Exception, KeyboardInterrupt) as exc:
        # Whatever goes wrong in a model step, the scan itself is kept: fall
        # back to the outputs that need no model.
        interrupted = isinstance(exc, KeyboardInterrupt)
        assessment = assess(result.findings, engagement, policy, None, **marking)
        why = "were interrupted" if interrupted else f"failed ({type(exc).__name__})"
        assessment.notes = [
            f"the model steps {why}: triage and enrichment were not applied and the report "
            "has no narrative"
        ]
    result.findings = assessment.findings
    write_outputs(result, out_dir)
    (out_dir / "cbom.json").write_text(
        json.dumps(build_cbom(result.findings, result.run_id, result.policy), indent=2) + "\n"
    )
    graph.build(result.findings, out_dir / "graph.db")
    (out_dir / "report.md").write_text(
        build_report(
            engagement,
            result.run_id,
            result.surfaces,
            assessment.findings,
            assessment.notes,
            assessment.narrative,
            policy=result.policy,
        )
    )
    issues_dir = out_dir / "issues"
    issues_dir.mkdir(exist_ok=True)
    for stale in issues_dir.glob("*.md"):
        stale.unlink()
    for name, text in draft_issues(assessment.findings, assessment.narrative).items():
        (issues_dir / name).write_text(text)

    for surface in result.surfaces:
        line = f"{surface.collector:8} {surface.target:40} {surface.status}"
        if surface.status == "ok":
            line += f"  {surface.findings} findings"
            if surface.dropped:
                line += f", {surface.dropped} dropped"
        else:
            line += f"  {surface.error}"
        print(line)
        for note in surface.notes:
            print(f"         note: {note}")
    for note in assessment.notes:
        print(f"note: {note}")
    print(f"{len(result.findings)} findings written to {out_dir}; report: {out_dir / 'report.md'}")
    if interrupted:
        return 130
    return 0 if result.ok else 1


def _cmd_eval(args: argparse.Namespace) -> int:
    findings_path = _out_dir(args.engagement) / "findings.json"
    if not findings_path.is_file():
        print(
            f"error: {findings_path} not found; run `pqc run {args.engagement}` first",
            file=sys.stderr,
        )
        return 2
    try:
        items = load_ground_truth(Path(args.ground_truth))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read ground truth {args.ground_truth}: {exc}", file=sys.stderr)
        return 2

    findings = [Finding.model_validate(f) for f in json.loads(findings_path.read_text())]
    result = evaluate(findings, items)

    print(
        f"{'collector':10} {'expected':>8} {'detected':>8} {'recall':>7} {'findings':>8} {'precision':>9}"
    )
    for row in result.rows:
        print(
            f"{row.collector:10} {row.expected:>8} {row.detected:>8} {row.recall:>7.0%} "
            f"{row.findings:>8} {row.precision:>9.0%}"
        )
    print(f"overall recall {result.recall:.0%}, precision {result.precision:.0%}")
    for missed in result.missed:
        print(f"missed: {missed}")
    for unexpected in result.unexpected:
        print(f"unexpected finding: {unexpected}")
    return 0 if result.recall >= args.min_recall else 1


def _cmd_graph(args: argparse.Namespace) -> int:
    if not args.query:
        for name, query in graph.QUERIES.items():
            print(f"{name:28} {query.description}")
        return 0
    path = _out_dir(args.engagement) / "graph.db"
    if not path.is_file():
        print(f"error: {path} not found; run `pqc run {args.engagement}` first", file=sys.stderr)
        return 2
    try:
        columns, rows = graph.run_query(path, args.query, args.asset)
    except graph.GraphError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("\t".join(columns))
    for row in rows:
        print("\t".join("" if value is None else str(value) for value in row))
    if not rows:
        print("(no rows)")
    return 0


def _cmd_drift(args: argparse.Namespace) -> int:
    out_dir = _out_dir(args.engagement)
    baseline_path = (
        Path(args.baseline)
        if args.baseline
        else Path(args.engagement).parent / "baseline" / "cbom.json"
    )
    accept = f"pqc drift {args.engagement} --accept"
    try:
        engagement = load_engagement(Path(args.engagement))
        if args.prune and not args.accept:
            raise drift.DriftError("--prune only applies with --accept")
        if not (out_dir / "cbom.json").is_file() or not (out_dir / "run.json").is_file():
            raise drift.DriftError(
                f"{out_dir / 'cbom.json'} not found; run `pqc run {args.engagement}` first"
            )
        current = drift.load_cbom(out_dir / "cbom.json")
        surfaces = drift.load_surfaces(out_dir / "run.json")
        if args.accept:
            previous = drift.load_cbom(baseline_path) if baseline_path.is_file() else None
            merged = drift.merge_baseline(previous, current, surfaces, prune=args.prune)
            baseline_path.parent.mkdir(parents=True, exist_ok=True)
            baseline_path.write_text(json.dumps(merged, indent=2) + "\n")
            print(f"baseline written to {baseline_path}: {len(merged['components'])} findings")
            return 0
        if not baseline_path.is_file():
            raise drift.DriftError(
                f"no baseline at {baseline_path}; create one with `{accept}` and commit it"
            )
        result = drift.compare(drift.load_cbom(baseline_path), current, surfaces)
    except (EngagementError, drift.DriftError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"drift against {baseline_path}")
    for line in drift.text_lines(result):
        print(line)
    if args.report:
        Path(args.report).write_text(drift.render(result, engagement.name, accept))
    failing = result.changed if args.fail_on == "any" else bool(result.blocking)
    if failing:
        print(
            "FAIL: the run differs from the baseline. Remove the new cryptography, or accept "
            f"it with `{accept}` and commit the baseline."
        )
        return 1
    print("PASS")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    """Checks an engagement file and prints what a run would contact. Contacts nothing."""
    plain = drift._plain  # everything printed here may quote the file being checked
    try:
        engagement = load_engagement(Path(args.engagement))
        policy = load_policy(engagement.policy_profile, beside=Path(args.engagement).parent)
        if policy.scoring is None:
            raise PolicyError(f"policy profile {policy.profile!r} has no scoring section")
        collectors = [get(name) for name in engagement.collectors]
        beside = Path(args.engagement).parent
        acceptances = load_accepted(beside / "accepted.yaml")
        pledges = load_commitments(beside / "commitments.yaml")
    except (EngagementError, PolicyError, UnknownCollector, AcceptError) as exc:
        # One line: the message quotes text from the file being checked.
        print(f"error: {plain(exc)}", file=sys.stderr)
        return 2

    print(
        f"engagement {engagement.name}: tier {engagement.tier}, policy {plain(policy.profile)}, "
        f"version {plain(policy.version)} ({policy.digest}), {plain(policy.source)}"
    )
    warnings = []
    for collector in collectors:
        targets = engagement.targets(collector.scope_kind)
        print(f"{collector.name}: {len(targets)} target{'s' if len(targets) != 1 else ''}")
        for target in targets:
            print(f"  {plain(target)}")
        if targets and collector.scope_kind == "kubernetes":
            print(
                "  also contacts: the registry of each pod image in these namespaces, "
                "to read the libraries inside"
            )
        if not targets:
            warnings.append(
                f"collector {collector.name} has no {collector.scope_kind} targets in scope"
            )
    read = {collector.scope_kind for collector in collectors}
    for kind in type(engagement.scope).model_fields:
        if engagement.targets(kind) and kind not in read:
            warnings.append(f"scope lists {kind} targets but no enabled collector reads them")
    for location, exposure in engagement.exposure.items():
        print(f"declared exposure: {plain(location)} is {exposure}")
    for location, facts in engagement.assets.items():
        said = ", ".join(
            f"{name} {plain(value)}" for name, value in facts.model_dump(exclude_none=True).items()
        )
        print(f"declared for {plain(location)}: {said}")
    if acceptances:
        print(
            f"accepted.yaml: {len(acceptances)} finding{'s' if len(acceptances) != 1 else ''} "
            "accepted and held out of the backlog"
        )
    if pledges:
        print(f"commitments.yaml: {len(pledges)} commitment{'s' if len(pledges) != 1 else ''}")
    if engagement.model_mode == "on":
        print(
            f"model: on ({plain(engagement.model)}, budget ${engagement.model_budget_usd:g} a run). "
            "File contents the skills read and finding metadata are sent to the model provider."
        )
    else:
        print("model: off. Nothing is sent to a model.")
    for warning in warnings:
        print(f"warning: {warning}")
    print("Nothing was contacted.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqc")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run collectors for an engagement")
    run_parser.add_argument("engagement", help="path to engagement.yaml")
    run_parser.add_argument("--only", action="append", help="run only this collector (repeatable)")
    run_parser.add_argument(
        "--no-model",
        action="store_true",
        help="skip the model steps for this run, whatever the engagement file says",
    )
    run_parser.set_defaults(func=_cmd_run)

    eval_parser = sub.add_parser("eval", help="score the last run against ground truth")
    eval_parser.add_argument("engagement", help="path to engagement.yaml")
    eval_parser.add_argument("--ground-truth", default="evals/ground_truth.yaml")
    eval_parser.add_argument("--min-recall", type=float, default=0.9)
    eval_parser.set_defaults(func=_cmd_eval)
    graph_parser = sub.add_parser("graph", help="run a saved query over the last run's graph")
    graph_parser.add_argument("engagement", help="path to engagement.yaml")
    graph_parser.add_argument("query", nargs="?", help="query name; omit to list the queries")
    graph_parser.add_argument("--asset", help="asset location, for queries that need one")
    graph_parser.set_defaults(func=_cmd_graph)
    drift_parser = sub.add_parser(
        "drift", help="compare the last run with the engagement's baseline"
    )
    drift_parser.add_argument("engagement", help="path to engagement.yaml")
    drift_parser.add_argument(
        "--baseline", help="baseline CBOM (default: baseline/cbom.json beside the engagement)"
    )
    drift_parser.add_argument(
        "--accept",
        action="store_true",
        help="add the last run's findings to the baseline instead of comparing",
    )
    drift_parser.add_argument(
        "--prune",
        action="store_true",
        help="with --accept: also drop baseline entries the run examined and did not find",
    )
    drift_parser.add_argument(
        "--fail-on",
        choices=["at-risk", "any"],
        default="at-risk",
        help="at-risk: fail on new hndl or signature findings (default); any: on any difference",
    )
    drift_parser.add_argument("--report", help="also write the comparison as markdown here")
    drift_parser.set_defaults(func=_cmd_drift)
    validate_parser = sub.add_parser(
        "validate", help="check an engagement file and list what a run would contact"
    )
    validate_parser.add_argument("engagement", help="path to engagement.yaml")
    validate_parser.set_defaults(func=_cmd_validate)
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
