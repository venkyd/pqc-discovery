"""The report and the issue drafts.

Every table, count and ranking here is built by code from the findings. A
narrative is optional prose that has already passed the citation check; it is
inserted as text and never changes a number.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pqc.engagement import Engagement
from pqc.finding import Finding
from pqc.scoring import rank

RISK_LABEL = {
    "hndl": "Classical key exchange or encryption (harvest now, decrypt later)",
    "signature": "Classical signature",
    "no_pqc_support": "Library that cannot do PQC",
    "weakened": "Weakened symmetric key or hash",
    "adequate": "Adequate against a quantum attacker",
    "pre_standard": "Pre-standard PQC (a draft of ML-KEM, ML-DSA or SLH-DSA)",
    "unknown": "Could not be classified",
    "hybrid": "Hybrid (classical with PQC)",
    "pqc": "PQC",
    "pqc_ready": "Library that can do PQC",
}
NEXT_STEP = {
    "hndl": "Move this key establishment to a hybrid group such as X25519MLKEM768 now, "
    "and to ML-KEM alone once both ends support it.",
    "signature": "Plan the move of this key or certificate to ML-DSA (or SLH-DSA), and "
    "keep its lifetime short until then.",
    "no_pqc_support": "Upgrade this library to a version that supports PQC. Everything "
    "built on it is blocked until then.",
    "weakened": "Replace this cipher or hash with a current one, such as AES or SHA-256.",
    "pre_standard": "Move to the final standard (ML-KEM, ML-DSA or SLH-DSA). The draft "
    "does not interoperate with it and libraries are removing it.",
    "unknown": "Establish which algorithm is in use, then classify it.",
}


@dataclass
class Narrative:
    summary: list[str] = field(default_factory=list)
    items: dict[str, str] = field(default_factory=dict)  # finding id -> note


_MARKUP = re.compile(r"([\\`*\[\]<>|!])")


def inert(value: object) -> str:
    """Text from outside this program, made inert: one line, no markup or links."""
    text = str(value).replace("\r", " ").replace("\n", " ")
    return _MARKUP.sub(r"\\\1", text).replace("://", ":\\//")


_cell = inert


def _crypto(finding: Finding) -> str:
    size = f" {finding.crypto.key_size}" if finding.crypto.key_size else ""
    return f"{finding.crypto.algorithm}{size}"


def is_dismissed(finding: Finding) -> bool:
    return finding.triage is not None and finding.triage.verdict == "false_positive"


def is_accepted(finding: Finding) -> bool:
    return finding.accepted is not None


def backlog(findings: list[Finding]) -> list[Finding]:
    """What needs action, highest priority first."""
    return rank([f for f in findings if f.score and not is_dismissed(f) and not is_accepted(f)])


def build_report(
    engagement: Engagement,
    run_id: str,
    surfaces: list,
    findings: list[Finding],
    notes: list[str],
    narrative: Narrative | None = None,
    top: int = 10,
    policy: dict | None = None,
) -> str:
    ranked = backlog(findings)
    shown = ranked[:top]
    assumed = [f for f in ranked if f.score_detail.assumed]
    ok = sum(1 for s in surfaces if s.status == "ok")

    version = ""
    if policy and policy.get("version"):
        version = f", version `{_cell(policy['version'])}` (`{_cell(policy.get('digest', ''))}`)"
        if policy.get("source") and policy["source"] != "stock":
            version += f", a client profile found {_cell(policy['source'])}"

    lines = [
        f"# PQC discovery report: {engagement.name}",
        "",
        f"Run `{run_id}`. Policy profile `{engagement.policy_profile}`{version}, "
        f"tier `{engagement.tier}`.",
        "",
        "## Summary",
        "",
    ]
    summary = (
        f"{len(findings)} findings from {ok} of {len(surfaces)} surfaces. {len(ranked)} need action"
    )
    summary += f"; {len(assumed)} of those are ranked using assumed values." if assumed else "."
    accepted = [f for f in findings if is_accepted(f)]
    if accepted:
        summary += f" {len(accepted)} accepted with a recorded reason."
    lines += [summary, ""]
    if narrative and narrative.summary:
        lines += [
            "_The paragraphs below were written by a model from the ranked data. "
            "Each cites the findings it describes._",
            "",
        ]
        for paragraph in narrative.summary:
            lines += [paragraph, ""]
    lines += ["| Risk | Findings |", "| --- | --- |"]
    for risk, label in RISK_LABEL.items():
        count = sum(1 for f in findings if f.crypto.quantum_risk == risk)
        if count:
            lines.append(f"| {label} | {count} |")
    if not findings:
        lines.append("| (no findings) | 0 |")

    lines += [
        "",
        "## Coverage",
        "",
        "| Collector | Target | Status | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for surface in surfaces:
        detail = f"{surface.findings} findings" if surface.status == "ok" else surface.error
        lines.append(
            f"| {_cell(surface.collector)} | {_cell(surface.target)} | "
            f"{surface.status} | {_cell(detail)} |"
        )

    lines += ["", "## Ranked backlog", ""]
    if not ranked:
        lines.append("No findings need action.")
    else:
        lines += [
            "| # | Score | Effort | Risk | Asset | Cryptography | Owner | Assumed | Finding |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for position, f in enumerate(shown, 1):
            lines.append(
                f"| {position} | {f.score} | {f.score_detail.effort} | {f.crypto.quantum_risk} | "
                f"`{_cell(f.asset.location)}` | {_cell(_crypto(f))} | {_cell(f.enrichment.owner)} | "
                f"{', '.join(f.score_detail.assumed) or '-'} | `{f.id}` |"
            )
        if len(ranked) > len(shown):
            lines += ["", f"{len(ranked) - len(shown)} more are in `findings.json`."]
        noted = [f for f in shown if narrative and f.id in narrative.items]
        if noted:
            lines += ["", "Notes on the top items (written by a model):", ""]
            lines += [f"- `{f.id}`: {narrative.items[f.id]}" for f in noted]

    quick = [
        f
        for f in ranked
        if f.crypto.quantum_risk == "hndl"
        and f.score_detail.effort == "low"
        and "changeability" not in f.score_detail.assumed
    ]
    if quick:
        lines += [
            "",
            "## Quick wins",
            "",
            "Classical key exchange that a configuration change can move to a hybrid "
            "group. Start here:",
            "",
        ]
        lines += [
            f"- `{_cell(f.asset.location)}`: {_cell(_crypto(f))}, score {f.score} (`{f.id}`)"
            for f in quick
        ]

    slow = [f for f in ranked if f.crypto.quantum_risk == "signature"]
    if slow:
        lines += [
            "",
            "## Signatures, certificates and identity",
            "",
            "This is a separate and slower track: it depends on certificate "
            "authorities, identity providers and every party that verifies. Plan it "
            "on its own timeline; the dates are when each certificate expires.",
            "",
            "| # | Score | Asset | Cryptography | Expires | Finding |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for position, f in enumerate(slow, 1):
            expires = f.certificate.not_after if f.certificate else "-"
            lines.append(
                f"| {position} | {f.score} | `{_cell(f.asset.location)}` | "
                f"{_cell(_crypto(f))} | {_cell(expires)} | `{f.id}` |"
            )

    if ranked:
        held = sorted(
            (f for f in ranked if f.commitment is not None), key=lambda f: (f.commitment.by, f.id)
        )
        late = sum(1 for f in held if f.commitment.overdue)
        line = (
            f"{len(held)} of {len(ranked)} backlog items have an owner, a migration "
            "path and a date."
        )
        if late:
            line += f" {late} {'is' if late == 1 else 'are'} past {'its' if late == 1 else 'their'} date."
        lines += ["", "## Commitments", "", line]
        if held:
            lines += [
                "",
                "| By | Owner | Path | Asset | Finding | |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
            for f in held:
                lines.append(
                    f"| {_cell(f.commitment.by)} | {_cell(f.commitment.owner)} | "
                    f"`{_cell(f.commitment.path)}` | `{_cell(f.asset.location)}` | `{f.id}` | "
                    f"{'**overdue**' if f.commitment.overdue else ''} |"
                )
        open_items = [f for f in ranked if f.commitment is None]
        if not held:
            lines += ["", "Record each one in `commitments.yaml`, beside the engagement file."]
        elif open_items:
            shown_open = ", ".join(f"`{_cell(f.asset.location)}`" for f in open_items[:5])
            lines += [
                "",
                f"No commitment yet, highest ranked first: {shown_open}"
                + (f", and {len(open_items) - 5} more." if len(open_items) > 5 else "."),
            ]

    if assumed:
        lines += [
            "",
            "## Assumptions",
            "",
            f"{len(assumed)} of {len(ranked)} backlog items use a policy default for an input "
            "that is unknown (see the Assumed column). Supplying the owner, the data's shelf "
            "life and the exposure makes the ranking firmer.",
        ]

    waiting = [f for f in findings if f.confidence == "low" and not is_dismissed(f)]
    if waiting:
        lines += [
            "",
            "## Needs triage",
            "",
            "The scanner could not establish the algorithm for these:",
            "",
        ]
        lines += [f"- `{_cell(f.asset.location)}` (`{f.id}`)" for f in waiting]

    resolved = [f for f in findings if f.triage is not None and f.triage.verdict == "true_positive"]
    if resolved:
        lines += [
            "",
            "## Resolved by triage",
            "",
            "A model read the code behind these hits and named the algorithm; the policy "
            "then set the risk. A person should confirm each one, above all any that now "
            "needs no action:",
            "",
        ]
        for f in resolved:
            outcome = RISK_LABEL[f.crypto.quantum_risk]
            if not f.score:
                outcome += ", needs no action"
            lines.append(
                f"- `{_cell(f.asset.location)}` (`{f.id}`): {_cell(f.triage.original_algorithm)} "
                f"resolved to {_cell(_crypto(f))}. {outcome}."
            )

    dismissed = [f for f in findings if is_dismissed(f)]
    if dismissed:
        lines += [
            "",
            "## Dismissed by triage",
            "",
            "Triage judged these to be false positives. A person should confirm before "
            "they are closed:",
            "",
        ]
        lines += [f"- `{_cell(f.asset.location)}` (`{f.id}`)" for f in dismissed]

    if accepted:
        lines += [
            "",
            "## Accepted",
            "",
            "Someone accepted these with a recorded reason. They stay in the "
            "inventory and are not in the backlog:",
            "",
        ]
        for f in accepted:
            until = f", until {_cell(f.accepted.until)}" if f.accepted.until else ""
            lines.append(
                f"- `{_cell(f.asset.location)}` (`{f.id}`): {_cell(f.accepted.reason)} "
                f"Accepted by {_cell(f.accepted.by)}{until}."
            )

    if notes:
        lines += ["", "## Notes", ""]
        lines += [f"- {_cell(note)}" for note in notes]
    return "\n".join(lines) + "\n"


def draft_issues(
    findings: list[Finding], narrative: Narrative | None = None, top: int = 5
) -> dict[str, str]:
    drafts = {}
    for position, f in enumerate(backlog(findings)[:top], 1):
        risk = f.crypto.quantum_risk
        title = f"{_crypto(f)} {f.crypto.function} at {f.asset.location}".replace('"', "'")
        lines = [
            "---",
            f'title: "{title}"',
            "labels: [needs-review, pqc]",
            f"finding: {f.id}",
            "---",
            "",
            f"**Asset:** `{f.asset.location}` ({f.asset.type})",
            f"**Cryptography:** {_crypto(f)}, {f.crypto.function}. {RISK_LABEL[risk]} "
            f"(rule `{f.crypto.policy_rule}`).",
            f"**Priority:** {f.score} of 100. **Effort:** {f.score_detail.effort}.",
            f"**Owner:** {_cell(f.enrichment.owner)}",
            f"**Evidence:** {f.evidence}",
        ]
        if f.commitment is not None:
            lines.append(
                f"**Committed:** {_cell(f.commitment.owner)}, path "
                f"`{_cell(f.commitment.path)}`, by {_cell(f.commitment.by)}"
                + (" (overdue)" if f.commitment.overdue else "")
            )
        if f.score_detail.assumed:
            lines.append(
                f"**Assumed (unknown, policy default used):** {', '.join(f.score_detail.assumed)}"
            )
        lines += ["", "## Suggested next step", "", NEXT_STEP.get(risk, NEXT_STEP["unknown"])]
        if narrative and f.id in narrative.items:
            lines += ["", "## Context (written by a model)", "", narrative.items[f.id]]
        lines += ["", "_Drafted by pqc-discovery. Needs human review before it is assigned._"]
        drafts[f"{position:02d}-{f.id.replace(':', '-')}.md"] = "\n".join(lines) + "\n"
    return drafts
