"""Code collector: runs Semgrep with the repo's rules and maps results to drafts."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from pqc.certs import certificate_draft, pem_certificates
from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement
from pqc.resources import data_dir

RULES_DIR = data_dir("rules")
SEMGREP_TIMEOUT_SECONDS = 300
_JWT_EC_BITS = {"256": 256, "384": 384, "512": 521}
_CAPTURE = re.compile(r"\[(\w+)=([^\]]*)\]")
_PLAIN_TOKEN = re.compile(r"[\w.\-]{1,40}")
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go"}
CERTIFICATE_SUFFIXES = {".pem", ".crt", ".cer"}
MAX_CERTIFICATE_FILE_BYTES = 1_000_000
SKIP_DIRECTORIES = {".git", "node_modules"}
_GO_DIRECTIVE = re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", re.M)
# Configuration that can pin key exchange. Environment files are never read.
CONFIG_SUFFIXES = {".conf", ".cnf", ".yaml", ".yml", ".sh", ".service", ".toml", ".mod", ".go"}
CONFIG_NAMES = {"sshd_config", "ssh_config"}
MAX_CONFIG_FILE_BYTES = 1_000_000
_NAME = re.compile(r"[A-Za-z0-9_.@+-]{1,60}")
# The value starts with a non-blank, so a run of blanks cannot be matched two ways.
_NGINX_GROUPS = re.compile(r"^[ \t]*ssl_ecdh_curve[ \t]+([^;#\n \t][^;#\n]*);", re.M)
_SSH_DIRECTORIES = {"sshd_config.d", "ssh_config.d"}
_SSH_KEX = re.compile(r"^[ \t]*KexAlgorithms[ \t=]+([^\s#]+)", re.M | re.I)
_GO_PQ_OFF = re.compile(r"\btlsmlkem=0\b")
_SSH_FAMILY = (
    ("mlkem768x25519", "X25519MLKEM768"),
    ("curve25519", "X25519"),
    ("ecdh-sha2", "ECDH"),
    ("diffie-hellman", "DH"),
)
log = logging.getLogger("pqc.collector")


def _evidence_text(result: dict) -> str:
    """The rule's message, with any captured value that is not a plain token masked.

    Evidence never quotes the source line: a matched line can hold an inline key
    or secret, and findings must carry metadata only.
    """
    message = result.get("extra", {}).get("message", "")[:200]

    def mask(match: re.Match) -> str:
        value = match.group(2).strip("\"'`")
        return f"[{match.group(1)}={value if _PLAIN_TOKEN.fullmatch(value) else '?'}]"

    return _CAPTURE.sub(mask, message)


def _captures(result: dict) -> dict[str, str]:
    """Values a rule captured, carried in its message as [name=value].

    Semgrep's JSON no longer includes metavariable bindings without a login,
    but it does interpolate them into the rule message.
    """
    message = result.get("extra", {}).get("message", "")
    return {name: value.strip("\"'`") for name, value in _CAPTURE.findall(message)}


def _algorithm(result: dict, meta: dict) -> tuple[str, int | None]:
    captures = _captures(result)
    if meta.get("algorithm_from") == "jwt_alg":
        alg = captures.get("jwt_alg", "")
        if alg[:2] == "ES":
            return "ECDSA", _JWT_EC_BITS.get(alg[2:])
        if alg[:2] in ("RS", "PS"):
            return "RSA", None
        return "unknown", None
    raw = captures.get("key_size", "")
    key_size = int(raw) if raw.isdigit() and int(raw) > 0 else None
    return meta["algorithm"], key_size


def parse_semgrep(output: dict, repo: str) -> list[dict]:
    """Map Semgrep results to drafts.

    Locations are `repo/<repo directory name>/<path inside the repo>#<slug>-<n>`,
    so they do not depend on where the repo is checked out or how its path is
    spelled in the engagement file.
    """
    repo_root = Path(repo).resolve()
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for result in output.get("results", []):
        meta = result.get("extra", {}).get("metadata", {}).get("pqc")
        if not meta:
            continue
        resolved = Path(result["path"]).resolve()
        if not resolved.is_relative_to(repo_root):
            continue
        path = f"repo/{repo_root.name}/{resolved.relative_to(repo_root).as_posix()}"
        grouped[(path, meta["slug"])].append(result)

    drafts = []
    for (path, slug), results in sorted(grouped.items()):
        ordered = sorted(results, key=lambda r: r["start"]["line"])
        for occurrence, result in enumerate(ordered, start=1):
            meta = result["extra"]["metadata"]["pqc"]
            algorithm, key_size = _algorithm(result, meta)
            drafts.append(
                {
                    "asset": {
                        "type": "source_code",
                        "name": Path(path).name,
                        "environment": "code",
                        "location": f"{path}#{slug}-{occurrence}",
                    },
                    "crypto": {
                        "function": meta["function"],
                        "algorithm": algorithm,
                        "key_size": key_size,
                    },
                    "evidence": f"{path}:{result['start']['line']}: {_evidence_text(result)}",
                    "confidence": meta["confidence"],
                }
            )
    return drafts


def unscanned_sources(output: dict, repo: str) -> list[str]:
    """Source files in the repo that Semgrep did not scan (its default ignore
    rules skip tests/, node_modules/, vendor/ and anything git-ignored)."""
    repo_root = Path(repo).resolve()
    scanned = {Path(p).resolve() for p in output.get("paths", {}).get("scanned", [])}
    missed = []
    for directory, subdirs, files in os.walk(repo_root):
        subdirs[:] = [d for d in subdirs if d != ".git"]
        for name in files:
            path = Path(directory) / name
            if path.suffix in SOURCE_SUFFIXES and not path.is_symlink() and path not in scanned:
                missed.append(path.relative_to(repo_root).as_posix())
    return sorted(missed)


def semgrep_binary() -> str:
    """Semgrep installed with this tool sits beside the interpreter; otherwise the PATH."""
    beside = Path(sys.executable).parent / "semgrep"
    binary = str(beside) if beside.is_file() else shutil.which("semgrep")
    if not binary:
        raise CollectorError("semgrep not found beside the interpreter or on PATH; install it")
    return binary


def run_semgrep(repo: str) -> dict:
    binary = semgrep_binary()
    # The absolute path keeps a directory name such as "--config=x" from being
    # read as an option.
    target = str(Path(repo).resolve())
    done = subprocess.run(
        [
            binary,
            "scan",
            "--config",
            str(RULES_DIR),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            target,
        ],
        capture_output=True,
        text=True,
        timeout=SEMGREP_TIMEOUT_SECONDS,
    )
    if done.returncode != 0:
        lines = (done.stderr or done.stdout or "").strip().splitlines()
        reason = lines[-1] if lines else "no output"
        raise CollectorError(f"semgrep exited {done.returncode} on {repo}: {reason}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"semgrep did not return JSON for {repo}: {exc}") from exc


def _repo_files(repo_root: Path) -> list[Path]:
    """Regular files in the repo, in a stable order. Symlinks are not followed."""
    found = []
    for directory, subdirs, files in os.walk(repo_root):
        subdirs[:] = sorted(d for d in subdirs if d not in SKIP_DIRECTORIES)
        for name in sorted(files):
            path = Path(directory) / name
            if not path.is_symlink():
                found.append(path)
    return found


def _relative(repo_root: Path, path: Path) -> str:
    return f"repo/{repo_root.name}/{path.relative_to(repo_root).as_posix()}"


def scan_certificate_files(repo: str) -> list[dict]:
    """Certificates checked into a repo: pinned server certificates, trust stores.

    Only CERTIFICATE blocks are parsed. A private key in the same file is never
    read into a draft.
    """
    repo_root = Path(repo).resolve()
    drafts = []
    for path in _repo_files(repo_root):
        if path.suffix.lower() not in CERTIFICATE_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_CERTIFICATE_FILE_BYTES:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        where = _relative(repo_root, path)
        for index, pem in enumerate(pem_certificates(text)):
            draft = certificate_draft(
                pem,
                location=f"{where}#cert-{index}",
                name=path.name,
                environment="code",
                described_as=f"{index} in {where}",
            )
            fingerprint = draft.get("certificate", {}).get("fingerprint_sha256")
            if fingerprint:
                # Whatever presents this same certificate is what this file trusts.
                draft["relations"] = [
                    {"type": "depends_on", "target": f"fingerprint:{fingerprint}"}
                ]
            drafts.append(draft)
    return drafts


def scan_go_mod(repo: str) -> list[dict]:
    """The Go version each module declares. Go gained PQC in its standard library
    at a known release, so the declared version says whether PQC is available."""
    repo_root = Path(repo).resolve()
    drafts = []
    for path in _repo_files(repo_root):
        if path.name != "go.mod":
            continue
        try:
            match = _GO_DIRECTIVE.search(path.read_text(errors="replace"))
        except OSError:
            continue
        if not match:
            continue
        version = match.group(1)
        where = _relative(repo_root, path)
        drafts.append(
            {
                "asset": {
                    "type": "library",
                    "name": f"Go {version}",
                    "environment": "code",
                    "location": f"{where}#go-toolchain",
                },
                "crypto": {"function": "library", "algorithm": "Go"},
                "library": {"name": "Go", "version": version, "package": "go"},
                "evidence": (
                    f"{where} declares go {version} "
                    "(minimum language version; the build toolchain may be newer)"
                ),
                "confidence": "medium",
            }
        )
    return drafts


def _holds_secrets(path: Path) -> bool:
    """Environment and secret files, by name. They are never opened."""
    name = path.name.lower()
    return name.startswith(".env") or "secret" in name or "env" in name.split(".")


def _is_config(path: Path) -> bool:
    if _holds_secrets(path):
        return False
    return (
        path.suffix.lower() in CONFIG_SUFFIXES
        or path.name in CONFIG_NAMES
        or path.name.startswith("Dockerfile")
    )


def _is_nginx(path: Path) -> bool:
    return path.suffix.lower() == ".conf"


def _is_ssh(path: Path) -> bool:
    return path.name in CONFIG_NAMES or (
        path.suffix.lower() == ".conf" and path.parent.name in _SSH_DIRECTORIES
    )


def _ssh_algorithm(name: str) -> str:
    lowered = name.lower()
    for marker, algorithm in _SSH_FAMILY:
        if marker in lowered:
            return algorithm
    return name


def _pinned(names: list[str], to_algorithm) -> tuple[str, str, str]:
    """Algorithm, what to say, and confidence for a pinned list of group names.

    A name is used only when it is a plain token, so text from the file cannot
    reach a finding. The first entry decides: it is the one preferred, so a
    hybrid group later in the list does not make the list hybrid.
    """
    if not names or len(names) > 20 or not all(_NAME.fullmatch(name) for name in names):
        return "unknown", "a list that could not be read", "low"
    return to_algorithm(names[0]), ", ".join(names), "medium"


def scan_config_files(repo: str) -> list[dict]:
    """Configuration that pins key exchange to classical groups: nginx
    ssl_ecdh_curve, SSH KexAlgorithms, and Go's tlsmlkem=0 switch.

    Evidence never quotes the line; it names the directive and the groups.
    """
    repo_root = Path(repo).resolve()
    drafts = []
    for path in _repo_files(repo_root):
        if not _is_config(path):
            continue
        try:
            if path.stat().st_size > MAX_CONFIG_FILE_BYTES:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        hits = []  # (slug, offset, algorithm, protocol, what, confidence)
        for match in _NGINX_GROUPS.finditer(text) if _is_nginx(path) else ():
            names = [n for n in re.split(r"[:\s]+", match.group(1).strip()) if n]
            algorithm, listed, confidence = _pinned(names, lambda name: name)
            hits.append(
                (
                    "tls-groups",
                    match.start(),
                    algorithm,
                    "TLS",
                    f"ssl_ecdh_curve pins key exchange to {listed}",
                    confidence,
                )
            )
        for match in _SSH_KEX.finditer(text) if _is_ssh(path) else ():
            value = match.group(1)
            if value[0] in "+-":
                continue  # adds to or removes from the defaults: not a pinned list
            names = [n for n in value.lstrip("^").split(",") if n]
            algorithm, listed, confidence = _pinned(names, _ssh_algorithm)
            hits.append(
                (
                    "ssh-kex",
                    match.start(),
                    algorithm,
                    "SSH",
                    f"KexAlgorithms pins key exchange to {listed}",
                    confidence,
                )
            )
        for match in _GO_PQ_OFF.finditer(text):
            hits.append(
                (
                    "go-pq-off",
                    match.start(),
                    "ECDH",
                    "TLS",
                    "Go's hybrid ML-KEM key exchange is switched off (tlsmlkem=0)",
                    "medium",
                )
            )
        where = _relative(repo_root, path)
        counts: dict[str, int] = defaultdict(int)
        for slug, offset, algorithm, protocol, what, confidence in sorted(hits):
            counts[slug] += 1
            line = text.count("\n", 0, offset) + 1
            drafts.append(
                {
                    "asset": {
                        "type": "other",
                        "name": path.name,
                        "environment": "code",
                        "location": f"{where}#{slug}-{counts[slug]}",
                    },
                    "crypto": {
                        "function": "key_exchange",
                        "algorithm": algorithm,
                        "key_size": None,
                        "protocol": protocol,
                    },
                    "evidence": f"{where}:{line}: {what}",
                    "confidence": confidence,
                    "enrichment": {
                        "changeability": "configuration",
                        "sources": ["changeability: a configuration file"],
                    },
                }
            )
    return drafts


class CodeCollector:
    name = "code"
    scope_kind = "repos"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("repos", target)
            output = run_semgrep(str(target))
            missed = unscanned_sources(output, str(target))
            if missed:
                shown = ", ".join(missed[:5]) + (" ..." if len(missed) > 5 else "")
                log.warning(
                    "%d source files not scanned (Semgrep ignore rules, .semgrepignore "
                    "or .gitignore): %s",
                    len(missed),
                    shown,
                )
            errors = output.get("errors") or []
            if errors:
                first = str(errors[0].get("message", errors[0]))[:160]
                log.warning("Semgrep reported %d errors; first: %s", len(errors), first)
            yield from parse_semgrep(output, str(target))
            yield from scan_certificate_files(str(target))
            yield from scan_go_mod(str(target))
            yield from scan_config_files(str(target))


register(CodeCollector())
