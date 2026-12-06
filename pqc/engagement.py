"""An engagement is one estate, described by one file. Scope is enforced here."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Literal, get_args
from urllib.parse import urlsplit

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

_HOST_PORT = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?:(\d{1,5})")


class EngagementError(Exception):
    pass


class ScopeError(Exception):
    pass


class KubernetesTarget(BaseModel):
    """One cluster, reached with one named context, limited to named namespaces."""

    model_config = ConfigDict(extra="forbid")

    kubeconfig: str = Field(min_length=1)
    context: str = Field(min_length=1)
    namespaces: list[str] = Field(min_length=1)


class AwsTarget(BaseModel):
    """One AWS account and region. It is reached either with a named profile
    (a real account) or at a loopback endpoint (a local emulator), never both.
    Credentials are never written here."""

    model_config = ConfigDict(extra="forbid")

    account: str = Field(pattern=r"^\d{12}$")
    region: str = Field(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")
    profile: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.@-]+$")
    endpoint_url: str | None = None

    @model_validator(mode="after")
    def _one_way_in(self) -> AwsTarget:
        if (self.profile is None) == (self.endpoint_url is None):
            raise ValueError("an aws target names either a profile or an endpoint_url")
        if self.endpoint_url is not None:
            # urlsplit drops tabs and newlines, so refuse them before parsing.
            if any(ch.isspace() or not ch.isprintable() for ch in self.endpoint_url):
                raise ValueError("endpoint_url must not contain spaces or control characters")
            url = urlsplit(self.endpoint_url)
            try:
                port = url.port
            except ValueError:
                port = None
            loopback = url.hostname in ("localhost", "127.0.0.1")
            plain = not (url.username or url.password or url.query or url.fragment)
            if (
                url.scheme != "http"
                or not loopback
                or port is None
                or not plain
                or url.path not in ("", "/")
            ):
                raise ValueError(
                    "endpoint_url is for a local emulator and must be "
                    "http://localhost:PORT or http://127.0.0.1:PORT"
                )
        return self


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repos: list[str] = Field(default_factory=list)
    tls: list[str] = Field(default_factory=list)
    kubernetes: list[KubernetesTarget] = Field(default_factory=list)
    ldap: list[str] = Field(default_factory=list)
    aws: list[AwsTarget] = Field(default_factory=list)

    @field_validator("tls", "ldap")
    @classmethod
    def _host_port(cls, values: list[str]) -> list[str]:
        for value in values:
            match = _HOST_PORT.fullmatch(value)
            if not match or not 1 <= int(match.group(1)) <= 65535:
                raise ValueError(f"{value!r} must be host:port")
        return values

    @field_validator("repos")
    @classmethod
    def _repos_exist(cls, values: list[str]) -> list[str]:
        names: dict[str, str] = {}
        for value in values:
            if not value.strip():
                raise ValueError("a repo path must not be empty")
            if not Path(value).is_dir():
                raise ValueError(f"repo {value!r} is not a directory")
            # Finding locations use the directory name, so it must be unique.
            name = Path(value).resolve().name
            if name in names:
                raise ValueError(
                    f"repos {names[name]!r} and {value!r} have the same directory name"
                )
            names[name] = value
        return values


DataClass = Literal["customer", "employee", "financial", "credentials", "internal", "public"]
Changeability = Literal["own", "configuration", "vendor", "hardware"]
DATA_CLASSES = get_args(DataClass)
CHANGEABILITY = get_args(Changeability)


class AssetFacts(BaseModel):
    """What the client states about an asset and no collector can observe."""

    model_config = ConfigDict(extra="forbid")

    owner: str | None = Field(default=None, min_length=1, max_length=100)
    data_class: DataClass | None = None
    shelf_life_years: Annotated[int, Field(strict=True, ge=0, le=100)] | None = None
    changeability: Changeability | None = None

    @field_validator("owner")
    @classmethod
    def _one_printable_line(cls, value: str | None) -> str | None:
        if value is not None and not value.isprintable():
            raise ValueError("owner must be one line of printable text")
        return value

    @model_validator(mode="after")
    def _says_something(self) -> AssetFacts:
        if not self.model_dump(exclude_none=True):
            raise ValueError(
                "an assets entry declares at least one of owner, data_class, "
                "shelf_life_years, changeability"
            )
        return self


class Engagement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    tier: Literal["small", "medium", "large"]
    policy_profile: str = Field(min_length=1)
    model_mode: Literal["on", "off"]
    scope: Scope
    collectors: list[str] = Field(min_length=1)
    exposure: dict[str, Literal["internet", "internal"]] = Field(default_factory=dict)
    assets: dict[str, AssetFacts] = Field(default_factory=dict)
    model: str = Field(default="claude-sonnet-5-5", min_length=1)
    model_budget_usd: float = Field(default=2.0, gt=0)

    def targets(self, kind: str) -> list:
        values = getattr(self.scope, kind, [])
        return [v.model_dump() if isinstance(v, BaseModel) else v for v in values]

    def require_in_scope(self, kind: str, target) -> None:
        allowed = self.targets(kind)
        if kind == "repos":
            ok = Path(str(target)).resolve() in {Path(a).resolve() for a in allowed}
        elif kind in ("tls", "ldap"):
            ok = str(target).casefold() in {a.casefold() for a in allowed}
        else:
            ok = target in allowed
        if not ok:
            raise ScopeError(
                f"{kind} target {target!r} is not in the scope of engagement {self.name!r}"
            )

    def path_in_scope(self, path: Path) -> bool:
        resolved = Path(path).resolve()
        return any(resolved.is_relative_to(Path(repo).resolve()) for repo in self.scope.repos)

    def repo_roots(self) -> dict[str, Path]:
        """Repo directory name (as used in finding locations) to its resolved path."""
        return {Path(repo).resolve().name: Path(repo).resolve() for repo in self.scope.repos}

    def declared_exposure(self, location: str) -> str | None:
        """Exposure the engagement file declares for a location, longest prefix first."""
        best: str | None = None
        for prefix in self.exposure:
            stem = prefix.rstrip("/")
            if (location == stem or location.startswith(stem + "/")) and (
                best is None or len(stem) > len(best.rstrip("/"))
            ):
                best = prefix
        return self.exposure[best] if best is not None else None

    def declared_facts(self, location: str) -> dict:
        """What the engagement file declares for a location. Every matching
        prefix contributes; a longer prefix overrides a shorter one."""
        matching = [
            prefix
            for prefix in self.assets
            if location == prefix.rstrip("/") or location.startswith(prefix.rstrip("/") + "/")
        ]
        facts: dict = {}
        for prefix in sorted(matching, key=lambda p: len(p.rstrip("/"))):
            facts.update(self.assets[prefix].model_dump(exclude_none=True))
        return facts


def load_engagement(path: Path) -> Engagement:
    path = Path(path)
    if not path.is_file():
        raise EngagementError(f"engagement file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise EngagementError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise EngagementError(f"{path} must contain a mapping at the top level")
    try:
        return Engagement.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        raise EngagementError(f"{path} is invalid: {problems}") from exc
