"""Collector interface and registry."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from pqc.engagement import Engagement


class CollectorError(Exception):
    """A collector could not examine a target."""


class UnknownCollector(Exception):
    pass


class Collector(Protocol):
    name: str
    scope_kind: str

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]: ...


_REGISTRY: dict[str, Collector] = {}


def register(collector: Collector) -> None:
    _REGISTRY[collector.name] = collector


def unregister(name: str) -> None:
    _REGISTRY.pop(name, None)


def get(name: str) -> Collector:
    try:
        return _REGISTRY[name]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY)) or "none"
        raise UnknownCollector(f"unknown collector {name!r} (available: {known})") from None
