"""Normalized representation of IAM-style policy documents.

Built only from the public AWS IAM JSON policy reference:
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html
"""

from __future__ import annotations

import fnmatch
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


@lru_cache(maxsize=4096)
def _glob_to_regex(pattern: str, case_sensitive: bool) -> re.Pattern:
    # IAM wildcards: '*' matches any run of characters, '?' matches one.
    regex = fnmatch.translate(pattern)
    return re.compile(regex, 0 if case_sensitive else re.IGNORECASE)


def action_matches(pattern: str, action: str) -> bool:
    """Action names are case-insensitive (service:Action)."""
    return bool(_glob_to_regex(pattern, False).match(action))


def resource_matches(pattern: str, resource: str) -> bool:
    """ARN matching is case-sensitive. Policy variables are treated as wildcards."""
    pattern = re.sub(r"\$\{[^}]*\}", "*", pattern)
    return bool(_glob_to_regex(pattern, True).match(resource))


@dataclass(frozen=True)
class Statement:
    effect: str  # "Allow" | "Deny"
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principals: Any = None
    not_principals: Any = None
    conditions: dict = field(default_factory=dict, hash=False, compare=False)
    sid: str | None = None

    @property
    def is_allow(self) -> bool:
        return self.effect == "Allow"

    @property
    def has_condition(self) -> bool:
        return bool(self.conditions)

    def matches_action(self, action: str) -> bool:
        if self.actions:
            return any(action_matches(p, action) for p in self.actions)
        if self.not_actions:
            return not any(action_matches(p, action) for p in self.not_actions)
        return False

    def resource_coverage(self, resource: str | None) -> str:
        """Return 'all', 'some' or 'none' for how much of the resource space matches.

        When ``resource`` is None the question is "any resource at all": a statement
        scoped to specific ARNs covers 'some', a '*' statement covers 'all'.
        """
        if resource is not None:
            if self.resources:
                hit = any(resource_matches(p, resource) for p in self.resources)
            elif self.not_resources:
                hit = not any(resource_matches(p, resource) for p in self.not_resources)
            else:
                # Resource is optional in some policy types (e.g. SCP/trust): treat as '*'.
                hit = True
            return "all" if hit else "none"
        if self.resources:
            return "all" if "*" in self.resources else "some"
        if self.not_resources:
            return "some"
        return "all"


@dataclass
class Policy:
    """A policy document plus where it came from (for explainable findings)."""

    name: str
    statements: list[Statement]
    source: str = ""  # e.g. "managed:arn:...", "inline:role/foo", "scp:ou-root"
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_document(cls, document: Any, name: str = "", source: str = "") -> "Policy":
        doc = parse_document(document)
        stmts = [parse_statement(s) for s in _as_list(doc.get("Statement"))]
        return cls(name=name, statements=stmts, source=source, raw=doc)

    def iter_statements(self) -> Iterable[Statement]:
        return iter(self.statements)


def parse_document(document: Any) -> dict:
    """Accept a dict, a JSON string, or a URL-encoded JSON string (as IAM returns)."""
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        text = document.strip()
        if text.startswith("%7B") or text.startswith("%7b"):
            text = urllib.parse.unquote(text)
        return json.loads(text)
    raise TypeError(f"Unsupported policy document type: {type(document).__name__}")


def parse_statement(raw: dict) -> Statement:
    effect = raw.get("Effect", "")
    if effect not in ("Allow", "Deny"):
        raise ValueError(f"Statement has invalid Effect: {effect!r}")
    return Statement(
        effect=effect,
        actions=tuple(_as_list(raw.get("Action"))),
        not_actions=tuple(_as_list(raw.get("NotAction"))),
        resources=tuple(_as_list(raw.get("Resource"))),
        not_resources=tuple(_as_list(raw.get("NotResource"))),
        principals=raw.get("Principal"),
        not_principals=raw.get("NotPrincipal"),
        conditions=raw.get("Condition") or {},
        sid=raw.get("Sid"),
    )
