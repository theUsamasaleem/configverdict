"""Parsing and normalisation of AWS IAM policy documents.

Accepts the JSON form produced by `jsonencode(...)` in Terraform, by
`aws_iam_policy_document` data sources after rendering, and by
`terraform show -json` on planned state.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .conditions import is_scoping


def _as_list(value: Any) -> list[str]:
    """IAM elements are either a string or a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _principals(value: Any) -> list[str]:
    """Principal is a string, a list, or a map of type -> id(s)."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    if isinstance(value, dict):
        out: list[str] = []
        for ids in value.values():
            out.extend(_as_list(ids))
        return out
    return []


@dataclass
class Statement:
    """One normalised IAM statement."""

    effect: str                       # "Allow" | "Deny"
    actions: list[str] = field(default_factory=list)
    not_actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    not_resources: list[str] = field(default_factory=list)
    principals: list[str] = field(default_factory=list)
    not_principals: list[str] = field(default_factory=list)
    condition: Any = None
    sid: str = ""

    @property
    def scoping(self) -> bool:
        """True iff this statement's condition genuinely narrows reachability."""
        return is_scoping(self.condition)

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    @property
    def is_deny(self) -> bool:
        return self.effect.lower() == "deny"

    @classmethod
    def from_dict(cls, raw: dict) -> "Statement":
        cond = raw.get("Condition") or raw.get("condition")
        return cls(
            effect=str(raw.get("Effect") or raw.get("effect") or "Allow"),
            actions=_as_list(raw.get("Action") or raw.get("action")),
            not_actions=_as_list(raw.get("NotAction") or raw.get("not_action")),
            resources=_as_list(raw.get("Resource") or raw.get("resource")),
            not_resources=_as_list(raw.get("NotResource") or raw.get("not_resource")),
            principals=_principals(raw.get("Principal") or raw.get("principals")),
            not_principals=_principals(raw.get("NotPrincipal")),
            condition=cond,
            sid=str(raw.get("Sid") or raw.get("sid") or ""),
        )


@dataclass
class PolicyDocument:
    """A parsed IAM policy document."""

    statements: list[Statement] = field(default_factory=list)
    source: str = ""

    @classmethod
    def from_json(cls, text: str, *, source: str = "") -> "PolicyDocument":
        return cls.from_obj(json.loads(text), source=source)

    @classmethod
    def from_obj(cls, obj: Any, *, source: str = "") -> "PolicyDocument":
        if isinstance(obj, str):
            obj = json.loads(obj)
        if not isinstance(obj, dict):
            raise ValueError("policy document must be a JSON object")
        raw = obj.get("Statement") or obj.get("statement") or []
        if isinstance(raw, dict):
            raw = [raw]
        stmts = [Statement.from_dict(s) for s in raw if isinstance(s, dict)]
        return cls(statements=stmts, source=source)

    # -- pattern inventory, used to build the region abstraction ------------

    def action_patterns(self) -> list[str]:
        out: list[str] = []
        for s in self.statements:
            out.extend(s.actions)
            out.extend(s.not_actions)
        return out

    def resource_patterns(self) -> list[str]:
        out: list[str] = []
        for s in self.statements:
            out.extend(s.resources)
            out.extend(s.not_resources)
        return out

    def principal_patterns(self) -> list[str]:
        out: list[str] = []
        for s in self.statements:
            out.extend(s.principals)
            out.extend(s.not_principals)
        return out

    def has_wildcard_resource(self) -> bool:
        """Any statement granting Resource: * on an Allow -- the CKV2_AWS_11 shape."""
        return any(
            s.is_allow and any(r.strip() == "*" for r in s.resources)
            for s in self.statements
        )
