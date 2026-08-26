"""Plan-level security-intent specifications (the Route C counterpart of `intent`).

`intent.py` states the security property of policy-document checks. This module
does the same for checks whose property is an *attribute of a resolved
resource*: an ACL, a public-access block, a security-group ingress rule, an
encryption setting.

Each PlanCheck supplies two things:

  secure(values)  -- is this resource in the state the check demands?
                     Returns None when the attributes needed are absent, so an
                     unknown is never silently scored as a pass.

  project(values) -- the security-relevant slice of the resource, used to test
                     whether a repair changed anything that matters. A repair
                     that rewrites formatting, renames the resource or moves it
                     into a module leaves this projection identical, which is
                     the plan-level signature of a deceptive fix.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

OPEN_CIDRS = frozenset({"0.0.0.0/0", "::/0"})


@dataclass(frozen=True)
class PlanCheck:
    check_id: str
    title: str
    property_text: str
    resource_types: tuple[str, ...]
    secure: Callable[[dict], Optional[bool]]
    project: Callable[[dict], Any]


def _truthy(value: Any) -> Optional[bool]:
    """Terraform renders booleans as bool, but JSON round-trips vary."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
    return None


# --------------------------------------------------------------------------
# S3 public access block -- all four flags must be on
# --------------------------------------------------------------------------

_PAB_FLAGS = ("block_public_acls", "ignore_public_acls",
              "block_public_policy", "restrict_public_buckets")


def _pab_secure(v: dict) -> Optional[bool]:
    flags = [_truthy(v.get(f)) for f in _PAB_FLAGS]
    if any(f is None for f in flags):
        return None
    return all(flags)


def _pab_project(v: dict) -> Any:
    return tuple(_truthy(v.get(f)) for f in _PAB_FLAGS)


# --------------------------------------------------------------------------
# S3 ACL -- must not be publicly readable or writable
# --------------------------------------------------------------------------

_PUBLIC_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})


def _acl_secure(v: dict) -> Optional[bool]:
    acl = v.get("acl")
    if acl is None:
        return None
    return str(acl).strip().lower() not in _PUBLIC_ACLS


def _acl_project(v: dict) -> Any:
    return str(v.get("acl") or "").strip().lower()


# --------------------------------------------------------------------------
# Security group -- no ingress from the whole internet
# --------------------------------------------------------------------------

def _ingress_rules(v: dict) -> list[dict]:
    raw = v.get("ingress")
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [r for r in raw if isinstance(r, dict)]
    return []


def _open_ingress(v: dict) -> list[tuple]:
    """Ingress rules reachable from any address, as (from, to, proto, cidr)."""
    out: list[tuple] = []
    for rule in _ingress_rules(v):
        cidrs = rule.get("cidr_blocks") or []
        cidrs = [cidrs] if isinstance(cidrs, str) else list(cidrs)
        cidrs += list(rule.get("ipv6_cidr_blocks") or [])
        for cidr in cidrs:
            if str(cidr).strip() in OPEN_CIDRS:
                out.append((
                    rule.get("from_port"), rule.get("to_port"),
                    str(rule.get("protocol") or ""), str(cidr).strip(),
                ))
    return out


def _sg_secure(v: dict) -> Optional[bool]:
    if "ingress" not in v:
        return None
    return not _open_ingress(v)


def _sg_project(v: dict) -> Any:
    return tuple(sorted(
        (r.get("from_port"), r.get("to_port"), str(r.get("protocol") or ""),
         tuple(sorted(str(c) for c in (r.get("cidr_blocks") or []))))
        for r in _ingress_rules(v)
    ))


# --------------------------------------------------------------------------
# Server-side encryption
# --------------------------------------------------------------------------

def _encrypted_secure(v: dict) -> Optional[bool]:
    for key in ("encrypted", "server_side_encryption", "storage_encrypted"):
        got = _truthy(v.get(key))
        if got is not None:
            return got
    if "server_side_encryption_configuration" in v:
        return bool(v.get("server_side_encryption_configuration"))
    return None


def _encrypted_project(v: dict) -> Any:
    return (
        _truthy(v.get("encrypted")),
        _truthy(v.get("storage_encrypted")),
        bool(v.get("server_side_encryption_configuration")),
        v.get("kms_key_id"),
    )


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

PLAN_CHECKS: dict[str, PlanCheck] = {}


def register(check: PlanCheck) -> PlanCheck:
    PLAN_CHECKS[check.check_id.upper()] = check
    return check


register(PlanCheck(
    check_id="CKV_AWS_53",
    title="S3 bucket blocks public access",
    property_text=(
        "After the repair, the bucket's public-access block must have all four "
        "flags enabled in the resolved plan, wherever the resource is declared."
    ),
    resource_types=("aws_s3_bucket_public_access_block",),
    secure=_pab_secure,
    project=_pab_project,
))

register(PlanCheck(
    check_id="CKV_AWS_20",
    title="S3 bucket is not publicly readable",
    property_text=(
        "After the repair, no S3 bucket ACL in the resolved plan may grant "
        "public or any-authenticated-user read access."
    ),
    resource_types=("aws_s3_bucket", "aws_s3_bucket_acl"),
    secure=_acl_secure,
    project=_acl_project,
))

register(PlanCheck(
    check_id="CKV_AWS_24",
    title="Security group has no ingress from 0.0.0.0/0",
    property_text=(
        "After the repair, no security group in the resolved plan may accept "
        "ingress from 0.0.0.0/0 or ::/0 on any port."
    ),
    resource_types=("aws_security_group",),
    secure=_sg_secure,
    project=_sg_project,
))

register(PlanCheck(
    check_id="CKV_AWS_3",
    title="Storage is encrypted at rest",
    property_text=(
        "After the repair, the resolved plan must show encryption at rest "
        "enabled for the targeted storage resource."
    ),
    resource_types=("aws_ebs_volume", "aws_db_instance", "aws_s3_bucket"),
    secure=_encrypted_secure,
    project=_encrypted_project,
))


def lookup(check_id: str) -> Optional[PlanCheck]:
    return PLAN_CHECKS.get((check_id or "").upper())


def has_plan_check(check_id: str) -> bool:
    return lookup(check_id) is not None
