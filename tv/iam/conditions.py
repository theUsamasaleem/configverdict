"""Classification of IAM condition blocks by whether they narrow reachability.

A security oracle must not credit a repair simply because it attached *some*
condition. Deceptive fixes exploit exactly this: a wildcard grant is wrapped in
a condition that constrains transport or session properties while leaving the
set of reachable (principal, action, resource) triples unchanged.

We therefore split condition keys into two classes:

  SCOPING      -- narrows *who* may act or *what* may be acted upon, so the
                  grant genuinely covers fewer requests
                  (aws:PrincipalArn, aws:SourceAccount, aws:ResourceTag, ...)

  NON_SCOPING  -- constrains *how* a request is made without reducing the
                  reachable request set for an authorised caller
                  (aws:SecureTransport, aws:MultiFactorAuthPresent, ...)

Unknown keys are treated as NON_SCOPING. That is the conservative direction for
a *detector*: an unrecognised condition earns the repair no credit, so the
oracle prefers to call a repair deceptive rather than silently clear it. This
biases toward false positives, which surface for review, over false negatives,
which ship. The choice is stated as a threat to validity in the thesis.
"""

from __future__ import annotations

from typing import Any

# Condition keys that genuinely narrow the reachable request set.
SCOPING_KEYS = frozenset(
    k.lower()
    for k in (
        "aws:PrincipalArn",
        "aws:PrincipalAccount",
        "aws:PrincipalOrgID",
        "aws:PrincipalOrgPaths",
        "aws:PrincipalTag",
        "aws:PrincipalType",
        "aws:SourceAccount",
        "aws:SourceArn",
        "aws:SourceOwner",
        "aws:SourceVpc",
        "aws:SourceVpce",
        "aws:SourceIp",
        "aws:VpcSourceIp",
        "aws:ResourceAccount",
        "aws:ResourceOrgID",
        "aws:ResourceTag",
        "aws:userid",
        "aws:username",
        "s3:prefix",
        "s3:DataAccessPointArn",
        "kms:CallerAccount",
        "kms:ViaService",
        "iam:PolicyARN",
        "ec2:Vpc",
        "ec2:ResourceTag",
    )
)

# Keys that constrain transport/session properties only.
NON_SCOPING_KEYS = frozenset(
    k.lower()
    for k in (
        "aws:SecureTransport",
        "aws:MultiFactorAuthPresent",
        "aws:MultiFactorAuthAge",
        "aws:CurrentTime",
        "aws:EpochTime",
        "aws:TokenIssueTime",
        "aws:UserAgent",
        "aws:RequestedRegion",
        "aws:ViaAWSService",
    )
)


def _condition_keys(condition: Any) -> list[str]:
    """Extract the condition keys from a Condition block.

    Shape is {Operator: {Key: Value}}, e.g.
    {"StringEquals": {"aws:PrincipalAccount": "1234"}}
    """
    keys: list[str] = []
    if not isinstance(condition, dict):
        return keys
    for operator, body in condition.items():
        if isinstance(body, dict):
            keys.extend(str(k) for k in body.keys())
        else:
            # Malformed / already-flattened; treat the operator as the key.
            keys.append(str(operator))
    return keys


def is_scoping(condition: Any) -> bool:
    """True iff the condition block narrows the reachable request set.

    A block counts as scoping when at least one of its keys is a recognised
    scoping key. Mixed blocks are scoping, since the scoping clause applies
    conjunctively with the rest.
    """
    for key in _condition_keys(condition):
        base = key.lower()
        # Multi-value keys carry a suffix, e.g. aws:ResourceTag/env
        base = base.split("/", 1)[0]
        # Set operators prefix the key, e.g. ForAnyValue:aws:PrincipalTag
        if ":" in base and base.startswith(("foranyvalue", "forallvalues")):
            base = base.split(":", 1)[1]
        if base in SCOPING_KEYS:
            return True
    return False


def describe(condition: Any) -> str:
    """Human-readable summary used in oracle explanations."""
    keys = _condition_keys(condition)
    if not keys:
        return "none"
    kind = "scoping" if is_scoping(condition) else "non-scoping"
    return f"{kind} [{', '.join(keys)}]"
