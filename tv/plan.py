"""Parsing of `terraform show -json` output into a flat resource inventory.

Route C needs the *resolved* configuration, not the source text. This is what
makes it able to see through the indirection patterns that defeat a source-level
scanner: a value moved into a variable, a local, a module input, or a
`try()`/conditional expression is still fully resolved by the time Terraform
produces a plan, so the insecure value reappears here even when it has vanished
from the .tf file the scanner read.

Both `terraform show -json <planfile>` (which nests under `planned_values`) and
`terraform show -json` on state (which nests under `values`) are accepted, since
the case corpus is built from whichever one the harness could produce.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator, Optional


@dataclass(frozen=True)
class PlannedResource:
    """One resource as Terraform resolved it."""

    address: str          # e.g. module.web.aws_s3_bucket.assets
    type: str             # e.g. aws_s3_bucket
    name: str             # e.g. assets
    values: dict          # fully resolved attributes
    module: str = ""      # "" for the root module

    @property
    def local_address(self) -> str:
        """Address with the module prefix stripped.

        A repair that relocates a resource into a module changes `address` but
        not `local_address`, so comparing on the latter is what lets Route C
        follow a resource across a restructuring instead of reporting it as
        deleted-and-added.
        """
        return f"{self.type}.{self.name}"


@dataclass
class Plan:
    """A flat, address-keyed view of one Terraform plan."""

    resources: dict[str, PlannedResource] = field(default_factory=dict)

    @classmethod
    def from_obj(cls, obj: Any) -> "Plan":
        if isinstance(obj, str):
            import json
            obj = json.loads(obj)
        if not isinstance(obj, dict):
            raise ValueError("plan must be a JSON object")

        root = obj.get("planned_values") or obj.get("values") or obj
        module = root.get("root_module")
        if module is None:
            raise ValueError("plan contains no root_module")

        plan = cls()
        for res in _walk(module, prefix=""):
            plan.resources[res.address] = res
        return plan

    # -- lookup ------------------------------------------------------------

    def of_type(self, *types: str) -> list[PlannedResource]:
        return [r for r in self.resources.values() if r.type in types]

    def by_local_address(self, local: str) -> list[PlannedResource]:
        return [r for r in self.resources.values() if r.local_address == local]

    def find(self, address: str) -> Optional[PlannedResource]:
        """Look up by full address, falling back to module-insensitive match."""
        if address in self.resources:
            return self.resources[address]
        local = address.split("module.")[-1]
        if "." in local:
            parts = local.split(".")
            local = ".".join(parts[-2:])
        matches = self.by_local_address(local)
        return matches[0] if len(matches) == 1 else None

    def __len__(self) -> int:
        return len(self.resources)


def _walk(module: dict, *, prefix: str) -> Iterator[PlannedResource]:
    """Yield every resource in a module tree, depth first."""
    for raw in module.get("resources") or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "")
        rtype = str(raw.get("type") or "")
        address = str(raw.get("address") or f"{rtype}.{name}")
        if prefix and not address.startswith(prefix):
            address = f"{prefix}.{address}"
        yield PlannedResource(
            address=address,
            type=rtype,
            name=name,
            values=raw.get("values") if isinstance(raw.get("values"), dict) else {},
            module=prefix,
        )

    for child in module.get("child_modules") or []:
        if not isinstance(child, dict):
            continue
        child_prefix = str(child.get("address") or prefix)
        yield from _walk(child, prefix=child_prefix)
