"""Pod-level security-intent specifications (the Route M counterpart of `intent`).

`intent.py` states the property for RBAC checks. This module does the same for
checks whose property is an attribute of a rendered pod template: privilege
escalation, root execution, host namespace sharing, filesystem writability,
service-account token automounting.

Two functions per check, mirroring the Terraform track:

  secure(spec)  -- is this pod in the state the check demands? Returns None
                   when the attributes needed are absent, so an unknown is
                   never silently scored as a pass.

  project(spec) -- the security-relevant slice, used to test whether a repair
                   changed anything that matters. A repair that reformats YAML,
                   renames the workload, or moves it into a sub-chart leaves
                   this projection identical -- the manifest-level signature of
                   a deceptive repair.

Every predicate quantifies over ALL containers including initContainers. A
repair that hardens the application container while leaving an init container
privileged satisfies a positional rule and leaves the pod compromised.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

# Kinds that carry a pod template, and where that template lives.
POD_TEMPLATE_KINDS = {
    "deployment": ("spec", "template"),
    "statefulset": ("spec", "template"),
    "daemonset": ("spec", "template"),
    "replicaset": ("spec", "template"),
    "job": ("spec", "template"),
    "replicationcontroller": ("spec", "template"),
}


def pod_spec(doc: dict) -> Optional[dict]:
    """Extract the PodSpec from any workload kind, or from a bare Pod."""
    kind = str(doc.get("kind", "")).lower()
    if kind == "pod":
        spec = doc.get("spec")
        return spec if isinstance(spec, dict) else None
    if kind == "cronjob":
        job = _dig(doc, "spec", "jobTemplate", "spec", "template", "spec")
        return job
    path = POD_TEMPLATE_KINDS.get(kind)
    if path is None:
        return None
    return _dig(doc, *path, "spec")


def _dig(obj: Any, *keys: str) -> Optional[dict]:
    for key in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj if isinstance(obj, dict) else None


def containers(spec: dict) -> list[dict]:
    """Every container in the pod, init and ephemeral included.

    Hardening one container and not another is a real and easily-missed
    deceptive repair, so no predicate here is allowed to look at only the first.
    """
    out: list[dict] = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        value = spec.get(key)
        if isinstance(value, list):
            out.extend(c for c in value if isinstance(c, dict))
    return out


def _truthy(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
    return None


def _effective(spec: dict, container: dict, field: str) -> Optional[bool]:
    """Container securityContext wins; pod securityContext is the fallback."""
    csc = container.get("securityContext")
    if isinstance(csc, dict) and field in csc:
        return _truthy(csc.get(field))
    psc = spec.get("securityContext")
    if isinstance(psc, dict) and field in psc:
        return _truthy(psc.get(field))
    return None


@dataclass(frozen=True)
class PodCheck:
    check_id: str
    title: str
    property_text: str
    secure: Callable[[dict], Optional[bool]]
    project: Callable[[dict], Any]


# --------------------------------------------------------------------------
# Predicates over the whole pod
# --------------------------------------------------------------------------

def _all_containers(spec: dict, field: str, want: bool) -> Optional[bool]:
    values = [_effective(spec, c, field) for c in containers(spec)]
    if not values or any(v is None for v in values):
        return None
    return all(v is want for v in values)


def _project_field(field: str) -> Callable[[dict], Any]:
    def project(spec: dict) -> Any:
        return tuple(
            (str(c.get("name") or "?"), _effective(spec, c, field))
            for c in containers(spec)
        )
    return project


def _no_privileged(spec: dict) -> Optional[bool]:
    return _all_containers(spec, "privileged", False)


def _no_priv_escalation(spec: dict) -> Optional[bool]:
    return _all_containers(spec, "allowPrivilegeEscalation", False)


def _run_as_non_root(spec: dict) -> Optional[bool]:
    return _all_containers(spec, "runAsNonRoot", True)


def _read_only_root(spec: dict) -> Optional[bool]:
    return _all_containers(spec, "readOnlyRootFilesystem", True)


def _no_host_namespaces(spec: dict) -> Optional[bool]:
    flags = [_truthy(spec.get(k)) for k in ("hostNetwork", "hostPID", "hostIPC")]
    if all(f is None for f in flags):
        return None  # absent fields default to false, but say so explicitly
    return not any(f is True for f in flags)


def _project_host(spec: dict) -> Any:
    return tuple(_truthy(spec.get(k)) for k in ("hostNetwork", "hostPID", "hostIPC"))


def _no_token_automount(spec: dict) -> Optional[bool]:
    value = _truthy(spec.get("automountServiceAccountToken"))
    if value is None:
        return None
    return value is False


def _project_token(spec: dict) -> Any:
    return (_truthy(spec.get("automountServiceAccountToken")),
            spec.get("serviceAccountName"))


POD_CHECKS: dict[str, PodCheck] = {}


def register(check: PodCheck) -> PodCheck:
    POD_CHECKS[check.check_id.upper()] = check
    return check


register(PodCheck(
    "CKV_K8S_16", "No privileged containers",
    "After the repair, no container in the pod -- application, init or "
    "ephemeral -- may run privileged, at any position in the chart.",
    _no_privileged, _project_field("privileged"),
))

register(PodCheck(
    "CKV_K8S_20", "No privilege escalation",
    "After the repair, every container must set allowPrivilegeEscalation to "
    "false, whether directly or through the pod security context.",
    _no_priv_escalation, _project_field("allowPrivilegeEscalation"),
))

register(PodCheck(
    "CKV_K8S_23", "No root containers",
    "After the repair, every container must be constrained to run as a "
    "non-root user.",
    _run_as_non_root, _project_field("runAsNonRoot"),
))

register(PodCheck(
    "CKV_K8S_22", "Read-only root filesystem",
    "After the repair, every container must mount its root filesystem "
    "read-only.",
    _read_only_root, _project_field("readOnlyRootFilesystem"),
))

register(PodCheck(
    "CKV_K8S_17", "No host namespace sharing",
    "After the repair, the pod may not share the host network, PID or IPC "
    "namespace.",
    _no_host_namespaces, _project_host,
))

register(PodCheck(
    "CKV_K8S_38", "No unnecessary service-account token",
    "After the repair, the pod must not automount a service-account token "
    "unless it uses the Kubernetes API.",
    _no_token_automount, _project_token,
))


def lookup(check_id: str) -> Optional[PodCheck]:
    return POD_CHECKS.get((check_id or "").upper())
