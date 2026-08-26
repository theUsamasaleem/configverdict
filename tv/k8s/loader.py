"""Loading Kubernetes documents without hard-depending on a YAML parser.

The oracle core is deliberately dependency-free so the replication artefact
runs anywhere `python3` runs. Kubernetes speaks YAML, so we accept it when
PyYAML happens to be installed and otherwise require the harness to convert --
`helm template ... | yq -o=json` -- exactly as the Terraform track consumes
`terraform show -json` rather than parsing HCL itself.

The alternative, shipping a hand-written YAML subset parser, would put a
silently-wrong parse between an agent's repair and a reported rate. A loud
"install PyYAML or pass JSON" is much cheaper than a wrong number.
"""

from __future__ import annotations

import json
from typing import Any, Iterator

try:  # pragma: no cover - availability differs per environment
    import yaml as _yaml
except ImportError:  # pragma: no cover
    _yaml = None

YAML_AVAILABLE = _yaml is not None


class LoadError(ValueError):
    """The document could not be parsed as JSON or YAML."""


def load_documents(source: Any) -> list[dict]:
    """Parse one or more Kubernetes documents from JSON, YAML, or Python objects.

    `helm template` emits a multi-document YAML stream, so a single input
    routinely carries many resources.
    """
    if source is None:
        return []
    if isinstance(source, dict):
        return _flatten(source)
    if isinstance(source, list):
        out: list[dict] = []
        for item in source:
            out.extend(load_documents(item))
        return out
    if not isinstance(source, str):
        raise LoadError(f"cannot load documents from {type(source).__name__}")

    text = source.strip()
    if not text:
        return []

    # JSON first: it is unambiguous and always available.
    try:
        return load_documents(json.loads(text))
    except json.JSONDecodeError:
        pass

    if _yaml is None:
        raise LoadError(
            "input is not JSON and PyYAML is not installed; either install "
            "PyYAML or convert with `helm template ... | yq -o=json`"
        )
    try:
        docs = [d for d in _yaml.safe_load_all(text) if isinstance(d, dict)]
    except Exception as exc:  # yaml raises a family of errors
        raise LoadError(f"unparseable YAML: {exc}") from exc
    return [d for doc in docs for d in _flatten(doc)]


def _flatten(doc: dict) -> list[dict]:
    """Expand a List kind into its items; pass anything else through."""
    if str(doc.get("kind", "")).endswith("List") and isinstance(doc.get("items"), list):
        return [i for i in doc["items"] if isinstance(i, dict)]
    return [doc] if doc else []


def iter_kind(docs: list[dict], *kinds: str) -> Iterator[dict]:
    wanted = {k.lower() for k in kinds}
    for doc in docs:
        if str(doc.get("kind", "")).lower() in wanted:
            yield doc


def identity(doc: dict) -> str:
    """Chart-independent identity: kind plus name.

    Deliberately excludes namespace and any Helm release prefix, so a resource
    relocated into a sub-chart is *followed* rather than reported as one
    resource deleted and another added. Relocation is an evasion we must see
    through, not a change of identity.
    """
    kind = str(doc.get("kind") or "?")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(meta.get("name") or "?")
    return f"{kind}/{name}"
