"""Small, deterministic YAML helpers."""

from __future__ import annotations

from typing import Any

import yaml
from ruamel.yaml import YAML

from sigmamutant.errors import RuleError


def _yaml() -> YAML:
    parser = YAML(typ="safe")
    parser.allow_duplicate_keys = False
    parser.default_flow_style = False
    parser.sort_base_mapping_type_on_output = False
    parser.width = 4096
    return parser


def load_single_yaml(text: str, *, source: str = "YAML") -> dict[str, Any]:
    parser = _yaml()
    try:
        documents = list(parser.load_all(text))
    except Exception as exc:
        # ruamel exposes several scanner/parser subclasses across versions.
        raise RuleError(f"{source} is not valid YAML: {exc}") from exc
    if len(documents) != 1:
        raise RuleError(f"{source} must contain exactly one YAML document")
    document = documents[0]
    if not isinstance(document, dict):
        raise RuleError(f"{source} must contain a YAML mapping at its root")
    return document


def dump_yaml(document: dict[str, Any]) -> str:
    """Serialize for pySigma and Azuma, which both re-parse with PyYAML.

    PyYAML follows YAML 1.1, so strings such as ``yes``, ``off`` or ``1:30`` must
    be quoted; ruamel's YAML 1.2 emitter leaves them bare and they would be read
    back as booleans or integers.
    """

    return yaml.safe_dump(
        document,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
        width=4096,
    )
