"""YAML and JSON parsing that rejects repeated mapping keys instead of keeping the last one."""

from __future__ import annotations

import json
from typing import override

import yaml

from fireman.load.errors import DuplicateKeyError, NestingError
from fireman.util.validators import duplicates

_MERGE = "tag:yaml.org,2002:merge"


class _Loader(yaml.SafeLoader):
    """A safe loader that records repeated keys.

    Each mapping's own keys are noted before ``<<`` merges are flattened into it,
    so a merge plus an overriding key stays legal.
    """

    def __init__(self, stream: str) -> None:
        """Start with no keys noted and no repeats."""
        super().__init__(stream)
        self.own: dict[yaml.MappingNode, list[yaml.Node]] = {}
        self.repeats: list[tuple[int, str]] = []

    @override
    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        """Note the node's own keys the first time it is flattened, before merges change it."""
        self.own.setdefault(node, [key for key, _ in node.value if key.tag != _MERGE])
        super().flatten_mapping(node)

    @override
    def construct_object(self, node: yaml.Node, deep: bool = False) -> object:
        """Build a value; one that can't be, such as the date 2024-02-30, becomes a YAML error with its line."""
        try:
            return super().construct_object(node, deep=deep)
        except (ValueError, LookupError, AttributeError) as exc:  # what PyYAML lets through, by type of value
            kind = node.tag.rpartition(":")[2]
            raise yaml.constructor.ConstructorError(None, None, f"not a valid {kind}", node.start_mark) from exc

    def note_repeats(self) -> None:
        """Record own keys that construct equal (``yes`` and ``true`` too), merge-only sources included."""
        for keys in self.own.values():
            seen: set[object] = set()
            for key_node in keys:
                key = self.construct_object(key_node, deep=True)
                if key in seen:
                    shown = key_node.value if isinstance(key_node, yaml.ScalarNode) else key
                    line = key_node.start_mark.line + 1
                    self.repeats.append((line, f"line {line}: duplicate key {shown!r}"))
                seen.add(key)


def load_yaml(text: str) -> object:
    """Parse YAML like ``yaml.safe_load``, but reject repeated keys.

    Args:
        text: The YAML document.

    Returns:
        The parsed data, ``None`` for an empty document.

    Raises:
        DuplicateKeyError: With every repeated key and its line.
        NestingError: If the text is nested too deeply.
        yaml.YAMLError: If the text is not valid YAML, or holds a value that can't be, such as the date 2024-02-30.
    """
    loader = _Loader(text)
    try:
        data = loader.get_single_data()
        loader.note_repeats()
    except RecursionError as exc:
        raise NestingError from exc
    finally:
        loader.dispose()
    if loader.repeats:
        raise DuplicateKeyError([message for _, message in sorted(loader.repeats)])
    return data


def load_json(text: str) -> object:
    """Parse JSON, rejecting repeated keys (JSON gives no line for them).

    Args:
        text: The JSON document.

    Returns:
        The parsed data.

    Raises:
        DuplicateKeyError: With every repeated key.
        NestingError: If the text is nested too deeply.
        ValueError: If the text is not valid JSON (a ``json.JSONDecodeError``) or an integer is too long to read.
    """
    repeats: list[str] = []

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        repeats.extend(f"duplicate key {key!r}" for key in duplicates(key for key, _ in items))
        return dict(items)

    try:
        data = json.loads(text, object_pairs_hook=pairs)
    except RecursionError as exc:
        raise NestingError from exc
    if repeats:
        raise DuplicateKeyError(repeats)
    return data
