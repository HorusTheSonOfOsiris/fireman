"""Built-in readers for files in fireman's own format."""

from __future__ import annotations

import csv
import functools
import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import field
from pathlib import Path
from typing import cast

import structlog
import yaml
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError
from pydantic.dataclasses import dataclass

from fireman import model as m
from fireman.load.errors import DuplicateKeyError, LoadError, NestingError
from fireman.load.parsing import load_json, load_yaml
from fireman.load.resource import Resource, ResourceNameT
from fireman.load.source import Source
from fireman.model.types import DefaultActionT, NameT
from fireman.util.errors import error_message

logger = structlog.get_logger()

_OBJECTS: tuple[ResourceNameT, ...] = ("addresses", "fqdns", "services", "groups")
_NAME = TypeAdapter(NameT)
_DEFAULT_ACTION: TypeAdapter[DefaultActionT] = TypeAdapter(DefaultActionT)
_TOP = frozenset((*_OBJECTS, "firewalls"))
_FIREWALL = frozenset((*_OBJECTS, "name", "policies"))
_POLICY = frozenset(("name", "default_action", "rules"))


def _items(data: list[object]) -> Iterable[object]:
    """Yield the items of one section unchanged."""
    return data


@dataclass(config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class _Reader:
    """Walks a parsed file, collecting resources and structural problems."""

    path: str
    resources: list[Resource] = field(default_factory=list)
    problems: list[m.Problem] = field(default_factory=list)
    firewalls: set[str] = field(default_factory=set)

    def problem(self, loc: tuple[str | int, ...], message: str) -> None:
        """Record a file-level problem at ``loc``."""
        self.problems.append(m.Problem(resource=self.path, index=None, loc=loc, message=message))

    def add(
        self,
        key: ResourceNameT,
        data: list[object],
        firewall: str | None,
        policy: str | None,
        default_action: DefaultActionT | None = None,
    ) -> None:
        """Add one section's items as a resource."""
        self.resources.append(
            Resource(
                key,
                functools.partial(_items, data),
                firewall=firewall,
                policy=policy,
                default_action=default_action,
            )
        )

    def section(
        self,
        node: dict[object, object],
        key: ResourceNameT,
        loc: tuple[str | int, ...],
        firewall: str | None,
        policy: str | None,
        default_action: DefaultActionT | None = None,
    ) -> None:
        """Add one list section as a resource, if present."""
        if key not in node:
            return
        data = node[key]
        if not isinstance(data, list):
            self.problem((*loc, key), "Section must be a list")
            return
        self.add(key, data, firewall, policy, default_action)

    def unknown(self, node: dict[object, object], allowed: frozenset[str], loc: tuple[str | int, ...]) -> None:
        """Report keys outside ``allowed``; ``rules`` gets its own hint."""
        for key in node:
            if key == "rules":
                self.problem((*loc, "rules"), "Rules belong in a policy")
            elif key not in allowed:
                self.problem((*loc, str(key)), "Unknown section")

    def named(self, node: object, loc: tuple[str | int, ...], what: str) -> dict[object, object] | None:
        """Return a firewall or policy mapping with a string ``name``, else report it."""
        if not isinstance(node, dict):
            self.problem(loc, f"{what} must be a mapping")
            return None
        if not isinstance(node.get("name"), str):
            self.problem((*loc, "name"), f"{what} needs a string name")
            return None
        try:
            _NAME.validate_python(node["name"])
        except ValidationError as exc:
            self.problem((*loc, "name"), error_message(exc.errors()[0]))
            return None
        return cast("dict[object, object]", node)

    def top(self, data: dict[object, object]) -> None:
        """Walk the whole file."""
        self.unknown(data, _TOP, ())
        for key in _OBJECTS:
            self.section(data, key, (), None, None)
        if "firewalls" not in data:
            return
        firewalls = data["firewalls"]
        if not isinstance(firewalls, list):
            self.problem(("firewalls",), "Section must be a list")
            return
        for i, entry in enumerate(firewalls):
            self.firewall(entry, ("firewalls", i))

    def firewall(self, entry: object, loc: tuple[str | int, ...]) -> None:
        """Walk one firewall entry; one with nothing in it is still kept."""
        node = self.named(entry, loc, "Firewall")
        if node is None:
            return
        name = str(node["name"])
        if name in self.firewalls:
            self.problem((*loc, "name"), f"duplicate firewall {name!r}")
        self.firewalls.add(name)
        start = len(self.resources)
        self.unknown(node, _FIREWALL, loc)
        for key in _OBJECTS:
            self.section(node, key, loc, name, None)
        self.policies(node, loc, name)
        if len(self.resources) == start:
            self.add("addresses", [], name, None)

    def policies(self, node: dict[object, object], loc: tuple[str | int, ...], firewall: str) -> None:
        """Walk a firewall's policies; a policy without ``rules`` is kept, empty."""
        if "policies" not in node:
            return
        policies = node["policies"]
        if not isinstance(policies, list):
            self.problem((*loc, "policies"), "Section must be a list")
            return
        seen: set[str] = set()
        for i, item in enumerate(policies):
            ploc = (*loc, "policies", i)
            pol = self.named(item, ploc, "Policy")
            if pol is None:
                continue
            name = str(pol["name"])
            if name in seen:
                self.problem((*ploc, "name"), f"duplicate policy {name!r}")
            seen.add(name)
            for key in pol:
                if key not in _POLICY:
                    self.problem((*ploc, str(key)), "Unknown section")
            default = self.default_action(pol, ploc)
            if "rules" in pol:
                self.section(pol, "rules", ploc, firewall, name, default)
            else:
                self.add("rules", [], firewall, name, default)

    def default_action(self, node: dict[object, object], loc: tuple[str | int, ...]) -> DefaultActionT | None:
        """A policy's ``default_action``, or ``None`` if it is absent or bad; a bad one is reported."""
        if "default_action" not in node:
            return None
        try:
            return _DEFAULT_ACTION.validate_python(node["default_action"])
        except ValidationError as exc:
            self.problem((*loc, "default_action"), error_message(exc.errors()[0]))
            return None


def _source(path: Path, data: object) -> Source:
    """Split a parsed file into one resource per section, scoped by firewall and policy."""
    if data is None:
        logger.warning("empty file", path=str(path))
        return Source(())
    reader = _Reader(str(path))
    if not isinstance(data, dict):
        reader.problem((), "Top level must be a mapping")
    else:
        reader.top(data)
    if reader.problems:
        logger.debug(
            "file has problems",
            path=str(path),
            problems=len(reader.problems),
            messages=[str(p) for p in reader.problems],
        )
        raise LoadError(tuple(reader.problems))
    logger.info("loaded file", path=str(path), firewalls=len(reader.firewalls), resources=len(reader.resources))
    return Source(tuple(reader.resources))


def _parse(path: Path, parse: Callable[[str], object], errors: tuple[type[Exception], ...]) -> object:
    """Read and parse one file; anything wrong with it becomes a file-level problem."""
    try:
        return parse(path.read_text(encoding="utf-8"))
    except DuplicateKeyError as exc:
        logger.debug("duplicate keys in file", path=str(path), repeats=len(exc.messages))
        raise LoadError(tuple(m.Problem(resource=str(path), index=None, message=msg) for msg in exc.messages)) from exc
    except (OSError, UnicodeDecodeError, NestingError, *errors) as exc:
        logger.debug("failed to read or parse file", path=str(path))
        raise LoadError((m.Problem(resource=str(path), index=None, message=str(exc)),)) from exc


def yaml_file(path: Path) -> Source:
    """Read a YAML file: global objects plus ``firewalls`` with their own objects and ``policies``.

    Args:
        path: The file to read.

    Returns:
        One resource per section of the file. Items are checked later, by ``Pipeline.load``.

    Raises:
        LoadError: If the file cannot be read or parsed, or its layout is wrong.
    """
    return _source(path, _parse(path, load_yaml, (yaml.YAMLError,)))


def json_file(path: Path) -> Source:
    """Read a JSON file, laid out like the YAML one.

    Args:
        path: The file to read.

    Returns:
        One resource per section of the file. Items are checked later, by ``Pipeline.load``.

    Raises:
        LoadError: If the file cannot be read or parsed, or its layout is wrong.
    """
    return _source(path, _parse(path, load_json, (json.JSONDecodeError,)))


def file_source(path: Path) -> Source:
    """Read a YAML or JSON file, chosen by its suffix.

    Args:
        path: The file to read, ending in ``.yaml``, ``.yml`` or ``.json``.

    Returns:
        What :func:`yaml_file` or :func:`json_file` gives.

    Raises:
        LoadError: If the suffix is another one, the file cannot be read or parsed, or its layout is wrong.
    """
    match path.suffix.lower():
        case ".yaml" | ".yml":
            logger.info("detected format", path=str(path), format="yaml")
            return yaml_file(path)
        case ".json":
            logger.info("detected format", path=str(path), format="json")
            return json_file(path)
    logger.warning("unsupported file type", path=str(path), suffix=path.suffix)
    raise LoadError(
        (m.Problem(resource=str(path), index=None, message="Unsupported file type, use .yaml, .yml or .json"),)
    )


def _read_csv(path: Path, delimiter: str, encoding: str) -> Iterator[dict[str, str] | ValueError]:
    """Yield CSV rows one at a time, with an error in place of a row whose cells don't match the header.

    Blank lines are skipped. The file is open only while reading.
    """
    with path.open(newline="", encoding=encoding) as handle:
        reader = csv.reader(handle, delimiter=delimiter)
        header = next(reader, [])
        for cells in reader:
            if cells and len(cells) != len(header):
                found = f"{len(cells)} cell{'s' * (len(cells) != 1)}"
                yield ValueError(f"line {reader.line_num} has {found}, the header has {len(header)}")
            elif cells:
                yield dict(zip(header, cells, strict=True))


def csv_rows(path: Path, *, delimiter: str = ",", encoding: str = "utf-8-sig") -> Iterator[dict[str, str]]:
    """Yield the rows of a CSV file as dicts keyed by the header, for a resource of your own.

    Use it when one row is not one item, say to gather several rows into one object;
    otherwise :func:`csv_file` is shorter. The file is opened on the first row and closed after
    the last. Inside a resource, a missing or unreadable file becomes a problem. Add
    ``reads(path)`` to the resource so a later change to the file is noticed.

    Args:
        path: The CSV file; its first row is the header.
        delimiter: What separates the cells.
        encoding: The default reads plain UTF-8 and drops the byte order mark Excel adds.

    Yields:
        One dict per row. Blank lines are skipped.

    Raises:
        ValueError: At the first row with more or fewer cells than the header.

    Example:
        .. code-block:: python

            @resource("addresses")
            def hosts(path: Path):
                values = defaultdict(list)
                for row in csv_rows(path):
                    values[row["host"]].append(row["ip"])
                for name, ips in values.items():
                    yield {"name": name, "values": ips}


            addresses = hosts(Path("hosts.csv")).reads(Path("hosts.csv"))
    """
    for row in _read_csv(path, delimiter, encoding):
        if isinstance(row, ValueError):
            raise row
        yield row


def csv_file(
    path: Path,
    name: ResourceNameT,
    *,
    schema: type[BaseModel] | None = None,
    firewall: NameT | None = None,
    policy: NameT | None = None,
    default_action: DefaultActionT | None = None,
    delimiter: str = ",",
    encoding: str = "utf-8-sig",
) -> Resource:
    """Make a resource of a CSV file, one ``dict[str, str]`` per row, read lazily.

    Cells are strings, so a schema or converter is expected.
    A row with more or fewer cells than the header is a problem, and so is a missing or
    unreadable file; both are found when the resource is extracted. The file
    is listed in ``paths``, so a later change to it is noticed.

    Args:
        path: The CSV file; its first row is the header.
        name: What the rows are.
        schema: Model each row is checked against, if given.
        firewall: Firewall the items belong to, or ``None`` for global objects.
        policy: Policy the rules belong to; rules only.
        default_action: What the policy does with traffic no rule matches; rules only.
        delimiter: What separates the cells.
        encoding: The default reads plain UTF-8 and drops the byte order mark Excel adds.

    Returns:
        The resource. Nothing is read yet.

    Example:
        .. code-block:: python

            hosts = csv_file(Path("hosts.csv"), "addresses").add_map(
                lambda row: {"name": row["host"], "values": [row["ip"]]}
            )
    """
    logger.debug("csv resource", path=str(path), name=name, firewall=firewall, policy=policy)
    return Resource(
        name,
        functools.partial(_read_csv, path, delimiter, encoding),
        schema,
        firewall=firewall,
        policy=policy,
        paths=(path,),
        default_action=default_action,
    )
