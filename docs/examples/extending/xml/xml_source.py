"""Read a site firewall from a fictional XML policy export.

The export holds global <addresses>, <services> and <groups>, then one
<device> per firewall with its own object sections and one <ruleset> per
policy. Load it with

    fireman load --source xml_source.branch
"""

import functools
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fireman import LoadError, Resource, Source, source
from fireman.model import Problem

VERDICTS = {"allow": "accept", "block": "deny"}


def describe(el: ET.Element) -> str:
    """Name an element in messages: <host name="nas">, or just <tcp>."""
    name = el.get("name")
    return f'<{el.tag} name="{name}">' if name else f"<{el.tag}>"


def attr(el: ET.Element, key: str) -> str:
    value = el.get(key)
    if value is None:
        raise ValueError(f"{describe(el)} has no {key!r} attribute")
    return value


def number(el: ET.Element, key: str, text: str | None = None) -> int:
    text = attr(el, key) if text is None else text
    if not text.isdecimal():
        raise ValueError(f"{describe(el)} {key} {text!r} is not a number")
    return int(text)


def texts(el: ET.Element, tag: str) -> list[str]:
    return [(child.text or "").strip() for child in el.iterfind(tag)]


# Converters: one element in, one item in Fireman's input format out.


def entry(el: ET.Element) -> dict[str, Any]:
    """A service entry: <tcp port="443"/>, <udp port="1-1024"/>, <icmp type="8"/>, <proto number="50"/>."""
    match el.tag:
        case "tcp" | "udp":
            low, _, high = attr(el, "port").partition("-")
            protocol = 6 if el.tag == "tcp" else 17
            return {"protocol": protocol, "ports": [number(el, "port", low), number(el, "port", high or low)]}
        case "icmp":
            found = {key: number(el, key) for key in ("type", "code") if key in el.attrib}
            return {"protocol": 1, **{f"icmp_{key}": value for key, value in found.items()}}
        case "proto":
            return {"protocol": number(el, "number")}
    raise ValueError(f"unknown service entry {describe(el)}")


def to_address(el: ET.Element) -> dict[str, Any]:
    match el.tag:
        case "host":
            return {"name": attr(el, "name"), "values": [attr(el, "ip")]}
        case "network":
            return {"name": attr(el, "name"), "values": [attr(el, "prefix")]}
    raise ValueError(f"unknown address element {describe(el)}")


def to_service(el: ET.Element) -> dict[str, Any]:
    if el.tag != "service":
        raise ValueError(f"unknown service element {describe(el)}")
    return {"name": attr(el, "name"), "entries": [entry(child) for child in el]}


def to_group(el: ET.Element) -> dict[str, Any]:
    if el.tag != "group":
        raise ValueError(f"unknown group element {describe(el)}")
    return {
        "name": attr(el, "name"),
        "kind": attr(el, "kind"),
        "include": texts(el, "member"),
        "exclude": texts(el, "except"),
    }


def field(rule: ET.Element, tag: str) -> tuple[list[Any], bool]:
    """The values of <sources>, <destinations> or <services>, and whether they are negated."""
    node = rule.find(tag)
    if node is None:
        raise ValueError(f"{describe(rule)} has no <{tag}>")
    values = [(child.text or "").strip() if child.tag == "ref" else entry(child) for child in node]
    return values, node.get("negate") == "true"


def to_rule(el: ET.Element) -> dict[str, Any]:
    verdict = attr(el, "verdict")
    if verdict not in VERDICTS:
        raise ValueError(f"{describe(el)} verdict {verdict!r} is not one of allow, block")
    sources, source_negate = field(el, "sources")
    destinations, destination_negate = field(el, "destinations")
    services, service_negate = field(el, "services")
    return {
        "order_id": number(el, "seq"),
        "name": el.get("name"),
        "action": VERDICTS[verdict],
        "description": (el.findtext("comment") or "").strip(),
        "sources": sources,
        "destinations": destinations,
        "services": services,
        "source_negate": source_negate,
        "destination_negate": destination_negate,
        "service_negate": service_negate,
    }


# Reading the file: the structure is checked here, each item in the resources.


def children(node: ET.Element) -> Iterator[ET.Element]:
    """Yield the elements of one section, unconverted."""
    yield from node


def problem(path: Path, message: str) -> Problem:
    return Problem(resource=path.name, index=None, message=message)


def resources(path: Path, node: ET.Element, firewall: str | None, problems: list[Problem]) -> Iterator[Resource]:
    """Resources for the export's top level (firewall None) or for one <device>."""
    for child in node:
        fn = functools.partial(children, child)
        match child.tag:
            case "addresses":
                yield Resource("addresses", fn, firewall=firewall).add_map(to_address).reads(path)
            case "services":
                yield Resource("services", fn, firewall=firewall).add_map(to_service).reads(path)
            case "groups":
                yield Resource("groups", fn, firewall=firewall).add_map(to_group).reads(path)
            case "device" if firewall is None:
                name = child.get("name")
                if not name:
                    problems.append(problem(path, "<device> needs a name"))
                    continue
                yield from resources(path, child, name, problems)
            case "ruleset" if firewall is not None:
                name = child.get("name")
                if not name:
                    problems.append(problem(path, f'<ruleset> in <device name="{firewall}"> needs a name'))
                    continue
                yield Resource("rules", fn, firewall=firewall, policy=name).add_map(to_rule).reads(path)
            case _:
                problems.append(problem(path, f"unexpected {describe(child)} in {describe(node)}"))


@source
def branch(file: str = "export.xml") -> list[Resource]:
    path = Path(__file__).with_name(file)
    try:
        root = ET.parse(path).getroot()  # noqa: S314  # your own export, not untrusted input
    except ET.ParseError as exc:
        raise LoadError((problem(path, f"not well-formed XML: {exc}"),)) from exc
    if root.tag != "policy-export":
        raise LoadError((problem(path, f"expected <policy-export>, found {describe(root)}"),))
    problems: list[Problem] = []
    found = list(resources(path, root, None, problems))
    if problems:
        raise LoadError(tuple(problems))
    return found


def branch_bad() -> Source:
    """The same export with broken elements, from bad-export.xml."""
    return branch("bad-export.xml")
