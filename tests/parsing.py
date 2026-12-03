"""Parse formatted traffic text back into BDDs, as the oracle for round-trip tests."""

import re
from collections.abc import Iterable
from ipaddress import IPv4Network

from oxidd.bdd import BDDFunction

from fireman.bdd import BDD, FormattedTraffic, RangeT
from fireman.util.validators import PROTOCOL_NAMES

NUMBERS = {name: number for number, name in PROTOCOL_NAMES.items()}


def _protocol(text: str) -> tuple[int, int]:
    """Turn a protocol name, number or numeric range into an inclusive range."""
    return (NUMBERS[text], NUMBERS[text]) if text in NUMBERS else _span(text)


def _span(text: str) -> tuple[int, int]:
    """Turn ``"N"`` or ``"N-M"`` into an inclusive range."""
    lo, _, hi = text.partition("-")
    return int(lo), int(hi or lo)


def parse_icmp(text: str) -> RangeT:
    """Turn ``"type T[-U]"`` or ``"type T code C[-D]"`` back into a port-bit range."""
    match = re.fullmatch(r"type (\d+(?:-\d+)?)(?: code (\d+(?:-\d+)?))?", text)
    if not match:
        raise ValueError(f"not ICMP text: {text!r}")
    type_text, code_text = match.groups()
    first, last = _span(type_text)
    if code_text is None:
        return first << 8, (last << 8) | 255
    code_lo, code_hi = _span(code_text)
    return (first << 8) | code_lo, (first << 8) | code_hi


def parse_services(bdd: BDD, services: Iterable[str]) -> BDDFunction:
    """Parse formatted services back into a BDD."""
    node = bdd.dd.false()
    for text in services:
        if text == "any":
            node |= bdd.dd.true()
        elif " " not in text:
            node |= bdd.range("protocol", *_protocol(text))
        else:
            protocol, rest = text.split(" ", 1)
            proto = bdd.range("protocol", *_protocol(protocol))
            if rest.startswith("type "):
                node |= proto & bdd.range("port", *parse_icmp(rest))
                continue
            ports, found, source_ports = f" {rest}".partition(" sport ")
            if ports.strip():
                proto &= bdd.range("port", *_span(ports.strip()))
            if found:
                proto &= bdd.range("sport", *_span(source_ports))
            node |= proto
    return node


def parse_row(bdd: BDD, row: FormattedTraffic) -> BDDFunction:
    """Parse one formatted row back into a BDD."""
    src = bdd.addresses("src", [IPv4Network(s) for s in row.sources])
    dst = bdd.addresses("dst", [IPv4Network(s) for s in row.destinations])
    return src & dst & parse_services(bdd, row.services)
