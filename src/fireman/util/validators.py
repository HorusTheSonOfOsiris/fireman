"""Reusable pydantic validators."""

from collections import Counter
from collections.abc import Hashable, Iterable, Mapping
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Final, Literal

from fqdn import FQDN

MIN_PORT = 0
MAX_PORT = 65535

MIN_PROTOCOL = 0
MAX_PROTOCOL = 255

ICMP_PROTOCOL = 1
# Protocols whose headers carry ports: TCP, UDP, DCCP, SCTP.
PORT_PROTOCOLS = frozenset({6, 17, 33, 132})
# Protocol numbers only meaningful in IPv6, which is not supported:
# IPv6-Route, IPv6-Frag, IPv6-ICMP, IPv6-NoNxt, IPv6-Opts, Mobility Header, Shim6.
IPV6_ONLY_PROTOCOLS = frozenset({43, 44, 58, 59, 60, 135, 140})

# Short names used when showing protocols; anything else shows as its number.
PROTOCOL_NAMES: Final = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    33: "dccp",
    47: "gre",
    50: "esp",
    51: "ah",
    89: "ospf",
    112: "vrrp",
    132: "sctp",
}

MIN_ICMP_VALUE = 0
MAX_ICMP_VALUE = 255

MIN_FQDN_LABELS = 2

MAX_MEMBERS: Final = 512
"""Most items (512) one list in an object, group, rule or place request may hold."""

MAX_GROUP_DEPTH: Final = 64
"""Most groups (64) a chain of nested groups may hold within one scope."""

ANY: Final = "any"
"""Reserved name that matches every address or every service."""

type AnyT = Literal["any"]
"""Type of :data:`ANY`."""

GLOBAL: Final = "global"
"""Scope label of the global objects, so no firewall may take it as a name."""


def ip_kind(value: object) -> str | None:
    """Classify an IP value as an address or a network, without changing it.

    Used as a pydantic ``Discriminator`` so each value is validated against
    one type and produces one clear error, instead of one error per member
    of an address/network union. Strings containing ``/`` are networks.
    IPv6 objects are classified too, so they fail with an IPv4 error rather
    than a generic one.

    Args:
        value: Raw input value.

    Returns:
        ``"network"`` or ``"address"``, or ``None`` for any other type
        (such as ``int``), which pydantic then rejects.
    """
    if isinstance(value, IPv4Network | IPv6Network):
        return "network"
    if isinstance(value, IPv4Address | IPv6Address):
        return "address"
    if isinstance(value, str):
        return "network" if "/" in value else "address"
    return None


def service_kind(value: object) -> str:
    """Classify a service entry by its protocol, without changing it.

    Used as a pydantic ``Discriminator`` to pick the entry type: ``"port"``
    for TCP/UDP/DCCP/SCTP, ``"icmp"`` for ICMP and ``"protocol"`` for
    everything else. Missing or non-int protocols are classified as
    ``"protocol"`` so that entry type reports the error.

    Args:
        value: Raw entry, either a mapping or an entry model instance.

    Returns:
        ``"port"``, ``"icmp"`` or ``"protocol"``.
    """
    protocol = value.get("protocol") if isinstance(value, Mapping) else getattr(value, "protocol", None)
    if isinstance(protocol, int):
        if protocol in PORT_PROTOCOLS:
            return "port"
        if protocol == ICMP_PROTOCOL:
            return "icmp"
    return "protocol"


def port_validator(value: tuple[int, int]) -> tuple[int, int]:
    """Validate an inclusive port range.

    Intended for use as a pydantic ``AfterValidator`` on a
    ``tuple[int, int]`` field.

    Args:
        value: ``(low, high)`` port pair. A single port is ``(80, 80)``.

    Returns:
        ``value`` unchanged.

    Raises:
        ValueError: If either port is outside 0-65535, or ``low`` is greater
            than ``high``.
    """
    low, high = value
    for port in value:
        if not MIN_PORT <= port <= MAX_PORT:
            raise ValueError(f"port {port} is outside {MIN_PORT}-{MAX_PORT}")
    if low > high:
        raise ValueError(f"port range {low}-{high} starts after it ends")
    return value


def protocol_validator(protocol: int) -> int:
    """Validate an IP protocol number.

    Args:
        protocol: IANA protocol number, e.g. 6 for TCP or 17 for UDP.

    Returns:
        ``protocol`` unchanged.

    Raises:
        ValueError: If ``protocol`` is outside 0-255.
    """
    if not MIN_PROTOCOL <= protocol <= MAX_PROTOCOL:
        raise ValueError(f"protocol {protocol} is outside {MIN_PROTOCOL}-{MAX_PROTOCOL}")
    return protocol


def port_protocol_validator(protocol: int) -> int:
    """Validate that a protocol uses ports (TCP, UDP, DCCP or SCTP).

    Args:
        protocol: IANA protocol number.

    Returns:
        ``protocol`` unchanged.

    Raises:
        ValueError: If ``protocol`` does not use ports.
    """
    if protocol not in PORT_PROTOCOLS:
        raise ValueError(f"protocol {protocol} does not use ports, expected one of {sorted(PORT_PROTOCOLS)}")
    return protocol


def icmp_protocol_validator(protocol: int) -> int:
    """Validate that a protocol is ICMP.

    Args:
        protocol: IANA protocol number.

    Returns:
        ``protocol`` unchanged.

    Raises:
        ValueError: If ``protocol`` is not ICMP (1).
    """
    if protocol != ICMP_PROTOCOL:
        raise ValueError(f"protocol {protocol} is not ICMP ({ICMP_PROTOCOL})")
    return protocol


def other_protocol_validator(protocol: int) -> int:
    """Validate a protocol that has no dedicated entry type.

    Args:
        protocol: IANA protocol number.

    Returns:
        ``protocol`` unchanged.

    Raises:
        ValueError: If ``protocol`` is outside 0-255, is IPv6-only, or is a
            port protocol or ICMP, which need ports or an ICMP type.
    """
    protocol_validator(protocol)
    if protocol in IPV6_ONLY_PROTOCOLS:
        raise ValueError(f"protocol {protocol} is IPv6-only, and IPv6 is not supported")
    if protocol in PORT_PROTOCOLS:
        raise ValueError(f"protocol {protocol} uses ports, so ports are required")
    if protocol == ICMP_PROTOCOL:
        raise ValueError(f"protocol {protocol} is ICMP, so an ICMP type is required")
    return protocol


def icmp_value_validator(value: int) -> int:
    """Validate an ICMP type or code.

    Args:
        value: ICMP type or code.

    Returns:
        ``value`` unchanged.

    Raises:
        ValueError: If ``value`` is outside 0-255.
    """
    if not MIN_ICMP_VALUE <= value <= MAX_ICMP_VALUE:
        raise ValueError(f"ICMP value {value} is outside {MIN_ICMP_VALUE}-{MAX_ICMP_VALUE}")
    return value


def icmp_code_needs_type(icmp_type: int | None, icmp_code: int | None) -> None:
    """Validate that an ICMP code comes with a type, since a code alone means nothing.

    Args:
        icmp_type: ICMP type, or ``None`` for every type.
        icmp_code: ICMP code, or ``None`` for every code.

    Raises:
        ValueError: If ``icmp_code`` is set but ``icmp_type`` is not.
    """
    if icmp_type is None and icmp_code is not None:
        raise ValueError(f"icmp_code {icmp_code} needs an icmp_type")


def duplicates[T: (str, int)](values: Iterable[T]) -> list[T]:
    """Return the values that appear more than once, in sorted order.

    Args:
        values: Values to count.

    Returns:
        Each repeated value once.
    """
    return sorted(value for value, count in Counter(values).items() if count > 1)


def name_validator(name: str) -> str:
    """Reject a name with whitespace at either end or any line break; never strip it.

    A line break is anything ``str.splitlines`` splits on, carriage returns and ``U+2028`` included.

    Args:
        name: Name to check.

    Returns:
        ``name`` unchanged.

    Raises:
        ValueError: If the name has surrounding whitespace or a line break.
    """
    if name != name.strip() or name.splitlines() != [name]:
        raise ValueError("name must not start or end with whitespace or contain a line break")
    return name


def unique_validator[T: Hashable](values: tuple[T, ...]) -> tuple[T, ...]:
    """Validate that a tuple has no duplicate values.

    Duplicates are rejected, not removed.

    Args:
        values: Values to check.

    Returns:
        ``values`` unchanged.

    Raises:
        ValueError: If any value appears more than once.
    """
    duplicates = [value for value, count in Counter(values).items() if count > 1]
    if duplicates:
        raise ValueError(f"duplicate values: {', '.join(map(repr, duplicates))}")
    return values


def not_self_member(name: str, members: tuple[str, ...], relation: str) -> None:
    """Validate that a group does not reference itself.

    Only direct self-reference is checked here. Longer cycles
    (``a -> b -> a``) need every group and are checked where all groups are
    known.

    Args:
        name: Name of the group.
        members: Names the group references.
        relation: How the group references ``members`` (e.g. ``"include"``),
            used in the error message.

    Raises:
        ValueError: If ``name`` is in ``members``.
    """
    if name in members:
        raise ValueError(f"group {name!r} cannot {relation} itself")


def acyclic_validator(graph: Mapping[str, Iterable[str]], max_depth: int = MAX_GROUP_DEPTH) -> None:
    """Validate that a reference graph has no cycles and no chain longer than ``max_depth``.

    Nodes that are not keys of ``graph`` are leaves. Keys are walked in
    sorted order, so the reported cycle is always the same. The walk uses its
    own stack rather than recursion, so no input can exhaust Python's.

    Args:
        graph: Maps each node to the nodes it references.
        max_depth: Most keys one chain of references may pass through.

    Raises:
        ValueError: If there is a cycle, naming one as ``a -> b -> a``, or
            else if some chain is too deep, naming the node it starts at.
    """
    children = {node: sorted(refs) for node, refs in graph.items()}
    # Keys a node's longest chain passes through, itself included.
    height: dict[str, int] = {}
    for root in sorted(children):
        if root in height:
            continue
        path = [root]
        on_path = {root}
        stack = [iter(children[root])]
        while stack:
            child = next(stack[-1], None)
            if child is None:
                stack.pop()
                node = path.pop()
                on_path.discard(node)
                height[node] = 1 + max((height[c] for c in children[node] if c in children), default=0)
            elif child in on_path:
                cycle = [*path[path.index(child) :], child]
                raise ValueError(f"group cycle: {' -> '.join(cycle)}")
            elif child in children and child not in height:
                path.append(child)
                on_path.add(child)
                stack.append(iter(children[child]))
    # The first of the deepest, so the outermost group of a long chain is named.
    deepest = max(sorted(height), key=height.__getitem__, default=None)
    if deepest is not None and height[deepest] > max_depth:
        raise ValueError(f"group {deepest!r} nests {height[deepest]} groups deep, more than {max_depth}")


def disjoint_validator(include: tuple[str, ...], exclude: tuple[str, ...]) -> None:
    """Validate that no name is both included and excluded.

    Args:
        include: Included names.
        exclude: Excluded names.

    Raises:
        ValueError: If any name is in both ``include`` and ``exclude``.
    """
    overlap = [name for name in include if name in exclude]
    if overlap:
        raise ValueError(f"names both included and excluded: {', '.join(map(repr, overlap))}")


def not_negated_any(names: tuple[object, ...], negate: bool, field: str) -> None:
    """Validate that a list containing :data:`ANY` is not negated, which would match nothing.

    A list containing :data:`ANY` matches everything, even if it also names
    other objects, so negating it matches nothing.

    Args:
        names: Referenced names.
        negate: Whether ``names`` is negated.
        field: Name of the field holding ``names``, used in the error message.

    Raises:
        ValueError: If ``negate`` is set and ``names`` contains :data:`ANY`.
    """
    if negate and ANY in names:
        raise ValueError(f"{field} cannot negate {ANY!r}, it would match nothing")


def fqdn_validator(value: str) -> str:
    """Validate a fully qualified domain name, never rewriting it.

    Leans on the ``fqdn`` package (RFC 1123: letters, digits and hyphens,
    labels up to 63 characters, 253 in total, no underscores) and requires at
    least two labels, no trailing dot and no wildcards. The last label must
    not be all digits, so ``10.0.0.1`` is not a name. Case is kept as written.

    Args:
        value: Name to check.

    Returns:
        ``value`` unchanged.

    Raises:
        ValueError: If the name is not a valid FQDN.
    """
    if value.splitlines() != [value]:
        raise ValueError(f"invalid FQDN {value!r}")
    if not FQDN(value, min_labels=MIN_FQDN_LABELS, allow_underscores=False).is_valid_relative:
        raise ValueError(f"invalid FQDN {value!r}")
    if value.rsplit(".", 1)[-1].isdigit():
        raise ValueError(f"FQDN must not end in a numeric label, got {value!r}")
    return value
