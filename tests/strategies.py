"""Hypothesis strategies shared across tests."""

from ipaddress import ip_network

from hypothesis import strategies as st

from fireman.model import AddressGroup, IcmpEntry, PortEntry, ProtocolEntry, Rule, ServiceGroup
from fireman.util.validators import ANY, ICMP_PROTOCOL, IPV6_ONLY_PROTOCOLS, PORT_PROTOCOLS

# No whitespace, control characters or lone surrogates, so generated text
# is valid unicode and a valid object name.
visible_chars = st.characters(exclude_categories=("Z", "Cc", "Cs"))
visible_text = st.text(alphabet=visible_chars, min_size=1)

ipv4_networks = st.builds(
    lambda address, prefix: ip_network((address, prefix), strict=False),
    st.ip_addresses(v=4),
    st.integers(min_value=0, max_value=32),
)
ip_values = st.one_of(st.ip_addresses(v=4), ipv4_networks)

ports = st.integers(min_value=0, max_value=65535)
port_ranges = st.tuples(ports, ports).map(lambda pair: (min(pair), max(pair)))
icmp_values = st.integers(min_value=0, max_value=255)
other_protocols = st.integers(min_value=0, max_value=255).filter(
    lambda p: p != ICMP_PROTOCOL and p not in PORT_PROTOCOLS and p not in IPV6_ONLY_PROTOCOLS
)

port_entries = st.builds(
    PortEntry,
    protocol=st.sampled_from(sorted(PORT_PROTOCOLS)),
    ports=port_ranges,
    source_ports=st.none() | port_ranges,
)
icmp_entries = st.one_of(
    st.just(IcmpEntry(protocol=ICMP_PROTOCOL)),
    st.builds(IcmpEntry, protocol=st.just(ICMP_PROTOCOL), icmp_type=icmp_values, icmp_code=st.none() | icmp_values),
)
protocol_entries = st.builds(ProtocolEntry, protocol=other_protocols)
service_entries = st.one_of(port_entries, icmp_entries, protocol_entries)

# Short names keep 100-member groups small enough for Hypothesis.
short_names = st.text(alphabet=visible_chars, min_size=1, max_size=20)


@st.composite
def group_fields(draw: st.DrawFn) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Draw a group name, 1-100 included names and 0-100 excluded names.

    All names are unique, so the lists never overlap or contain the group's name.
    """
    name, *refs = draw(st.lists(short_names, min_size=2, max_size=150, unique=True))
    split = draw(st.integers(min_value=1, max_value=min(100, len(refs))))
    return name, tuple(refs[:split]), tuple(refs[split : split + 100])


address_groups = group_fields().map(lambda f: AddressGroup(name=f[0], include=f[1], exclude=f[2]))
service_groups = group_fields().map(lambda f: ServiceGroup(name=f[0], include=f[1], exclude=f[2]))
groups = st.one_of(address_groups, service_groups)

# Rule reference lists: 1-100 unique names, sometimes including ANY.
rule_refs = st.lists(short_names | st.just(ANY), min_size=1, max_size=100, unique=True).map(tuple)
REF_NEGATE_FIELDS = {"sources": "source_negate", "destinations": "destination_negate", "services": "service_negate"}


@st.composite
def rules(draw: st.DrawFn) -> Rule:
    """Draw a valid rule; a list containing ``ANY`` is never negated."""
    refs = {field: draw(rule_refs) for field in REF_NEGATE_FIELDS}
    negates = {neg: ANY not in refs[field] and draw(st.booleans()) for field, neg in REF_NEGATE_FIELDS.items()}
    return Rule.model_validate(
        {
            "order_id": draw(st.integers(min_value=0)),
            "name": draw(short_names),
            "action": draw(st.sampled_from(["accept", "deny"])),
            "description": draw(st.text(alphabet=st.characters(exclude_categories=("Cs",)), max_size=1024)),
            **refs,
            **negates,
        }
    )


@st.composite
def traffic_blocks(draw: st.DrawFn) -> tuple[list, list, list]:
    """Draw 1-3 source values, destination values and service entries for ``TrafficSet.from_blocks``."""
    return (
        draw(st.lists(ip_values, min_size=1, max_size=3)),
        draw(st.lists(ip_values, min_size=1, max_size=3)),
        draw(st.lists(service_entries, min_size=1, max_size=3)),
    )


# Policy rules as (action, traffic_blocks) pairs; tests build the sets with their own BDD.
policy_rules = st.lists(st.tuples(st.sampled_from(["accept", "deny"]), traffic_blocks()), max_size=5)
