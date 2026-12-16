"""Traffic sets by hand: build, combine and inspect them, then walk a policy with no inventory."""

from functools import partial
from ipaddress import IPv4Address, IPv4Network

import click

from fireman import (
    ANY,
    ICMP_ANY,
    TCP_ANY,
    UDP_ANY,
    BDDManager,
    CompiledPolicy,
    TrafficRule,
    icmp,
    report,
    tcp,
    traffic,
    udp,
)
from fireman.model import Insert, ProtocolEntry, RuleId, TrafficSet, Widen


def show(title: str, traffic_set: TrafficSet) -> None:
    """Print a set as formatted rows, or say it is empty."""
    click.echo(f"{title}:")
    if traffic_set.is_empty:
        click.echo("  (empty)")
    for row in traffic_set.rows:
        click.echo(f"  {', '.join(row.sources)} > {', '.join(row.destinations)} : {', '.join(row.services)}")


# A small manager is plenty for hand-built sets. Every set below comes from it.
bdd = BDDManager(nodes=1 << 20, cache=1 << 16, threads=1)

everything = TrafficSet.everything(bdd)
nothing = TrafficSet.nothing(bdd)
show("everything", everything)
show("nothing", nothing)

# from_blocks takes validated values: ipaddress objects and service entries, or ANY.
dns = TrafficSet.from_blocks(
    bdd,
    [IPv4Network("10.1.0.0/16")],
    [IPv4Address("192.168.10.53")],
    [udp(53), tcp(53)],
)
show("from_blocks", dns)

# traffic() parses CIDR strings for you; bind the manager once.
flow = partial(traffic, bdd)
web = flow(["10.1.0.0/16"], ["192.168.10.0/24"], tcp(80), tcp(443))
ssh = flow(["10.1.0.0/16"], ["192.168.10.0/24"], tcp(22))
admin_net = flow(["10.1.5.0/24"], [ANY], ANY)
show("web | ssh", web | ssh)
show("web & admin_net", web & admin_net)
show("web - admin_net", web - admin_net)
click.echo(f"(web & ssh).is_empty: {(web & ssh).is_empty}")
click.echo(f"web is inside web | ssh: {(web - (web | ssh)).is_empty}")

show("(web - admin_net).project('src')", (web - admin_net).project("src"))
show("web.project('service')", web.project("service"))

# widen() adds another set's values to each field, like editing a rule.
ping = flow(["10.2.0.0/16"], ["192.168.10.0/24"], icmp(8))
show("web.widen(ping)", web.widen(ping))
show("web | ping (for comparison)", web | ping)

# Whole protocols: the *_ANY constants, and ProtocolEntry for protocols without ports.
gre = ProtocolEntry(protocol=47)
show("whole protocols to one host", flow([ANY], ["192.168.10.5"], TCP_ANY, UDP_ANY, ICMP_ANY, gre))

# A port range with tcp(lo, hi), and one ICMP code with icmp(type, code): 3/4 is "fragmentation needed".
show("a port range and one ICMP code", flow(["10.1.0.0/16"], ["192.168.10.5"], tcp(8000, 8080), icmp(3, 4)))

# A policy with no inventory: TrafficRules in order, each with an optional RuleId.
rules = (
    TrafficRule("deny", flow(["10.1.5.0/24"], ["192.168.10.0/24"], tcp(22)), id=RuleId(order_id=10, name="no-ssh")),
    TrafficRule("accept", flow(["10.1.0.0/16"], ["192.168.10.0/24"], tcp(22)), id=RuleId(order_id=20, name="ssh")),
    TrafficRule("accept", flow(["10.1.5.0/24"], ["192.168.10.0/24"], tcp(22)), id=RuleId(order_id=30)),
    TrafficRule("accept", flow(["10.1.0.0/16"], ["192.168.10.0/24"], tcp(80), tcp(443))),
)
policy = CompiledPolicy(bdd, rules)

click.echo("== states")
for state in policy.states:
    # The fourth rule was built without an id: the walk gave it its position, order_id 4.
    click.echo(f"  {report.label(state.id)}: {state.rule.action}, fires: {not state.effective.is_empty}")

click.echo("== classify")
for finding in policy.classify():
    click.echo(
        f"  {report.label(finding.rule)} {finding.anomaly.value}, related {[report.label(r) for r in finding.related]}"
    )

click.echo("== place")
request = TrafficRule("accept", flow(["10.1.5.7"], ["192.168.10.9"], tcp(22)))
placement = policy.place(request)
click.echo(f"  covered: {policy.is_covered(request)}")
click.echo(f"  missing: {[report.label(decision.rule) for decision in placement.missing]}")
for option in placement.options:
    match option:
        case Insert(after=after, before=before):
            start = report.label(after) if after else "top"
            end = report.label(before) if before else "end"
            where = f"insert after {start}, before {end}"
        case Widen(rule=rule):
            where = f"widen {report.label(rule)}"
    click.echo(f"  {where}, overrides {[report.label(r) for r in option.overrides]}")

# universe limits the traffic the walk starts from; with a default action of
# unknown, what no rule matches stays undecided.
lan_tcp = CompiledPolicy(
    bdd, rules, universe=flow(["10.1.0.0/16"], ["192.168.10.0/24"], TCP_ANY), default_action="unknown"
)
show("undecided LAN to DMZ TCP", lan_tcp.states[-1].residual)
coverage = lan_tcp.coverage(TrafficRule("accept", flow(["10.1.9.9"], ["192.168.10.9"], tcp(8080))))
click.echo(f"tcp 8080 covered: {coverage.covered}, missing: {[report.label(d.rule) for d in coverage.missing]}")
