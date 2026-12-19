"""Render findings, usage, placements, coverage and workspace listings as tables, and reports as JSON or YAML."""

from __future__ import annotations

from collections.abc import Iterable

import yaml
from pydantic import TypeAdapter
from rich.table import Column, Table
from rich.text import Text

from fireman import model as m
from fireman.bdd import FormattedTraffic, IcmpCodec
from fireman.bdd.ranges import span
from fireman.util.validators import GLOBAL, PROTOCOL_NAMES

type ReportT = (
    tuple[m.PolicyFindings, ...]
    | m.NameUsage
    | tuple[m.PlacedRequest, ...]
    | tuple[m.CoveredRequest, ...]
    | tuple[m.CoveredPath, ...]
    | tuple[m.Problem, ...]
)
"""What the commands print: findings, one name's usage, placed requests, coverage or load problems."""

_REPORT: TypeAdapter[ReportT] = TypeAdapter(ReportT)

_KINDS = {"addresses": "address", "fqdns": "fqdn", "services": "service", "groups": "group", "rules": "rule"}

_ANOMALY_STYLES = {
    m.Anomaly.SHADOWED: "bold orange1",
    m.Anomaly.EMPTY: "orange1",
    m.Anomaly.REDUNDANT: "yellow",
    m.Anomaly.CORRELATED: "dodger_blue1",
    m.Anomaly.GENERALIZATION: "dim",
}
"""Most serious first, in hues that stay apart without red against green."""


def to_json(report: ReportT) -> str:
    """Render a report as indented JSON.

    Args:
        report: What a command found.

    Returns:
        The JSON text.
    """
    return _REPORT.dump_json(report, indent=2).decode()


def to_yaml(report: ReportT) -> str:
    """Render a report as YAML, fields in model order.

    Args:
        report: What a command found.

    Returns:
        The YAML text, ending in a newline.
    """
    return yaml.safe_dump(_REPORT.dump_python(report, mode="json"), sort_keys=False)


def _text(value: str, style: str = "") -> Text:
    """User text as a cell rich prints verbatim: names may hold ``[`` or ``:``, never markup or emoji.

    Args:
        value: Text to show as written.
        style: Rich style of the cell, empty for none.

    Returns:
        A ``Text`` cell with the style applied.
    """
    return Text(value, style=style)


def _lines(items: Iterable[str]) -> str:
    """Items one per line, each but the last ending in a comma, so a list never wraps between items.

    Args:
        items: Names, literals or rule labels.

    Returns:
        The items as lines.
    """
    return ",\n".join(items)


def _table(*headers: str, title: str | Text) -> Table:
    """A table with a line between rows whose columns fold long values onto the next line, never cutting them.

    Args:
        headers: Column headers, left to right.
        title: Title above the table.

    Returns:
        The empty table.
    """
    return Table(*(Column(header, overflow="fold") for header in headers), title=title, show_lines=True)


def to_table(report: tuple[m.PolicyFindings, ...]) -> Table:
    """Render findings as a rich table, one row per finding.

    Args:
        report: Findings of each policy.

    Returns:
        The table; print it with a rich ``Console``.
    """
    table = _table("Firewall", "Policy", "Rule", "Anomaly", "Related", title="Findings")
    for entry in report:
        for finding in entry.findings:
            related = _lines(map(label, finding.related))
            anomaly = _text(finding.anomaly, _ANOMALY_STYLES[finding.anomaly])
            table.add_row(*map(_text, (entry.firewall, entry.policy, label(finding.rule))), anomaly, _text(related))
    return table


def _problem_subject(problem: m.Problem) -> tuple[str, str]:
    """Kind and name of what a problem is about, e.g. ``rule`` and ``web (order_id 10)``.

    Without a name or ``order_id`` the position stands in, as ``index 3``. Cross-checks of
    anything but a rule name it in their message, so both are empty.
    """
    if problem.resource == "inventory":
        return "", ""
    kind = _KINDS.get(problem.resource)
    if kind is None:
        return "file", problem.resource
    if problem.order_id is not None:
        return kind, _label(problem.order_id, problem.name)
    position = "" if problem.index is None else f"index {problem.index}"
    return kind, position if problem.name is None else problem.name


def to_problems_table(problems: tuple[m.Problem, ...]) -> Table:
    """Render load problems as a rich table, by scope and then rule order.

    Args:
        problems: The problems; those that sort the same keep their order.

    Returns:
        The table, one row per problem.
    """
    table = _table("Scope", "Kind", "Name", "Field", "Problem", title="Problems")
    ordered = sorted(
        problems,
        key=lambda p: (p.scope is not None, p.scope or "", p.order_id is None, p.order_id or 0),
    )
    for problem in ordered:
        cells = (problem.scope or "", *_problem_subject(problem), ".".join(map(str, problem.loc)))
        table.add_row(*map(_text, cells), _text(problem.message))
    return table


def to_usage_table(usage: m.NameUsage) -> Table:
    """Render the uses of a name as a rich table, groups first, then rules.

    Args:
        usage: The uses, as ``Usage.of`` gives them.

    Returns:
        The table, empty if nothing uses the name.
    """
    title = Text(f"Uses of {usage.name} ({usage.kind}, {usage.scope or GLOBAL})", style="table.title")
    table = _table("Kind", "Where", "Name", "Via", title=title)
    for group in usage.groups:
        table.add_row(*map(_text, ("group", group.scope or GLOBAL, group.name, group.via or "")))
    for rule in usage.rules:
        cells = ("rule", f"{rule.firewall}/{rule.policy}", _label(rule.order_id, rule.name), rule.via or "")
        table.add_row(*map(_text, cells))
    return table


def to_firewalls_table(inventory: m.Inventory) -> Table:
    """Render the firewalls as a rich table.

    Args:
        inventory: Inventory to list.

    Returns:
        The table, with how many policies and rules each firewall holds.
    """
    table = _table("Firewall", "Policies", "Rules", title="Firewalls")
    for firewall in inventory.firewalls:
        rules = sum(len(p.rules) for p in firewall.policies)
        table.add_row(_text(firewall.name, "cyan"), _text(str(len(firewall.policies)), "dim"), _text(str(rules), "dim"))
    return table


def to_policies_table(inventory: m.Inventory) -> Table:
    """Render the policies as a rich table.

    Args:
        inventory: Inventory to list.

    Returns:
        The table, one row per policy, with its rule count and default action.
    """
    table = _table("Firewall", "Policy", "Rules", "Default action", title="Policies")
    for firewall in inventory.firewalls:
        for policy in firewall.policies:
            table.add_row(
                _text(firewall.name, "cyan"),
                _text(policy.name, "blue"),
                _text(str(len(policy.rules)), "dim"),
                _text(policy.default_action),
            )
    return table


def _service(ref: m.ServiceRefT) -> str:
    """A service as written: a name, or an entry as ``tcp 443``, ``icmp type 8 code 0`` or a bare protocol ``gre``.

    Args:
        ref: A service name, or a service entry of a rule.

    Returns:
        The service as text, e.g. ``tcp 443``.
    """
    match ref:
        case str():
            return ref
        case m.PortEntry(protocol=protocol, ports=(low, high), source_ports=source_ports):
            text = f"{PROTOCOL_NAMES.get(protocol, str(protocol))} {span(low, high)}"
            return text if source_ports is None else f"{text} sport {span(*source_ports)}"
        case m.IcmpEntry(icmp_type=None):
            return "icmp"
        case m.IcmpEntry(icmp_type=icmp_type, icmp_code=icmp_code):
            return " ".join(["icmp", *IcmpCodec.format([IcmpCodec.encode(icmp_type, icmp_code)])])
        case m.ProtocolEntry(protocol=protocol):
            return PROTOCOL_NAMES.get(protocol, str(protocol))


def _matches(items: Iterable[str], negate: bool) -> Text:
    """Matched items one per line, each but the last ending in a comma, prefixed with a yellow ``not `` when negated.

    Args:
        items: Names or literals the rule matches.
        negate: Whether the rule negates the list.

    Returns:
        A ``Text`` cell, with a yellow ``not `` prefix when negated.
    """
    text = _lines(items)
    return Text.assemble(("not ", "yellow"), text) if negate else Text(text)


def to_rules_table(firewall: str, policy: m.Policy, *, expand: bool) -> Table:
    """Rules of a policy in ``order_id`` order: order and name, or with action and matches when expanded.

    Args:
        firewall: Name of the owning firewall, shown in the title only.
        policy: Policy whose rules to list.
        expand: Add the action, sources, destinations and services columns.

    Returns:
        The rich table; print it with a rich ``Console``.
    """
    title = Text(f"Rules of {firewall}/{policy.name}", style="table.title")
    rules = sorted(policy.rules, key=lambda r: r.order_id)
    if not expand:
        table = _table("Order", "Name", title=title)
        for rule in rules:
            table.add_row(_text(str(rule.order_id), "dim"), _text(rule.name or "", "bold"))
        return table
    table = _table("Order", "Name", "Action", "Sources", "Destinations", "Services", title=title)
    for rule in rules:
        table.add_row(
            _text(str(rule.order_id), "dim"),
            _text(rule.name or "", "bold"),
            _text(rule.action, "dodger_blue1" if rule.action == "accept" else "orange1"),
            _matches(rule.sources, rule.source_negate),
            _matches(rule.destinations, rule.destination_negate),
            _matches((_service(s) for s in rule.services), rule.service_negate),
        )
    return table


def _traffic(rows: tuple[FormattedTraffic, ...]) -> str:
    """Traffic rows as lines of ``sources > destinations : services``."""
    return "\n".join(f"{', '.join(r.sources)} > {', '.join(r.destinations)} : {', '.join(r.services)}" for r in rows)


def _decisions(decisions: tuple[m.Decision, ...]) -> str:
    """Decisions as rule headers over their traffic."""
    return "\n".join(f"{label(d.rule)}\n{_traffic(d.traffic)}" for d in decisions)


def _rules(decisions: tuple[m.Decision, ...]) -> str:
    """Deciding rules, one per line."""
    return _lines(label(d.rule) for d in decisions)


def label(rule: m.RuleId | None) -> str:
    """Name a rule the way reports do.

    Args:
        rule: The rule, ``RuleId()`` for the default action, or ``None`` for traffic nothing decides.

    Returns:
        The rule's name, if it has one, and ``order_id``; ``default action``; or
        ``undecided (default action unknown)``.

    Example:
        >>> from fireman import RuleId
        >>> label(RuleId(order_id=20, name="web-in"))
        'web-in (order_id 20)'
        >>> label(RuleId())
        'default action'
    """
    if rule is None:
        return "undecided (default action unknown)"
    return "default action" if rule.order_id is None else _label(rule.order_id, rule.name)


def _label(order_id: int, name: str | None) -> str:
    """``order_id 20``, or ``web-in (order_id 20)`` for a named rule, so the number is never mistaken."""
    return f"order_id {order_id}" if name is None else f"{name} (order_id {order_id})"


def hop_label(firewall: str, policy: str) -> str:
    """Name a policy the way ``--path`` takes it.

    Args:
        firewall: Firewall that owns the policy.
        policy: The policy's name.

    Returns:
        Both names, joined by ``::``.

    Example:
        >>> hop_label("edge", "inbound")
        'edge::inbound'
    """
    return f"{firewall}::{policy}"


def to_place_table(report: tuple[m.PlacedRequest, ...]) -> Table:
    """Render placements as a rich table, one row per request and option, best first.

    Granted and Missing name the deciding rules only; Left shows the traffic an option still leaves out.

    Args:
        report: The placed requests.

    Returns:
        The table. A request without a name is shown by its position, as ``#1``.
    """
    table = _table("Request", "Action", "Granted", "Missing", "Option", "Overrides", "Left", title="Placement")
    for index, entry in enumerate(report, 1):
        placement = entry.placement
        head = (
            entry.name or f"#{index}",
            placement.action,
            _rules(placement.granted),
            _rules(placement.missing),
        )
        if not placement.options:
            table.add_row(*map(_text, (*head, "none needed", "", "")))
        for position, option in enumerate(placement.options):
            if isinstance(option, m.Insert):
                start = "top" if option.after is None else label(option.after)
                end = "end" if option.before is None else label(option.before)
                text = f"insert after {start}, before {end}"
            else:
                text = f"widen {label(option.rule)}"
            cells = (
                *(head if position == 0 else ("", "", "", "")),
                text,
                _lines(map(label, option.overrides)),
                _traffic(option.left),
            )
            table.add_row(*map(_text, cells))
    return table


def to_covered_table(report: tuple[m.CoveredRequest, ...]) -> Table:
    """Render coverage as a rich table; Decided by and Missing show each rule over its traffic.

    Args:
        report: The checked requests.

    Returns:
        The table, one row per request. One without a name is shown by its position, as ``#1``.
    """
    table = _table("Request", "Action", "Covered", "Decided by", "Missing", title="Coverage")
    for index, entry in enumerate(report, 1):
        c = entry.coverage
        cells = (
            entry.name or f"#{index}",
            c.action,
            "yes" if c.covered else "no",
            _decisions(c.granted),
            _decisions(c.missing),
        )
        table.add_row(*map(_text, cells))
    return table


def to_path_table(report: tuple[m.CoveredPath, ...]) -> Table:
    """Render coverage along a path as a rich table.

    Missing shows each rule over its traffic for a hop, and the traffic left over for the path.

    Args:
        report: The requests checked along the path.

    Returns:
        The table, a row per hop and then one for the path, end to end.
    """
    table = _table("Request", "Action", "Hop", "Covered", "Decided by", "Missing", title="Path coverage")
    for index, entry in enumerate(report, 1):
        path = entry.coverage
        head = (entry.name or f"#{index}", path.action)
        for hop in path.hops:
            cells = (
                *head,
                hop_label(hop.firewall, hop.policy),
                "yes" if hop.coverage.covered else "no",
                _decisions(hop.coverage.granted),
                _decisions(hop.coverage.missing),
            )
            table.add_row(*map(_text, cells))
            head = ("", "")
        total = ("", "", "end to end", "yes" if path.covered else "no", "", _traffic(path.left))
        table.add_row(*(_text(cell, "bold") for cell in total))
    return table
