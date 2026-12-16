"""Compile the sample estate, classify every policy and map findings back to rules."""

from pathlib import Path

import click

from fireman import BDDManager, Pipeline, compile_inventory, file_source, report
from fireman.model import Anomaly, Finding, Rule, RuleId


def describe(rule: Rule) -> str:
    """A rule as one line, the way it was written."""
    services = ", ".join(s if isinstance(s, str) else s.model_dump_json(exclude_none=True) for s in rule.services)
    return f"{rule.action} {', '.join(rule.sources)} -> {', '.join(rule.destinations)} : {services}"


def listed(values: tuple[str, ...]) -> str:
    """Up to three values, then a count of the rest."""
    more = f" (+{len(values) - 3} more)" if len(values) > 3 else ""
    return ", ".join(values[:3]) + more


# The node count is a ceiling, not an allocation: oxidd grows into it.
bdd = BDDManager()
pipeline = Pipeline()

# run() is load() followed by compile_inventory(), in one manager.
compiled = pipeline.run(file_source(Path("estate.yaml")), bdd=bdd)

# The same in two steps, keeping the validated inventory. Here with edge/inbound's
# default action set to unknown, in a fresh manager: sets from different managers never mix.
inventory = pipeline.load(file_source(Path("estate.yaml")))
edge = inventory.firewalls[0]
inbound = edge.policies[0].model_copy(update={"default_action": "unknown"})
edge = edge.model_copy(update={"policies": (inbound,)})
open_ended = compile_inventory(inventory.model_copy(update={"firewalls": (edge,)}), BDDManager())

click.echo("== compiled policies")
for (firewall, policy), comp in compiled.policies.items():
    click.echo(f"{firewall}/{policy}: {len(compiled.rules[firewall, policy])} rules, {len(comp.states)} states")
click.echo(f"edge/inbound with an unknown default action: {len(open_ended.policies['edge', 'inbound'].states)} states")

click.echo("== findings")
for key, comp in compiled.policies.items():
    # Findings name rules by RuleId (order_id and name), never by position. RuleId is
    # frozen and hashable, so it keys a dict straight back to the input rules.
    by_id = {RuleId(order_id=rule.order_id, name=rule.name): rule for rule in compiled.rules[key]}
    findings: tuple[Finding, ...] = comp.classify()
    click.echo(f"{'/'.join(key)}: {len(findings)} finding(s)")
    for finding in findings:
        rule = by_id[finding.rule]
        click.echo(f"  {finding.anomaly.value:<14} {report.label(finding.rule)}: {describe(rule)}")
        if finding.related:
            click.echo(f"  {'':<14} related: {', '.join(map(report.label, finding.related))}")
    shadowed = [report.label(f.rule) for f in findings if f.anomaly is Anomaly.SHADOWED]
    if shadowed:
        click.echo(f"  shadowed: {shadowed}")

click.echo("== the walk of edge/inbound")
for state in compiled.policies["edge", "inbound"].states:
    name, action = report.label(state.id), state.rule.action
    if name == "default action":
        click.echo(f"  default action takes the rest: {len(state.effective.rows)} row(s)")
        continue
    if state.effective.is_empty:
        click.echo(f"  {name:<20} {action:<6} never fires")
    for row in state.effective.rows:
        click.echo(
            f"  {name:<20} {action:<6} {listed(row.sources)} -> {listed(row.destinations)} : {listed(row.services)}"
        )

click.echo("== catalogs")
global_catalog = compiled.catalogs[None]
edge_catalog = compiled.catalogs["edge"]
for row in global_catalog.sets["dmz-hosts"].rows:
    click.echo(f"global dmz-hosts sources: {listed(row.sources)}")
for row in edge_catalog.sets["web-servers"].rows:
    click.echo(f"edge web-servers sources: {listed(row.sources)}")
for row in global_catalog.sets["dns"].rows:
    click.echo(f"global dns services: {listed(row.services)}")
users = sorted(global_catalog.used_by_rule["lan"])
click.echo(f"rules using global lan: {[f'{ref.firewall}/{ref.policy}/{ref.order_id}' for ref in users]}")
