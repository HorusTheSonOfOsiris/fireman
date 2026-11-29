"""Find what uses a name, then render findings and usage as JSON, YAML and tables."""

from pathlib import Path

import click
from rich.console import Console

from fireman import BDDManager, Pipeline, file_source, report
from fireman.model import Anomaly, NameUsage, PolicyFindings, Usage

inventory = Pipeline().load(file_source(Path("estate.yaml")))

# Usage needs no BDD: it only follows names through groups and rules.
usage = Usage(inventory)
for scope in (None, "edge"):
    found: NameUsage = usage.of(scope, "web-servers")
    click.echo(f"web-servers seen from {scope or 'global'}: defined in {found.scope or 'global'}, kind {found.kind}")
    for group in found.groups:
        click.echo(f"  group {group.name} ({group.scope or 'global'})" + (f" via {group.via}" if group.via else ""))
    for rule in found.rules:
        where = f"{rule.firewall}/{rule.policy}/{rule.name or rule.order_id}"
        click.echo(f"  rule {where}" + (f" via {rule.via}" if rule.via else ""))

for scope, name in ((None, "ntp"), ("core", "lan")):
    try:
        usage.of(scope, name)
    except KeyError as exc:
        click.echo(f"KeyError: {exc.args[0]}")

findings = Pipeline().classify(inventory, make_bdd=BDDManager).policies

# Reports are plain models, so they can be filtered or rebuilt before rendering.
shadowed = tuple(
    PolicyFindings(
        firewall=entry.firewall,
        policy=entry.policy,
        findings=tuple(f for f in entry.findings if f.anomaly is Anomaly.SHADOWED),
    )
    for entry in findings
    if any(f.anomaly is Anomaly.SHADOWED for f in entry.findings)
)
click.echo("== JSON, shadowed rules only")
click.echo(report.to_json(shadowed))
click.echo("== YAML, uses of dmz")
click.echo(report.to_yaml(usage.of(None, "dmz")), nl=False)

console = Console()
console.print(report.to_table(findings))
console.print(report.to_usage_table(usage.of("edge", "web-servers")))
