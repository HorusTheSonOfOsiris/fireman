"""Load the XML export with the API, classify it, then load the broken variant.

Keep this file next to xml_source.py, export.xml and bad-export.xml, and run: python classify_xml.py
"""

import click
from xml_source import branch, branch_bad

from fireman import BDDManager, LoadError, Pipeline

pipeline = Pipeline()
inventory = pipeline.load(branch())
click.echo(f"global objects: {len(inventory.objects.kinds)}")
for firewall in inventory.firewalls:
    for policy in firewall.policies:
        click.echo(f"{firewall.name}/{policy.name}: {len(policy.rules)} rules")

for entry in pipeline.classify(inventory, make_bdd=BDDManager).policies:
    for finding in entry.findings:
        related = ", ".join(rule.name or str(rule.order_id) for rule in finding.related)
        click.echo(f"{entry.firewall}/{entry.policy} {finding.rule.name}: {finding.anomaly.value} ({related})")

try:
    pipeline.load(branch_bad())
except LoadError as exc:
    click.echo(f"bad-export.xml: {len(exc.problems)} problems")
    for problem in exc.problems:
        click.echo(f"  {problem}")
