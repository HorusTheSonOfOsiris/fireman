"""Load the CSV export with the API, classify it, then load the broken variant.

Keep this file next to csv_source.py and its CSV files, and run: python classify_csv.py
"""

import click
from csv_source import dc, dc_bad

from fireman import BDDManager, LoadError, Pipeline

pipeline = Pipeline()
inventory = pipeline.load(dc())
click.echo(f"global objects: {len(inventory.objects.kinds)}")
for firewall in inventory.firewalls:
    for policy in firewall.policies:
        click.echo(f"{firewall.name}/{policy.name}: {len(policy.rules)} rules")

for entry in pipeline.classify(inventory, make_bdd=BDDManager).policies:
    for finding in entry.findings:
        related = ", ".join(rule.name or str(rule.order_id) for rule in finding.related)
        click.echo(f"{entry.firewall}/{entry.policy} {finding.rule.name}: {finding.anomaly.value} ({related})")

try:
    pipeline.load(dc_bad())
except LoadError as exc:
    click.echo(f"bad-rules.csv: {len(exc.problems)} problems")
    for problem in exc.problems:
        click.echo(f"  {problem}")
