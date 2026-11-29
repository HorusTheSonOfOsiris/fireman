"""Load estate.yaml together with lab.py's source, then classify the lab firewall.

Run it from a directory holding estate.yaml, lab.py and this file: python mix.py
"""

from pathlib import Path

import click
from lab import lab

from fireman import BDDManager, Pipeline, file_source

pipeline = Pipeline()
inventory = pipeline.load(file_source(Path("estate.yaml")), lab())

for firewall in inventory.firewalls:
    for policy in firewall.policies:
        names = ", ".join(rule.name or str(rule.order_id) for rule in policy.rules)
        click.echo(f"{firewall.name}/{policy.name}: {names}")


for entry in pipeline.classify(inventory, make_bdd=BDDManager).policies:
    for finding in entry.findings:
        related = ", ".join(rule.name or str(rule.order_id) for rule in finding.related)
        suffix = f" ({related})" if related else ""
        click.echo(f"{entry.firewall}/{entry.policy} {finding.rule.name}: {finding.anomaly.value}{suffix}")
