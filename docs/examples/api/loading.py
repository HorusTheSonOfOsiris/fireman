"""Load the sample estate as a library: one file, several sources, and a failed load."""

from collections.abc import Iterator
from pathlib import Path

import click
from pydantic import ValidationError

from fireman import LoadError, Pipeline, Source, file_source, json_file, resource, yaml_file
from fireman.model import Inventory


def summary(inventory: Inventory) -> None:
    """Print what an inventory holds, firewall by firewall."""
    objects = inventory.objects
    click.echo(
        f"global: {len(objects.addresses)} addresses, {len(objects.fqdns)} fqdns, "
        f"{len(objects.services)} services, {len(objects.groups)} groups"
    )
    for firewall in inventory.firewalls:
        own = sorted(firewall.objects.kinds)
        policies = ", ".join(f"{p.name} ({len(p.rules)} rules)" for p in firewall.policies)
        click.echo(f"firewall {firewall.name}: own objects {own}; policies {policies}")


@resource("rules", firewall="edge", policy="inbound")
def bad_rules() -> Iterator[dict[str, object]]:
    yield {
        "order_id": 70,
        "name": "drop-telnet",
        "action": "drop",
        "sources": ["any"],
        "destinations": ["dmz"],
        "services": [{"protocol": 6, "ports": [23, 23]}],
    }


@resource("rules", firewall="edge", policy="inbound")
def unknown_services() -> Iterator[dict[str, object]]:
    yield {
        "order_id": 70,
        "name": "allow-monitoring",
        "action": "accept",
        "sources": ["lan"],
        "destinations": ["dmz"],
        "services": ["ntp", "snmp"],
    }


def try_load(pipeline: Pipeline, *sources: Source) -> None:
    """Load, and on failure print each problem with its fields."""
    try:
        pipeline.load(*sources)
    except LoadError as exc:
        click.echo(f"LoadError with {len(exc.problems)} problem(s):")
        for problem in exc.problems:
            click.echo(f"  {problem}")
            click.echo(
                f"    resource={problem.resource!r} scope={problem.scope!r} index={problem.index} loc={problem.loc}"
            )


pipeline = Pipeline()

# One file. yaml_file and json_file read Fireman's own format; file_source picks by suffix.
inventory = pipeline.load(yaml_file(Path("estate.yaml")))
click.echo("== estate.yaml")
summary(inventory)

# Several sources are merged by scope before one validation, so branch.json may use
# the global objects that estate.yaml defines.
merged = pipeline.load(file_source(Path("estate.yaml")), json_file(Path("branch.json")))
click.echo("== estate.yaml + branch.json")
summary(merged)

# A bad field is reported per item, with the item's index in its resource.
click.echo("== a rule with a bad action")
try_load(pipeline, file_source(Path("estate.yaml")), Source((bad_rules(),)))

# Names are checked across the whole estate, once every item is valid.
click.echo("== a rule with unknown service names")
try_load(pipeline, file_source(Path("estate.yaml")), Source((unknown_services(),)))

# Models are frozen and model_copy skips validation, so edit a dump and validate it again.
click.echo("== editing an inventory")
data = inventory.model_dump(mode="json")
rule = data["firewalls"][0]["policies"][0]["rules"][0]
rule["action"] = "accept"
edited = Inventory.model_validate(data)
before, after = (inv.firewalls[0].policies[0].rules[0] for inv in (inventory, edited))
click.echo(f"{after.name}: {before.action} -> {after.action}")

rule["services"] = ["ntp"]
try:
    Inventory.model_validate(data)
except ValidationError as exc:
    click.echo(exc.errors()[0]["msg"])
