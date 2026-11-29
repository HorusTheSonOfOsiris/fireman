"""Classify with the findings cache: a miss, a hit, a changed firewall and a forced rerun."""

import tempfile
from pathlib import Path

import click

from fireman import BDDManager, Pipeline, Store, file_source
from fireman.model import Firewall, Inventory, Policy


def run(title: str, inventory: Inventory, store: Store | None, *, reuse: bool = True) -> None:
    """Classify, then print which policies came from the cache and the findings per policy."""
    report = pipeline.classify(inventory, make_bdd=BDDManager, store=store, reuse=reuse).policies
    cached = ", ".join(f"{e.firewall}/{e.policy}" for e in report if e.cached) or "none"
    counts = ", ".join(f"{e.firewall}/{e.policy} {len(e.findings)}" for e in report)
    click.echo(f"{title}: cached {cached}; findings: {counts}")


pipeline = Pipeline()
inventory = pipeline.load(file_source(Path("estate.yaml")), file_source(Path("branch.json")))

# A throwaway folder keeps the demo repeatable; the CLI uses Store(), i.e. ./.fireman.
with tempfile.TemporaryDirectory() as folder:
    store = Store(Path(folder))

    for firewall in inventory.firewalls:
        digest = store.digest(inventory, firewall, implicit_deny=True)
        click.echo(f"{firewall.name}: cached findings {store.findings(digest)}")

    run("first run", inventory, store)
    run("second run", inventory, store)

    # The cache is readable directly: findings() returns what classify stored.
    branch = next(fw for fw in inventory.firewalls if fw.name == "branch")
    for entry in store.findings(store.digest(inventory, branch, implicit_deny=True)) or ():
        for finding in entry.findings:
            click.echo(f"  cached for branch: {finding.rule.name} {finding.anomaly.value}")

    # Drop the shadowed rule from branch. Only branch's digest changes, so edge stays cached.
    outbound = branch.policies[0]
    fixed = Policy(name=outbound.name, rules=tuple(r for r in outbound.rules if r.name != "block-test-net"))
    edited = Inventory(
        objects=inventory.objects,
        firewalls=tuple(
            Firewall(name=fw.name, objects=fw.objects, policies=(fixed,)) if fw.name == "branch" else fw
            for fw in inventory.firewalls
        ),
    )
    run("branch edited", edited, store)

    # reuse=False recomputes everything and refreshes the cache.
    run("reuse=False", edited, store, reuse=False)

    # Without a store nothing is cached or reused.
    run("no store", edited, store=None)

    # clear_all() deletes the database file, workspaces included; clear(name) drops one workspace.
    store.clear_all()
