"""Classify module."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import click
import structlog
from rich.console import Console

from fireman.command.workspace import open_workspace, workspace_option
from fireman.pipeline import Pipeline
from fireman.report import to_json, to_table, to_yaml
from fireman.store import Store

if TYPE_CHECKING:
    from fireman.bdd import BDD

logger = structlog.get_logger()


@click.command()
@click.option("--format", "fmt", type=click.Choice(["table", "json", "yaml"]), default="table", show_default=True)
@click.option("--no-implicit-deny", is_flag=True, help="Do not add a final deny-all rule.")
@click.option("--no-cache", is_flag=True, help="Recompute every firewall and refresh the cache.")
@workspace_option
@click.pass_obj
def classify(
    make_bdd: Callable[[], BDD],
    workspace: str,
    fmt: str,
    no_implicit_deny: bool,
    no_cache: bool,
) -> None:
    """Find shadowed, redundant, correlated, generalizing and empty rules.

    Reads a workspace made by `fireman load`, then reports each policy.
    """
    store = Store()
    inventory = open_workspace(store, workspace)
    logger.info("classify start", workspace=workspace, firewalls=len(inventory.firewalls), reuse=not no_cache)
    result = Pipeline(name=workspace).classify(
        inventory, make_bdd=make_bdd, implicit_deny=not no_implicit_deny, store=store, reuse=not no_cache
    )
    report = result.policies
    logger.info("classify done", workspace=workspace, cached=len(result.cached))
    match fmt:
        case "json":
            click.echo(to_json(report))
        case "yaml":
            click.echo(to_yaml(report), nl=False)
        case _:
            Console().print(to_table(report))
    total = len(inventory.firewalls)
    click.echo(f"{len(result.cached)} of {total} firewall{'s' * (total != 1)} from cache", err=True)
