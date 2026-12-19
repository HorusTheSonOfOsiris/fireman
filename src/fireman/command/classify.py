"""Classify module."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import click
import structlog

from fireman.command.output import show_table, style_option
from fireman.command.workspace import open_workspace, workspace_option
from fireman.pipeline import Pipeline
from fireman.report import to_json, to_table, to_yaml
from fireman.store import Store

if TYPE_CHECKING:
    from fireman.bdd import BDD

logger = structlog.get_logger()


@click.command()
@click.option("--format", "fmt", type=click.Choice(["table", "json", "yaml"]), default="table", show_default=True)
@click.option("--no-cache", is_flag=True, help="Recompute every firewall and refresh the cache.")
@style_option
@workspace_option
@click.pass_obj
def classify(
    make_bdd: Callable[[], BDD],
    workspace: str,
    fmt: str,
    no_cache: bool,
    no_style: bool,
) -> None:
    """Find shadowed, redundant, correlated, generalizing and empty rules.

    Reads a workspace made by `fireman load`, then reports each policy.
    """
    store = Store()
    inventory = open_workspace(store, workspace)
    logger.info("classify start", workspace=workspace, firewalls=len(inventory.firewalls), reuse=not no_cache)
    result = Pipeline(name=workspace).classify(inventory, make_bdd=make_bdd, store=store, reuse=not no_cache)
    report = result.policies
    logger.info("classify done", workspace=workspace, cached=len(result.cached))
    match fmt:
        case "json":
            click.echo(to_json(report))
        case "yaml":
            click.echo(to_yaml(report), nl=False)
        case _:
            show_table(to_table(report), no_style=no_style)
    total = len(inventory.firewalls)
    click.echo(f"{len(result.cached)} of {total} firewall{'s' * (total != 1)} from cache", err=True)
