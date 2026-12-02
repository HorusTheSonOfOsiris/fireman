"""Cache module."""

import click
import structlog

from fireman.command.workspace import check_name
from fireman.store import Store

logger = structlog.get_logger()


@click.group()
def cache() -> None:
    """Manage the findings cache and loaded workspaces."""


@cache.command()
@click.option("--name", "workspace", metavar="WORKSPACE", callback=check_name, help="Clear only this workspace.")
@click.confirmation_option(prompt="Delete what is stored?")
def clear(workspace: str | None) -> None:
    """Delete the cache and every loaded workspace, or with --name only that workspace.

    Without --name the whole database goes: cached findings and all workspaces.
    """
    store = Store()
    logger.info("clearing cache", workspace=workspace or "all")
    if workspace is None:
        store.clear_all()
    elif not store.clear(workspace):
        raise click.BadParameter(f"no workspace {workspace!r}", param_hint=["--name"])
    click.echo("Cache cleared." if workspace is None else f"Workspace '{workspace}' cleared.")
