"""List command."""

from __future__ import annotations

import click
import structlog
from rich.console import Console

from fireman.command.workspace import open_workspace, workspace_option
from fireman.report import to_firewalls_table, to_policies_table
from fireman.store import Store

logger = structlog.get_logger()


@click.group(name="list")
def list_() -> None:
    """List what a workspace holds."""


@list_.command()
@workspace_option
def firewalls(workspace: str) -> None:
    """List the firewalls of a workspace.

    Reads a workspace made by `fireman load`; nothing is compiled.
    """
    logger.info("listing firewalls", workspace=workspace)
    Console().print(to_firewalls_table(open_workspace(Store(), workspace)))


@list_.command()
@workspace_option
def policies(workspace: str) -> None:
    """List the policies of a workspace, per firewall.

    Reads a workspace made by `fireman load`; nothing is compiled.
    """
    logger.info("listing policies", workspace=workspace)
    Console().print(to_policies_table(open_workspace(Store(), workspace)))
