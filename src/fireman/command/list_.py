"""List command."""

from __future__ import annotations

from contextlib import nullcontext

import click
import structlog
from rich.console import Console

from fireman import model as m
from fireman.command.workspace import open_workspace, workspace_option
from fireman.report import to_firewalls_table, to_policies_table, to_rules_table
from fireman.store import Store

logger = structlog.get_logger()


@click.group(name="list")
def list_() -> None:
    """List what a workspace holds."""


def _find_policy(inventory: m.Inventory, firewall: str, policy: str) -> m.Policy:
    """The named policy; an unknown firewall or policy is a usage error.

    Args:
        inventory: Inventory of the workspace.
        firewall: Name of the firewall that owns the policy.
        policy: Name of the policy within that firewall.

    Returns:
        The matching policy.

    Raises:
        click.BadParameter: The firewall or the policy does not exist.
    """
    owner = next((f for f in inventory.firewalls if f.name == firewall), None)
    if owner is None:
        raise click.BadParameter(f"unknown firewall {firewall!r}", param_hint=["--firewall"])
    found = next((p for p in owner.policies if p.name == policy), None)
    if found is None:
        raise click.BadParameter(f"unknown policy {policy!r} in firewall {firewall!r}", param_hint=["--policy"])
    return found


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


@list_.command()
@workspace_option
@click.option("--firewall", required=True, metavar="FW", help="Firewall that owns the policy.")
@click.option("--policy", required=True, metavar="POL", help="Policy whose rules to list.")
@click.option(
    "--expand",
    is_flag=True,
    help="Also show each rule's action, sources, destinations and services. Can print a lot of rules; opens in a pager "
    "on a terminal.",
)
def rules(workspace: str, firewall: str, policy: str, expand: bool) -> None:
    """List the rules of a policy, in order.

    Reads a workspace made by `fireman load`; nothing is compiled.
    """
    logger.info("listing rules", workspace=workspace, firewall=firewall, policy=policy, expand=expand)
    found = _find_policy(open_workspace(Store(), workspace), firewall, policy)
    console = Console()
    with console.pager(styles=True) if expand else nullcontext():
        console.print(to_rules_table(firewall, found, expand=expand))
