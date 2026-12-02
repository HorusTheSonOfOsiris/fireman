"""Load command."""

from __future__ import annotations

from typing import TYPE_CHECKING

import click
import structlog

from fireman.command.inputs import build_sources, input_options
from fireman.command.workspace import workspace_option
from fireman.pipeline import Pipeline
from fireman.store import Store
from fireman.store.errors import UnreadableFileError

if TYPE_CHECKING:
    from pathlib import Path

logger = structlog.get_logger()


@click.command()
@input_options
@workspace_option
def load(files: tuple[Path, ...], specs: tuple[str, ...], workspace: str) -> None:
    """Validate YAML or JSON FILES and any --source, and store them as a workspace.

    Loading a name again replaces it. Other commands read the workspace.
    """
    pipeline = Pipeline(name=workspace)
    sources, paths = build_sources(files, specs)
    logger.info("load start", workspace=workspace, sources=len(sources), files=len(paths))
    inventory = pipeline.load(*sources)
    try:
        Store().save_workspace(pipeline.name, inventory, paths)
    except UnreadableFileError as exc:
        logger.debug("workspace save failed", workspace=workspace, exc_info=True)
        raise click.ClickException(str(exc)) from exc
    scopes = [inventory.objects, *(fw.objects for fw in inventory.firewalls)]
    objects = sum(len(o.addresses) + len(o.fqdns) + len(o.services) + len(o.groups) for o in scopes)
    policies = [p for fw in inventory.firewalls for p in fw.policies]
    rules = sum(len(p.rules) for p in policies)
    logger.info(
        "load done", workspace=workspace, firewalls=len(inventory.firewalls), policies=len(policies), rules=rules
    )
    click.echo(
        f"Loaded workspace '{pipeline.name}': {len(inventory.firewalls)} firewalls, "
        f"{len(policies)} policies, {rules} rules, {objects} objects."
    )
