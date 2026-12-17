"""Main fireman app."""

import functools
from typing import override

import click
import structlog

from fireman.bdd import BDD, DEFAULT_CACHE, DEFAULT_NODES, DEFAULT_THREADS
from fireman.command import cache, classify, covered, list_, load, place, usage
from fireman.command.errors import cli_errors
from fireman.logging import LogLevelEnum, configure_logging

logger = structlog.get_logger()

_BANNER_LINES = (
    "███████╗██╗██████╗ ███████╗███╗   ███╗ █████╗ ███╗   ██╗",
    "██╔════╝██║██╔══██╗██╔════╝████╗ ████║██╔══██╗████╗  ██║",
    "█████╗  ██║██████╔╝█████╗  ██╔████╔██║███████║██╔██╗ ██║",
    "██╔══╝  ██║██╔══██╗██╔══╝  ██║╚██╔╝██║██╔══██║██║╚██╗██║",
    "██║     ██║██║  ██║███████╗██║ ╚═╝ ██║██║  ██║██║ ╚████║",
    "╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝",
)

# 256-colour fire gradient: yellow at the top, red at the base.
_FIRE_COLOURS = (226, 220, 214, 208, 202, 196)

_TAGLINE = "firewall modelling & analysis"


def banner() -> str:
    """Draw the fireman ASCII-art banner, coloured with a fire gradient.

    ANSI colour codes are stripped automatically by ``click.echo`` when
    output is not a terminal, so the banner stays clean in pipes and logs.

    Returns:
        The banner and tagline, with blank lines around them.
    """
    art = "\n".join(
        click.style(line, fg=colour, bold=True) for line, colour in zip(_BANNER_LINES, _FIRE_COLOURS, strict=True)
    )
    width = len(_BANNER_LINES[0])
    tagline = click.style(_TAGLINE.center(width).rstrip(), dim=True)
    return f"\n{art}\n{tagline}\n\n"


class BannerGroup(click.Group):
    """Click group that prints the fireman banner above its help text."""

    @override
    def format_help(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        """Write the banner, then the standard help output.

        Args:
            ctx: Click context.
            formatter: Where the help is written.
        """
        formatter.write(banner())
        super().format_help(ctx, formatter)

    @override
    def invoke(self, ctx: click.Context) -> object:
        """Run the command, turning BDD memory errors into a CLI error.

        Args:
            ctx: Click context.

        Returns:
            What the command returns.
        """
        with cli_errors(ctx):
            return super().invoke(ctx)


def _set_log_level(ctx: click.Context, param: click.Parameter, value: LogLevelEnum) -> None:
    """Configure logging for the chosen level.

    Args:
        ctx: Click context, unused.
        param: The ``--log-level`` option, unused.
        value: Minimum severity to emit.
    """
    del ctx, param
    configure_logging(value)


@click.group(cls=BannerGroup)
@click.version_option(package_name="fireman")
@click.option(
    "--bdd-nodes",
    default=DEFAULT_NODES,
    type=click.IntRange(min=1),
    help="Most BDD nodes held at once; raise it when fireman says it ran out of nodes.",
    show_default=True,
)
@click.option(
    "--bdd-cache",
    default=DEFAULT_CACHE,
    type=click.IntRange(min=1),
    help="Size of the BDD operation cache; a bigger one can speed up large policies but uses more memory.",
    show_default=True,
)
@click.option(
    "--log-level",
    type=click.Choice(LogLevelEnum, case_sensitive=False),
    is_eager=True,
    expose_value=False,
    default=LogLevelEnum.WARNING,
    callback=_set_log_level,
    envvar="FIREMAN_LOG",
    show_default=True,
    show_envvar=True,
    help=(
        "Enable logging at the specified level. Valid values are "
        "`DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. "
        "Values are case-insensitive. Logs are written to stderr, so they can be "
        "redirected to a file or another destination."
    ),
)
@click.pass_context
def cli(ctx: click.Context, bdd_nodes: int, bdd_cache: int) -> None:
    """Fireman: firewall modelling and analysis.

    Work with firewall rules and detect misconfigurations such as
    shadowed, redundant, correlated, generalized and empty rules, based on
    the FIREMAN paper.

    Run 'fireman COMMAND --help' for help on a specific command.
    """
    logger.debug("starting fireman cli", bdd_nodes=bdd_nodes, bdd_cache=bdd_cache)
    ctx.obj = functools.partial(BDD, nodes=bdd_nodes, cache=bdd_cache, threads=DEFAULT_THREADS)


cli.add_command(cache)
cli.add_command(classify)
cli.add_command(covered)
cli.add_command(list_)
cli.add_command(load)
cli.add_command(place)
cli.add_command(usage)

if __name__ == "__main__":
    cli()
