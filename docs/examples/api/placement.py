"""Ask where new traffic fits in edge/inbound: placement, coverage, a path and a table of requests."""

from pathlib import Path

import click
import yaml
from pydantic import TypeAdapter
from rich.console import Console

from fireman import ANY, BDDManager, FormattedTraffic, Pipeline, TrafficRule, file_source, icmp, report, tcp
from fireman.model import Insert, PlacedRequest, Placement, PlaceRequest, Widen


def flows(rows: tuple[FormattedTraffic, ...]) -> str:
    """Traffic rows as ``sources > destinations : services``."""
    return "; ".join(f"{', '.join(r.sources)} > {', '.join(r.destinations)} : {', '.join(r.services)}" for r in rows)


def show(placement: Placement) -> None:
    """Print a placement the long way, field by field."""
    for decision in placement.granted:
        click.echo(f"  granted by {report.label(decision.rule)}: {flows(decision.traffic)}")
    for decision in placement.missing:
        click.echo(f"  missing, decided by {report.label(decision.rule)}: {flows(decision.traffic)}")
    if not placement.options:
        click.echo("  nothing to do")
    for option in placement.options:
        match option:
            case Insert(after=after, before=before):
                start = report.label(after) if after else "top"
                end = report.label(before) if before else "end"
                where = f"insert after {start}, before {end}"
            case Widen(rule=rule):
                where = f"widen {report.label(rule)}"
        overrides = ", ".join(map(report.label, option.overrides)) or "nothing"
        left = flows(option.left) or "nothing"
        click.echo(f"  option: {where}; overrides {overrides}; left {left}")


bdd = BDDManager()
compiled = Pipeline().run(file_source(Path("estate.yaml")), bdd=bdd)
inbound = compiled.policies["edge", "inbound"]

# Names resolve as they would in a rule of edge: its own web-servers, the global lan.
https = compiled.request("edge", ["198.51.100.0/24"], ["web-servers"], [tcp(443)])
click.echo(f"request: {flows(https.rows)}")
click.echo("== accept HTTPS from a range block-abusers denies")
show(inbound.place(TrafficRule("accept", https)))

click.echo("== accept ping and SSH from the LAN to one DMZ host")
admin = compiled.request("edge", ["lan"], ["192.168.10.20"], [icmp(8), "ssh"])
show(inbound.place(TrafficRule("accept", admin)))

click.echo("== deny web traffic from 192.0.2.0/24")
scanners = TrafficRule("deny", compiled.request("edge", ["192.0.2.0/24"], ["web-servers"], ["web"]))
show(inbound.place(scanners))

click.echo("== coverage")
anyone_web = TrafficRule("accept", compiled.request("edge", [ANY], ["web-servers"], ["web"]))
coverage = inbound.coverage(anyone_web)
click.echo(f"web from anywhere covered: {coverage.covered} (is_covered: {inbound.is_covered(anyone_web)})")
for decision in coverage.granted:
    click.echo(f"  granted by {report.label(decision.rule)}")
for decision in coverage.missing:
    click.echo(f"  missing, decided by {report.label(decision.rule)}: {flows(decision.traffic)}")
admin_ssh = TrafficRule("accept", compiled.request("edge", ["lan"], ["dmz-hosts"], ["ssh"]))
click.echo(f"ssh from lan to dmz-hosts covered: {inbound.is_covered(admin_ssh)}")

click.echo("== along a path")
both = Pipeline().run(file_source(Path("estate.yaml")), file_source(Path("core.yaml")), bdd=bdd)
hops = [("core", "from-lan"), ("edge", "outbound")]
web = both.path_request([firewall for firewall, _ in hops], ["lan"], ["partner-api"], ["web"])
path = both.path_coverage(hops, TrafficRule("accept", web))
for hop in path.hops:
    click.echo(f"  {report.hop_label(hop.firewall, hop.policy)} covered: {hop.coverage.covered}")
click.echo(f"  end to end covered: {path.covered}, left {flows(path.left)}")

click.echo("== bad requests")
try:
    compiled.request("core", ["lan"], ["dmz"], ["ssh"])
except KeyError as exc:
    click.echo(f"KeyError: unknown firewall {exc}")
try:
    compiled.request("edge", ["lab", "ssh"], ["dmz"], ["http"])
except ValueError as exc:
    click.echo(f"ValueError, one line per bad value: {len(str(exc).splitlines())} lines")

click.echo("== requests.yaml as a table")
requests = TypeAdapter(list[PlaceRequest]).validate_python(
    yaml.safe_load(Path("requests.yaml").read_text(encoding="utf-8"))
)
placed = []
for item in requests:
    traffic = compiled.request("edge", item.sources, item.destinations, item.services)
    placement = inbound.place(TrafficRule(item.action or "accept", traffic))
    placed.append(PlacedRequest(name=item.name, placement=placement))
Console().print(report.to_place_table(tuple(placed)))
