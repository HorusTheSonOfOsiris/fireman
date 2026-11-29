"""Read a data-centre firewall from CSV exports.

Four files: hosts, services and groups become global objects, and rules.csv
becomes the `inbound` policy of the firewall `dc`. Load it with

    fireman load --source csv_source.dc
"""

from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, Field

from fireman import Source, csv_file, source

PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "gre": 47, "esp": 50}
ACTIONS = {"permit": "accept", "deny": "deny"}


def split(cell: str) -> list[str]:
    """Split a semicolon-separated cell: "a; b;" gives ["a", "b"]."""
    return [part.strip() for part in cell.split(";") if part.strip()]


type CellListT = Annotated[list[str], BeforeValidator(split)]


# Row schemas: the export's own columns, not Fireman's fields.


class HostRow(BaseModel):
    name: str = Field(alias="Name", min_length=1)
    addresses: CellListT = Field(alias="Addresses", min_length=1)


class ServiceRow(BaseModel):
    name: str = Field(alias="Name", min_length=1)
    ports: CellListT = Field(alias="Ports", min_length=1)


class GroupRow(BaseModel):
    name: str = Field(alias="Name", min_length=1)
    kind: Literal["address", "service"] = Field(alias="Type")
    members: CellListT = Field(alias="Members", min_length=1)
    excluded: CellListT = Field(alias="Except")


class RuleRow(BaseModel):
    seq: int = Field(alias="Seq")
    name: str = Field(alias="Rule Name", min_length=1)
    action: Literal["permit", "deny"] = Field(alias="Action")
    sources: CellListT = Field(alias="Source", min_length=1)
    destinations: CellListT = Field(alias="Destination", min_length=1)
    services: CellListT = Field(alias="Service", min_length=1)
    comment: str = Field(alias="Comment")


# Converters: one row in, one item in Fireman's input format out.


def number(text: str, what: str) -> int:
    if not text.isdecimal():
        raise ValueError(f"{what} {text!r} is not a number")
    return int(text)


def entry(text: str) -> dict[str, Any]:
    """Turn "tcp/443", "tcp/8000-8080", "udp", "icmp/8" or "gre" into a service entry."""
    name, _, port = text.partition("/")
    if name not in PROTOCOLS:
        raise ValueError(f"unknown protocol {name!r} in {text!r}")
    protocol = PROTOCOLS[name]
    if name in ("tcp", "udp"):
        low, _, high = (port or "0-65535").partition("-")
        return {"protocol": protocol, "ports": [number(low, "port"), number(high or low, "port")]}
    if name == "icmp":
        return {"protocol": 1, "icmp_type": number(port, "ICMP type")} if port else {"protocol": 1}
    if port:
        raise ValueError(f"{name} has no ports: {text!r}")
    return {"protocol": protocol}


def to_address(row: HostRow) -> dict[str, Any]:
    return {"name": row.name, "values": row.addresses}


def to_service(row: ServiceRow) -> dict[str, Any]:
    return {"name": row.name, "entries": [entry(text) for text in row.ports]}


def to_group(row: GroupRow) -> dict[str, Any]:
    return {"name": row.name, "kind": row.kind, "include": row.members, "exclude": row.excluded}


def to_rule(row: RuleRow) -> dict[str, Any]:
    """A Service cell with a slash is an inline entry, anything else is a name."""
    return {
        "order_id": row.seq,
        "name": row.name,
        "action": ACTIONS[row.action],
        "description": row.comment,
        "sources": row.sources,
        "destinations": row.destinations,
        "services": [entry(text) if "/" in text else text for text in row.services],
    }


def here(name: str) -> Path:
    return Path(__file__).with_name(name)


@source
def dc(rules: str = "rules.csv"):
    yield csv_file(here("hosts.csv"), "addresses", schema=HostRow).add_map(to_address)
    yield csv_file(here("services.csv"), "services", schema=ServiceRow).add_map(to_service)
    yield csv_file(here("groups.csv"), "groups", schema=GroupRow).add_map(to_group)
    yield csv_file(here(rules), "rules", schema=RuleRow, firewall="dc", policy="inbound").add_map(to_rule)


def dc_bad() -> Source:
    """The same estate with bad-rules.csv, which has three broken rows."""
    return dc("bad-rules.csv")
