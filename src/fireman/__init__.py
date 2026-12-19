"""Fireman: firewall modelling and analysis.

Import what a script needs from here, as in ``from fireman import Pipeline``. The data models come from
:mod:`fireman.model` and rendering from :mod:`fireman.report`.
"""

import structlog

from fireman.bdd import BDD as BDDManager
from fireman.bdd import FormattedTraffic
from fireman.build import ANY, ICMP_ANY, TCP_ANY, UDP_ANY, icmp, tcp, traffic, udp
from fireman.core.compiled import CompiledPolicy, State, TrafficRule
from fireman.core.compiler import CompiledInventory, compile_inventory
from fireman.load import (
    LoadError,
    Resource,
    Source,
    csv_file,
    csv_rows,
    file_source,
    json_file,
    resource,
    source,
    yaml_file,
)
from fireman.logging import LogLevelEnum, configure_logging
from fireman.model import (
    Anomaly,
    Coverage,
    Decision,
    Finding,
    IcmpEntry,
    Insert,
    Inventory,
    NameUsage,
    Placement,
    PolicyFindings,
    PortEntry,
    Problem,
    ProtocolEntry,
    RuleId,
    TrafficSet,
    Usage,
    Widen,
)
from fireman.pipeline import Pipeline
from fireman.store import Store
from fireman.util.validators import MAX_GROUP_DEPTH, MAX_MEMBERS

# structlog's defaults print every level to stdout. Keep a library quiet, unless the application configured it.
if not structlog.is_configured():
    configure_logging()

__all__ = (
    "ANY",
    "ICMP_ANY",
    "MAX_GROUP_DEPTH",
    "MAX_MEMBERS",
    "TCP_ANY",
    "UDP_ANY",
    "Anomaly",
    "BDDManager",
    "CompiledInventory",
    "CompiledPolicy",
    "Coverage",
    "Decision",
    "Finding",
    "FormattedTraffic",
    "Insert",
    "Inventory",
    "LoadError",
    "LogLevelEnum",
    "NameUsage",
    "Pipeline",
    "Placement",
    "PolicyFindings",
    "Problem",
    "Resource",
    "RuleId",
    "Source",
    "State",
    "Store",
    "TrafficRule",
    "TrafficSet",
    "Usage",
    "Widen",
    "compile_inventory",
    "configure_logging",
    "csv_file",
    "csv_rows",
    "file_source",
    "icmp",
    "json_file",
    "resource",
    "source",
    "tcp",
    "traffic",
    "udp",
    "yaml_file",
    "IcmpEntry",
    "PortEntry",
    "ProtocolEntry",
)
