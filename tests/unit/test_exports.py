import fireman
from fireman import (
    Anomaly,
    Coverage,
    Decision,
    Finding,
    FormattedTraffic,
    Insert,
    Inventory,
    LogLevelEnum,
    NameUsage,
    Placement,
    PolicyFindings,
    RuleId,
    State,
    Store,
    TrafficRule,
    Usage,
    Widen,
    compile_inventory,
    configure_logging,
)

NEW = (
    Anomaly,
    Coverage,
    Decision,
    Finding,
    FormattedTraffic,
    Insert,
    Inventory,
    LogLevelEnum,
    NameUsage,
    Placement,
    PolicyFindings,
    RuleId,
    State,
    Store,
    TrafficRule,
    Usage,
    Widen,
    compile_inventory,
    configure_logging,
)


def test_new_names_exported():
    assert {obj.__name__ for obj in NEW} <= set(fireman.__all__)


def test_all_names_resolve():
    for name in fireman.__all__:
        assert hasattr(fireman, name), name
