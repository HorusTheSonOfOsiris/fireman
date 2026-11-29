"""Add a firewall `lab` to the sample estate. Its rules use estate.yaml's global objects.

fireman load estate.yaml --source lab.lab
"""

from fireman import resource, source


@resource("addresses", firewall="lab")
def lab_hosts():
    yield {"name": "test-bench", "values": ["10.1.50.0/24"]}


@resource("rules", firewall="lab", policy="inbound")
def baseline():
    yield {
        "order_id": 10,
        "name": "allow-admin-ssh",
        "action": "accept",
        "sources": ["lan"],
        "destinations": ["test-bench"],
        "services": ["ssh"],
    }
    yield {
        "order_id": 20,
        "name": "isolate-bench",
        "action": "deny",
        "sources": ["any"],
        "destinations": ["test-bench"],
        "services": ["any"],
    }


@resource("rules", firewall="lab", policy="inbound")
def requested():
    """Rules people asked for this week, kept apart from the baseline."""
    yield {
        "order_id": 30,
        "name": "allow-demo-web",
        "action": "accept",
        "sources": ["lan"],
        "destinations": ["test-bench"],
        "services": ["web"],
    }


@source
def lab():
    return baseline(), lab_hosts(), requested()
