"""Test the place request model."""

import pytest
from pydantic import ValidationError

from fireman.model import PlaceRequest, PortEntry


def test_valid_and_defaults():
    r = PlaceRequest(
        sources=["10.0.0.0/24"], destinations=["any"], services=["web", {"protocol": 6, "ports": [443, 443]}]
    )
    assert r.name is None
    assert r.action is None
    assert r.services[1] == PortEntry(protocol=6, ports=(443, 443))


def test_extra_and_duplicates_rejected():
    ok = {"sources": ["a"], "destinations": ["b"], "services": ["c"]}
    with pytest.raises(ValidationError):
        PlaceRequest.model_validate({**ok, "bogus": 1})
    with pytest.raises(ValidationError):
        PlaceRequest.model_validate({**ok, "sources": ["a", "a"]})
    with pytest.raises(ValidationError):
        PlaceRequest.model_validate({**ok, "services": [{"protocol": 1}, {"protocol": 1}]})


@pytest.mark.parametrize("entry", [{"protocol": 6, "ports": [90, 80]}, {"protocol": 1, "icmp_code": 0}, 5])
def test_bad_service_entry_rejected(entry):
    with pytest.raises(ValidationError) as e:
        PlaceRequest.model_validate({"sources": ["a"], "destinations": ["b"], "services": [entry]})
    assert e.value.errors()[0]["loc"][:2] == ("services", 0)
