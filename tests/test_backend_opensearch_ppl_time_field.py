"""The custom attribute opensearch_ppl_time_field sets the time field of correlation windows."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


BASE_RULE = """
title: Base rule
name: base_rule
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: test.exe
  condition: selection
---
"""


def convert(backend: OpenSearchPPLBackend, custom: str = "") -> str:
    """Return the query of the correlation rule, which comes after the base rule query."""
    return backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULE
            + "title: Correlation\nstatus: test\n"
            + custom
            + "correlation:\n  type: event_count\n  rules: [base_rule]\n"
            + "  group-by: [User]\n  timespan: 5m\n  condition:\n    gte: 10\n"
        )
    )[-1]


def window(time_field: str) -> str:
    return (
        f"| eval sigma_window = from_unixtime(floor(unix_timestamp({time_field}) / 300) * 300) |"
    )


def test_default_time_field(os_ppl_backend):
    assert window("`@timestamp`") in convert(os_ppl_backend)


@pytest.mark.parametrize(
    "time_field,expected",
    [("event_time", "event_time"), ("event.created", "`event.created`")],
)
def test_custom_time_field(os_ppl_backend, time_field, expected):
    query = convert(os_ppl_backend, f"custom:\n  opensearch_ppl_time_field: {time_field}\n")
    assert window(expected) in query
    assert "@timestamp" not in query


@pytest.mark.parametrize("time_field", ["''", "[a, b]", "123"])
def test_invalid_custom_time_field(os_ppl_backend, time_field):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="time field"):
        convert(os_ppl_backend, f"custom:\n  opensearch_ppl_time_field: {time_field}\n")


def test_custom_time_field_with_backtick_is_rejected(os_ppl_backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="backtick"):
        convert(os_ppl_backend, "custom:\n  opensearch_ppl_time_field: 'a`b'\n")
