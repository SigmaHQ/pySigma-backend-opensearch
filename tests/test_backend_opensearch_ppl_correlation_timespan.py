"""Correlations count events in time windows of the length of the correlation timespan."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


BASE_RULES = """
title: Base rule 1
name: base_rule_1
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: test.exe
  condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: other.exe
  condition: selection
---
"""


def convert(backend: OpenSearchPPLBackend, correlation: str, timespan: str) -> str:
    """Return the query of the correlation rule, which comes after the base rule queries."""
    return backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULES
            + "title: Correlation\nstatus: test\ncorrelation:\n"
            + correlation
            + "  group-by:\n    - User\n"
            + f"  timespan: {timespan}\n"
        )
    )[-1]


def window(seconds: int) -> str:
    return (
        f"eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / {seconds}) "
        f"* {seconds})"
    )


@pytest.mark.parametrize(
    "timespan,seconds",
    [("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400), ("1w", 604800)],
)
@pytest.mark.parametrize(
    "correlation,aggregation",
    [
        (
            "  type: event_count\n  rules: [base_rule_1]\n  condition:\n    gte: 10\n",
            "stats count() as event_count by sigma_window, User | where event_count >= 10",
        ),
        (
            "  type: event_count\n  rules: [base_rule_1, base_rule_2]\n  condition:\n    gte: 10\n",
            "stats count() as event_count by sigma_window, User | where event_count >= 10",
        ),
        (
            "  type: value_count\n  rules: [base_rule_1]\n  condition:\n    field: Computer\n    gte: 3\n",
            "stats dc(Computer) as value_count by sigma_window, User | where value_count >= 3",
        ),
        (
            "  type: temporal\n  rules: [base_rule_1, base_rule_2]\n",
            "stats dc(sigma_rule) as unique_rules by sigma_window, User | where unique_rules >= 2",
        ),
    ],
)
def test_correlation_counts_per_timespan_window(
    os_ppl_backend, correlation, aggregation, timespan, seconds
):
    assert convert(os_ppl_backend, correlation, timespan).endswith(
        f"| {window(seconds)} | {aggregation}"
    )
