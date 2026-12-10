"""Correlation rules without group-by must not produce an empty by clause."""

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

SEARCH_1 = '| search source=windows-process_creation-* | where Image="test.exe"'
SEARCH_2 = (
    "| multisearch "
    '[search source=windows-process_creation-* | where Image="test.exe"] '
    '[search source=windows-process_creation-* | where Image="other.exe"]'
)


def convert(backend: OpenSearchPPLBackend, correlation: str, group_by: str = "") -> str:
    """Return the query of the correlation rule, which comes after the base rule queries."""
    return backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULES
            + "title: Correlation\nstatus: test\ncorrelation:\n"
            + correlation
            + group_by
            + "  timespan: 5m\n"
        )
    )[-1]


@pytest.mark.parametrize(
    "correlation,expected",
    [
        (
            "  type: event_count\n  rules: [base_rule_1]\n  condition:\n    gte: 10\n",
            SEARCH_1 + " | eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats count() as event_count by sigma_window | where event_count >= 10",
        ),
        (
            "  type: value_count\n  rules: [base_rule_1]\n  condition:\n    field: User\n    gte: 3\n",
            SEARCH_1 + " | eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats dc(User) as value_count by sigma_window | where value_count >= 3",
        ),
        (
            "  type: temporal\n  rules: [base_rule_1, base_rule_2]\n",
            SEARCH_2
            + " | eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats dc(EventID) as unique_rules by sigma_window | where unique_rules >= 2",
        ),
        (
            "  type: temporal_ordered\n  rules: [base_rule_1, base_rule_2]\n",
            SEARCH_2
            + " | eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats dc(EventID) as unique_rules by sigma_window | where unique_rules >= 2",
        ),
    ],
)
def test_correlation_without_group_by(os_ppl_backend, correlation, expected):
    assert convert(os_ppl_backend, correlation) == expected


@pytest.mark.parametrize(
    "correlation,expected",
    [
        (
            "  type: event_count\n  rules: [base_rule_1]\n  condition:\n    gte: 10\n",
            SEARCH_1 + " | eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats count() as event_count by sigma_window, User, Computer | where event_count >= 10",
        ),
        (
            "  type: temporal\n  rules: [base_rule_1, base_rule_2]\n",
            SEARCH_2
            + " | eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats dc(EventID) as unique_rules by sigma_window, User, Computer"
            + " | where unique_rules >= 2",
        ),
    ],
)
def test_correlation_with_group_by(os_ppl_backend, correlation, expected):
    group_by = "  group-by:\n    - User\n    - Computer\n"
    assert convert(os_ppl_backend, correlation, group_by) == expected
