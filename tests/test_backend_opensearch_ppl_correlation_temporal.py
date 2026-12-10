"""Temporal correlations count the distinct referenced rules that matched in a time window."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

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
title: Base rule 3
name: base_rule_3
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: third.exe
  condition: selection
---
"""

WINDOW = "eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300)"


def convert(backend: OpenSearchPPLBackend, correlation_type: str, rules: str) -> str:
    """Return the query of the correlation rule, which comes after the base rule queries."""
    return backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULES
            + "title: Correlation\nstatus: test\ncorrelation:\n"
            + f"  type: {correlation_type}\n  rules: {rules}\n"
            + "  group-by:\n    - User\n  timespan: 5m\n"
        )
    )[-1]


def test_temporal_counts_distinct_rules(os_ppl_backend):
    assert convert(os_ppl_backend, "temporal", "[base_rule_1, base_rule_2, base_rule_3]") == (
        "| multisearch "
        '[search source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_rule = 'base_rule_1'] "
        '[search source=windows-process_creation-* | where Image="other.exe" '
        "| eval sigma_rule = 'base_rule_2'] "
        '[search source=windows-process_creation-* | where Image="third.exe" '
        "| eval sigma_rule = 'base_rule_3'] "
        f"| {WINDOW} | stats dc(sigma_rule) as unique_rules by sigma_window, User "
        "| where unique_rules >= 3"
    )


def test_temporal_single_rule(os_ppl_backend):
    assert convert(os_ppl_backend, "temporal", "[base_rule_1]") == (
        '| search source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_rule = 'base_rule_1' "
        f"| {WINDOW} | stats dc(sigma_rule) as unique_rules by sigma_window, User "
        "| where unique_rules >= 1"
    )


def test_temporal_does_not_use_event_id(os_ppl_backend):
    assert "EventID" not in convert(os_ppl_backend, "temporal", "[base_rule_1, base_rule_2]")


def test_event_count_has_no_rule_name(os_ppl_backend):
    query = os_ppl_backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULES
            + "title: Correlation\nstatus: test\ncorrelation:\n"
            + "  type: event_count\n  rules: [base_rule_1, base_rule_2]\n"
            + "  group-by:\n    - User\n  timespan: 5m\n  condition:\n    gte: 2\n"
        )
    )[-1]
    assert "sigma_rule" not in query


def test_temporal_rule_name_is_escaped(os_ppl_backend):
    rules = BASE_RULES.replace("name: base_rule_1", "name: \"it's\\\\\"")
    query = os_ppl_backend.convert(
        SigmaCollection.from_yaml(
            rules
            + "title: Correlation\nstatus: test\ncorrelation:\n"
            + "  type: temporal\n  rules: [\"it's\\\\\", base_rule_2]\n"
            + "  timespan: 5m\n"
        )
    )[-1]
    assert "| eval sigma_rule = 'it''s\\\\']" in query


def test_temporal_ordered_is_rejected(os_ppl_backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="temporal_ordered"):
        convert(os_ppl_backend, "temporal_ordered", "[base_rule_1, base_rule_2]")
