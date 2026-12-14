"""Correlation types without an aggregation in PPL are rejected."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def correlation(correlation_type: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        f"""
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
title: Correlation
status: test
correlation:
  type: {correlation_type}
  rules: [base_rule]
  group-by: [User]
  timespan: 5m
  condition:
    field: Size
    gte: 100
"""
    )


@pytest.mark.parametrize(
    "correlation_type", ["value_sum", "value_avg", "value_percentile", "value_median"]
)
def test_unsupported_correlation_type_is_rejected(os_ppl_backend, correlation_type):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=correlation_type):
        os_ppl_backend.convert(correlation(correlation_type))


def test_value_count_is_supported(os_ppl_backend):
    assert "dc(Size) as value_count" in os_ppl_backend.convert(correlation("value_count"))[-1]
