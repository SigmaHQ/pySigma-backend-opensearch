"""Field names that are PPL keywords are quoted with backticks."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def convert(backend: OpenSearchPPLBackend, detection: str) -> str:
    return backend.convert(
        SigmaCollection.from_yaml(
            "title: Test\nstatus: test\nlogsource:\n  product: test\ndetection:\n" + detection
        )
    )[0]


# Keywords that OpenSearch 3.4 does not accept as plain field names or reads as literals
@pytest.mark.parametrize(
    "field",
    ["and", "OR", "Not", "by", "end", "start", "int", "string", "true", "false", "over", "xor"],
)
def test_keyword_field_is_quoted(os_ppl_backend, field):
    assert convert(os_ppl_backend, f"  sel:\n    '{field}': x\n  condition: sel\n") == (
        f'source=test-* | where `{field}`="x"'
    )


@pytest.mark.parametrize(
    "detection,expected",
    [
        ("  sel:\n    end|startswith: x\n  condition: sel\n", 'LIKE(`end`, "x%")'),
        ("  sel:\n    end:\n      - x\n      - y\n  condition: sel\n", '`end` in ("x", "y")'),
        ("  sel:\n    end|cidr: 10.0.0.0/8\n  condition: sel\n", 'cidrmatch(`end`, "10.0.0.0/8")'),
        ("  sel:\n    end|gt: 5\n  condition: sel\n", "`end`>5"),
        ("  sel:\n    end: null\n  condition: sel\n", "isnull(`end`)"),
        ("  sel:\n    end|exists: true\n  condition: sel\n", "isnotnull(`end`)"),
        ("  sel:\n    end|fieldref: start\n  condition: sel\n", "`end`=`start`"),
        ("  sel:\n    end|re: x.*\n  condition: sel\n", "match(`end`, 'x.*')"),
    ],
)
def test_keyword_field_is_quoted_in_all_expressions(os_ppl_backend, detection, expected):
    assert convert(os_ppl_backend, detection) == f"source=test-* | where {expected}"


@pytest.mark.parametrize("field", ["Image", "CommandLine", "user_name", "EventID"])
def test_plain_field_is_unchanged(os_ppl_backend, field):
    assert convert(os_ppl_backend, f"  sel:\n    {field}: x\n  condition: sel\n") == (
        f'source=test-* | where {field}="x"'
    )


def test_keyword_group_by_field_is_quoted(os_ppl_backend):
    query = os_ppl_backend.convert(
        SigmaCollection.from_yaml(
            """
title: Base rule
name: base_rule
status: test
logsource:
  product: test
detection:
  sel:
    Image: x
  condition: sel
---
title: Correlation
status: test
correlation:
  type: value_count
  rules: [base_rule]
  group-by: [by]
  timespan: 5m
  condition:
    field: start
    gte: 2
"""
        )
    )[-1]
    assert "stats dc(`start`) as value_count by sigma_window, `by` |" in query
