"""Correlation field aliases are set in each subsearch with eval."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


BASE_RULES = """
title: Failed logon
name: failed_logon
status: test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
---
title: Network connection
name: network_connection
status: test
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    DestinationPort: 445
  condition: selection
---
"""

WINDOW = "eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300)"


def convert(backend: OpenSearchPPLBackend, correlation: str) -> str:
    """Return the query of the correlation rule, which comes after the base rule queries."""
    return backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULES + "title: Correlation\nstatus: test\ncorrelation:\n" + correlation
        )
    )[-1]


def test_temporal_with_aliases(os_ppl_backend):
    assert convert(
        os_ppl_backend,
        "  type: temporal\n"
        "  rules: [failed_logon, network_connection]\n"
        "  aliases:\n"
        "    ip:\n"
        "      failed_logon: IpAddress\n"
        "      network_connection: SourceIp\n"
        "    host:\n"
        "      failed_logon: Computer\n"
        "      network_connection: Computer\n"
        "  group-by: [ip, host]\n"
        "  timespan: 5m\n",
    ) == (
        "| multisearch "
        "[search source=windows-security-* | where EventID=4625 "
        "| eval `ip` = IpAddress | eval host = Computer | eval sigma_rule = 'failed_logon'] "
        "[search source=windows-network_connection-* | where DestinationPort=445 "
        "| eval `ip` = SourceIp | eval host = Computer | eval sigma_rule = 'network_connection'] "
        f"| {WINDOW} | stats dc(sigma_rule) as unique_rules by sigma_window, `ip`, host "
        "| where unique_rules >= 2"
    )


def test_event_count_with_aliases(os_ppl_backend):
    assert convert(
        os_ppl_backend,
        "  type: event_count\n"
        "  rules: [failed_logon, network_connection]\n"
        "  aliases:\n"
        "    ip:\n"
        "      failed_logon: IpAddress\n"
        "      network_connection: SourceIp\n"
        "  group-by: [ip]\n"
        "  timespan: 5m\n"
        "  condition:\n"
        "    gte: 10\n",
    ) == (
        "| multisearch "
        "[search source=windows-security-* | where EventID=4625 | eval `ip` = IpAddress] "
        "[search source=windows-network_connection-* | where DestinationPort=445 "
        "| eval `ip` = SourceIp] "
        f"| {WINDOW} | stats count() as event_count by sigma_window, `ip` "
        "| where event_count >= 10"
    )


def test_alias_field_names_are_quoted(os_ppl_backend):
    query = convert(
        os_ppl_backend,
        "  type: event_count\n"
        "  rules: [failed_logon]\n"
        "  aliases:\n"
        "    source ip:\n"
        "      failed_logon: source.ip\n"
        "  group-by: [source ip]\n"
        "  timespan: 5m\n"
        "  condition:\n"
        "    gte: 10\n",
    )
    assert "| eval `source ip` = `source.ip` |" in query
    assert "by sigma_window, `source ip` |" in query


def test_alias_with_time_filter(os_ppl_backend):
    query = os_ppl_backend.convert(
        SigmaCollection.from_yaml(
            BASE_RULES
            + "title: Correlation\nstatus: test\n"
            + "custom:\n  opensearch_ppl_min_time: -1d\n"
            + "correlation:\n"
            + "  type: event_count\n"
            + "  rules: [failed_logon]\n"
            + "  aliases:\n    ip:\n      failed_logon: IpAddress\n"
            + "  group-by: [ip]\n  timespan: 5m\n  condition:\n    gte: 10\n"
        )
    )[-1]
    assert query.startswith(
        "| search earliest=-1d source=windows-security-* | where EventID=4625 | eval `ip` = IpAddress |"
    )
