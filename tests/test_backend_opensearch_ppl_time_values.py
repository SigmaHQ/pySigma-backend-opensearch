"""Time range values are validated before they are written into the PPL search command."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def rule_with_custom(custom: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        "title: Time Value Test\n"
        "status: test\n"
        "logsource:\n"
        "    category: process_creation\n"
        "    product: windows\n"
        f"custom:\n{custom}"
        "detection:\n"
        "    selection:\n"
        "        CommandLine: test\n"
        "    condition: selection\n"
    )


def correlation_with_custom(custom: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        "title: Base Rule\n"
        "name: base_rule\n"
        "status: test\n"
        "logsource:\n"
        "    category: process_creation\n"
        "    product: windows\n"
        "detection:\n"
        "    selection:\n"
        "        Image: test.exe\n"
        "    condition: selection\n"
        "---\n"
        "title: Correlation Rule\n"
        "status: test\n"
        f"custom:\n{custom}"
        "correlation:\n"
        "    type: event_count\n"
        "    rules:\n"
        "        - base_rule\n"
        "    group-by:\n"
        "        - User\n"
        "    timespan: 5m\n"
        "    condition:\n"
        "        gte: 10\n"
    )


SUFFIX = ' source=windows-process_creation-* | where CommandLine="test"'


# Supported time values keep their current output.


@pytest.mark.parametrize(
    "value,expected",
    [
        ("now", "now"),
        ("NOW", "now"),
        ("-30d", "-30d"),
        ("+1h", "+1h"),
        ("-1month@month", "'-1month@month'"),
        ("+1d@d", "'+1d@d'"),
        ("@d", "'@d'"),
        ("-1d@d+8h", "'-1d@d+8h'"),
        ("2026-02-01 00:00:00", "'2026-02-01 00:00:00'"),
        ("2024-01-01T00:00:00", "'2024-01-01 00:00:00'"),
        ("2024-01-01T00:00:00.123", "'2024-01-01 00:00:00.123'"),
        ("2024-01-01", "'2024-01-01 00:00:00'"),
        ("2024-01-01T12:30", "'2024-01-01 12:30:00'"),
        ("2024-01-01T00:00:00Z", "'2024-01-01 00:00:00'"),
        ("2024-01-01T00:00:00+01:00", "'2023-12-31 23:00:00'"),
        ("2024-01-01T00:00:00.5-0230", "'2024-01-01 02:30:00.5'"),
    ],
)
def test_time_value_valid(os_ppl_backend: OpenSearchPPLBackend, value: str, expected: str):
    assert os_ppl_backend.convert(
        rule_with_custom(f"    opensearch_ppl_min_time: '{value}'\n")
    ) == [f"search earliest={expected}{SUFFIX}"]


def test_backend_option_time_values_valid():
    backend = OpenSearchPPLBackend(min_time="2024-01-01T00:00:00", max_time="now")
    assert backend.convert(rule_with_custom("    other: x\n")) == [
        f"search earliest='2024-01-01 00:00:00' latest=now{SUFFIX}"
    ]


# Time values that would change the query are rejected.


@pytest.mark.parametrize(
    "attribute",
    ["opensearch_ppl_min_time", "opensearch_ppl_max_time"],
)
@pytest.mark.parametrize(
    "value",
    [
        "-30d source=windows-* | head 0 | eval x=1,",
        "-30d|head 0",
        "2026-01-01' source=other-* | head 0 | eval x='",
        "-1d@d' OR '1",
        "2024-01-01 00:00:00 | head 0",
        "2024-13-01",
        "2024-02-30 00:00:00",
        "2024-01-01T25:00:00",
        "now ",
    ],
)
def test_time_value_invalid(os_ppl_backend: OpenSearchPPLBackend, attribute: str, value: str):
    yaml_value = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="time"):
        os_ppl_backend.convert(rule_with_custom(f'    {attribute}: "{yaml_value}"\n'))


def test_time_value_not_a_string(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="time"):
        os_ppl_backend.convert(rule_with_custom("    opensearch_ppl_min_time:\n        - -1d\n"))


def test_correlation_time_value_valid(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        correlation_with_custom("    opensearch_ppl_min_time: '-1d'\n")
    ) == [
        '| search earliest=-1d source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats count() as event_count by sigma_window, User | where event_count >= 10"
    ]


def test_correlation_time_value_invalid(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="time"):
        os_ppl_backend.convert(
            correlation_with_custom(
                "    opensearch_ppl_min_time: '-1d source=windows-* | head 0 | eval x=1,'\n"
            )
        )


def test_backend_option_time_value_invalid():
    backend = OpenSearchPPLBackend(min_time="-1d | head 0")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="time"):
        backend.convert(rule_with_custom("    other: x\n"))
