"""Field names in generated PPL queries are always quoted consistently."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def detection_rule(selection: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        "title: Field Name Test\n"
        "status: test\n"
        "logsource:\n"
        "    category: process_creation\n"
        "    product: windows\n"
        "detection:\n"
        "    selection:\n"
        f"{selection}"
        "    condition: selection\n"
    )


def correlation_rule(correlation: str) -> SigmaCollection:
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
        "correlation:\n"
        "    rules:\n"
        "        - base_rule\n"
        "    timespan: 5m\n"
        f"{correlation}"
    )


# Field names that need quoting keep getting backticks, as before.


def test_field_name_with_dash_is_quoted(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(detection_rule("        c-uri: test\n")) == [
        'source=windows-process_creation-* | where `c-uri`="test"'
    ]


def test_field_name_with_dot_is_quoted(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(detection_rule("        process.name: test\n")) == [
        'source=windows-process_creation-* | where `process.name`="test"'
    ]


def test_plain_field_names_are_unchanged(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        detection_rule("        Image: test.exe\n        User|fieldref: TargetUser\n")
    ) == ['source=windows-process_creation-* | where Image="test.exe" AND User=TargetUser']


# Field names containing the identifier quote or the escape character are rejected.


@pytest.mark.parametrize(
    "field",
    [
        "a`b",
        "User` = 'x' OR 1=1 OR `b",
        "a\\\\",
        "a\\\\b",
    ],
)
def test_field_name_with_backtick_or_backslash_is_rejected(
    os_ppl_backend: OpenSearchPPLBackend, field: str
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(detection_rule(f'        "{field}": test\n'))


def test_field_name_with_backtick_contains_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(detection_rule('        "a`b|contains": test\n'))


def test_field_name_with_backtick_null_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(detection_rule('        "a`b": null\n'))


def test_fieldref_value_with_backtick_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(detection_rule('        "User|fieldref": "a`b"\n'))


# CIDR conditions quote the field name like every other condition.


def test_cidr_plain_field_is_unchanged(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        detection_rule("        DestinationIp|cidr: 192.168.1.0/24\n")
    ) == [
        'source=windows-process_creation-* | where cidrmatch(DestinationIp, "192.168.1.0/24")'
    ]


def test_cidr_field_is_quoted(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        detection_rule("        destination.ip|cidr: 192.168.1.0/24\n")
    ) == [
        'source=windows-process_creation-* | where cidrmatch(`destination.ip`, "192.168.1.0/24")'
    ]


def test_cidr_field_with_syntax_is_quoted(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        detection_rule("        'a, \"10.0.0.0/8\") OR Image = ''x''|cidr': 10.0.0.0/8\n")
    ) == [
        "source=windows-process_creation-* | where "
        "cidrmatch(`a, \"10.0.0.0/8\") OR Image = 'x'`, \"10.0.0.0/8\")"
    ]


def test_cidr_field_with_backtick_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(detection_rule("        'a`b|cidr': 10.0.0.0/8\n"))


# Correlation group-by and value_count fields are quoted like detection fields.


def test_correlation_groupby_plain_fields_are_unchanged(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        correlation_rule(
            "    type: event_count\n"
            "    group-by:\n"
            "        - User\n"
            "        - Computer\n"
            "    condition:\n"
            "        gte: 10\n"
        )
    ) == [
        '| search source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats count() as event_count by sigma_window, User, Computer | where event_count >= 10"
    ]


def test_correlation_groupby_field_is_quoted(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        correlation_rule(
            "    type: event_count\n"
            "    group-by:\n"
            "        - User | head 0 | eval x=1\n"
            "    condition:\n"
            "        gte: 10\n"
        )
    ) == [
        '| search source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats count() as event_count by sigma_window, `User | head 0 | eval x=1` "
        "| where event_count >= 10"
    ]


def test_correlation_groupby_field_with_backtick_is_rejected(
    os_ppl_backend: OpenSearchPPLBackend,
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(
            correlation_rule(
                "    type: event_count\n"
                "    group-by:\n"
                "        - a`b\n"
                "    condition:\n"
                "        gte: 10\n"
            )
        )


def test_value_count_plain_field_is_unchanged(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        correlation_rule(
            "    type: value_count\n"
            "    group-by:\n"
            "        - User\n"
            "    condition:\n"
            "        field: TargetUserName\n"
            "        gte: 3\n"
        )
    ) == [
        '| search source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) | stats dc(TargetUserName) as value_count by sigma_window, User | where value_count >= 3"
    ]


def test_value_count_field_is_quoted(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        correlation_rule(
            "    type: value_count\n"
            "    group-by:\n"
            "        - User\n"
            "    condition:\n"
            "        field: x) as value_count by User | head 0 | stats dc(y\n"
            "        gte: 1\n"
        )
    ) == [
        '| search source=windows-process_creation-* | where Image="test.exe" '
        "| eval sigma_window = from_unixtime(floor(unix_timestamp(`@timestamp`) / 300) * 300) "
        "| stats dc(`x) as value_count by User | head 0 | stats dc(y`) as value_count "
        "by sigma_window, User | where value_count >= 1"
    ]


def test_value_count_field_with_backtick_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(
            correlation_rule(
                "    type: value_count\n"
                "    group-by:\n"
                "        - User\n"
                "    condition:\n"
                "        field: a`b\n"
                "        gte: 1\n"
            )
        )


def test_value_count_field_list_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="single field name"):
        os_ppl_backend.convert(
            correlation_rule(
                "    type: value_count\n"
                "    group-by:\n"
                "        - User\n"
                "    condition:\n"
                "        field:\n"
                "            - a\n"
                "            - b\n"
                "        gte: 1\n"
            )
        )


def test_correlation_referenced_rule_field_with_backtick_is_rejected(
    os_ppl_backend: OpenSearchPPLBackend,
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="field name"):
        os_ppl_backend.convert(
            SigmaCollection.from_yaml(
                "title: Base Rule\n"
                "name: base_rule\n"
                "status: test\n"
                "logsource:\n"
                "    category: process_creation\n"
                "    product: windows\n"
                "detection:\n"
                "    selection:\n"
                "        'a`b': test.exe\n"
                "    condition: selection\n"
                "---\n"
                "title: Correlation Rule\n"
                "status: test\n"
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
        )


# CIDR values are written as plain network literals.


def test_cidr_ipv6_value_is_unchanged(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(detection_rule("        DestinationIp|cidr: 'fe80::/64'\n")) == [
        'source=windows-process_creation-* | where cidrmatch(DestinationIp, "fe80::/64")'
    ]


@pytest.mark.parametrize(
    "value",
    [
        "fe80::%eth0/64",
        'fe80::%a") OR 1=1 OR ("/64',
    ],
)
def test_cidr_ipv6_zone_id_is_rejected(os_ppl_backend: OpenSearchPPLBackend, value: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="zone"):
        os_ppl_backend.convert(detection_rule(f"        DestinationIp|cidr: '{value}'\n"))
