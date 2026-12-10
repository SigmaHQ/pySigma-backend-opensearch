"""Index patterns taken from a rule are validated before they are written into source=."""

import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def rule_with_logsource(logsource: str, custom: str = "") -> SigmaCollection:
    return SigmaCollection.from_yaml(
        "title: Index Pattern Test\n"
        "status: test\n"
        f"logsource:\n{logsource}"
        f"{custom}"
        "detection:\n"
        "    selection:\n"
        "        CommandLine: test\n"
        "    condition: selection\n"
    )


def rule_with_index(index: str) -> SigmaCollection:
    return rule_with_logsource(
        "    category: process_creation\n    product: windows\n",
        f"custom:\n    opensearch_ppl_index: '{index}'\n",
    )


# Valid index patterns keep their current output.


@pytest.mark.parametrize(
    "index",
    [
        "my-custom-index-*",
        "logs-windows.sysmon_operational-*",
        "logs-a-*,logs-b-*",
        "remote_cluster:logs-*",
        "*",
    ],
)
def test_custom_index_valid(os_ppl_backend: OpenSearchPPLBackend, index: str):
    assert os_ppl_backend.convert(rule_with_index(index)) == [
        f'source={index} | where LIKE(CommandLine, "test", false)'
    ]


def test_logsource_index_valid(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(
        rule_with_logsource(
            "    category: ps_classic_start\n"
            "    product: windows\n"
            "    service: powershell-classic\n"
        )
    ) == [
        "source=windows-ps_classic_start-powershell-classic-* | where LIKE(CommandLine, \"test\", false)"
    ]


def test_logsource_with_dot_valid(os_ppl_backend: OpenSearchPPLBackend):
    assert os_ppl_backend.convert(rule_with_logsource("    product: m365.audit\n")) == [
        'source=m365.audit-* | where LIKE(CommandLine, "test", false)'
    ]


def test_backend_option_custom_logsource_is_not_restricted():
    backend = OpenSearchPPLBackend(custom_logsource="logs-*")
    assert backend.convert(
        rule_with_logsource("    category: process_creation\n    product: windows\n")
    ) == ['source=logs-* | where LIKE(CommandLine, "test", false)']


# Index patterns from the rule that would change the query are rejected.


@pytest.mark.parametrize(
    "index",
    [
        "windows-* | head 0",
        "windows-*] [search source=other-*",
        "windows-* earliest=-1y",
        'windows-"x"',
        "windows-`x`",
        "",
    ],
)
def test_custom_index_invalid(os_ppl_backend: OpenSearchPPLBackend, index: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="index"):
        os_ppl_backend.convert(
            rule_with_logsource(
                "    product: windows\n",
                f"custom:\n    opensearch_ppl_index: {json.dumps(index)}\n",
            )
        )


def test_custom_index_not_a_string(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="index"):
        os_ppl_backend.convert(
            rule_with_logsource(
                "    product: windows\n",
                "custom:\n    opensearch_ppl_index:\n        - a-*\n        - b-*\n",
            )
        )


@pytest.mark.parametrize(
    "logsource",
    [
        "    product: windows\n    service: 'x | head 0 | eval a=b'\n",
        "    product: 'windows | head 0 | eval a'\n",
        "    category: 'a,other'\n",
        "    category: 'a*'\n",
        "    category: 'remote:a'\n",
        "    service: 'a b'\n",
    ],
)
def test_logsource_index_invalid(os_ppl_backend: OpenSearchPPLBackend, logsource: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="index"):
        os_ppl_backend.convert(rule_with_logsource(logsource))


def test_correlation_with_invalid_custom_index_is_rejected(os_ppl_backend: OpenSearchPPLBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="index"):
        os_ppl_backend.convert(
            SigmaCollection.from_yaml(
                "title: a\n"
                "name: a\n"
                "status: test\n"
                "logsource:\n"
                "    product: windows\n"
                "custom:\n"
                "    opensearch_ppl_index: 'windows-*] [search source=other-*'\n"
                "detection:\n"
                "    selection:\n"
                "        Image: x\n"
                "    condition: selection\n"
                "---\n"
                "title: b\n"
                "name: b\n"
                "status: test\n"
                "logsource:\n"
                "    product: windows\n"
                "detection:\n"
                "    selection:\n"
                "        Image: y\n"
                "    condition: selection\n"
                "---\n"
                "title: corr\n"
                "status: test\n"
                "correlation:\n"
                "    type: temporal\n"
                "    rules:\n"
                "        - a\n"
                "        - b\n"
                "    group-by:\n"
                "        - User\n"
                "    timespan: 5m\n"
            )
        )
