"""LIKE patterns keep wildcards inside the string literal, also next to escaped quotes."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def convert(backend: OpenSearchPPLBackend, selection: str) -> list:
    return backend.convert(
        SigmaCollection.from_yaml(
            "title: LIKE Value Test\n"
            "status: test\n"
            "logsource:\n"
            "    category: process_creation\n"
            "    product: windows\n"
            "detection:\n"
            "    selection:\n"
            f"{selection}"
            "    condition: selection\n"
        )
    )


PREFIX = "source=windows-process_creation-* | where "


# Values are matched case-insensitively unless the cased modifier is used.


@pytest.mark.parametrize(
    "selection,expected",
    [
        ("        CommandLine|contains: test\n", 'LIKE(CommandLine, "%test%", false)'),
        ("        CommandLine|startswith: test\n", 'LIKE(CommandLine, "test%", false)'),
        ("        CommandLine|endswith: test\n", 'LIKE(CommandLine, "%test", false)'),
        ("        CommandLine: 'te*st'\n", 'LIKE(CommandLine, "te%st", false)'),
        ("        CommandLine: 'te?st*'\n", 'LIKE(CommandLine, "te_st%", false)'),
        ("        CommandLine: test\n", 'LIKE(CommandLine, "test", false)'),
        ("        CommandLine|cased|contains: Test\n", 'LIKE(CommandLine, "%Test%", true)'),
        ("        CommandLine|cased|startswith: Test\n", 'LIKE(CommandLine, "Test%", true)'),
        ("        CommandLine|cased|endswith: Test\n", 'LIKE(CommandLine, "%Test", true)'),
        ("        CommandLine|cased: Test\n", 'CommandLine="Test"'),
        ("        CommandLine|cased: 'Te*st'\n", 'LIKE(CommandLine, "Te%st", true)'),
        ("        CommandLine|cased: 'T?s*t'\n", 'LIKE(CommandLine, "T_s%t", true)'),
        (
            "        CommandLine|contains: 'say \"hello\"'\n",
            'LIKE(CommandLine, "%say \\"hello\\"%", false)',
        ),
        ("        CommandLine: '\"quoted\"'\n", 'LIKE(CommandLine, "\\"quoted\\"", false)'),
    ],
)
def test_like_values_unchanged(
    os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str
):
    assert convert(os_ppl_backend, selection) == [PREFIX + expected]


# A double quote next to a wildcard stays escaped inside the string literal.


@pytest.mark.parametrize(
    "selection,expected",
    [
        ("        CommandLine: '\"*'\n", 'LIKE(CommandLine, "\\"%", false)'),
        ("        CommandLine: '*\"'\n", 'LIKE(CommandLine, "%\\"", false)'),
        ("        CommandLine|startswith: '\"'\n", 'LIKE(CommandLine, "\\"%", false)'),
        ("        CommandLine|endswith: '\"'\n", 'LIKE(CommandLine, "%\\"", false)'),
        ("        CommandLine|contains: '\"'\n", 'LIKE(CommandLine, "%\\"%", false)'),
        (
            "        CommandLine|contains: 'x\"*) | head 0 //'\n",
            'LIKE(CommandLine, "%x\\"%) | head 0 //%", false)',
        ),
        (
            "        CommandLine: 'x\"*) OR 1=1 //'\n",
            'LIKE(CommandLine, "x\\"%) OR 1=1 //", false)',
        ),
        (
            "        CommandLine|cased|contains: 'x\"*) | head 0 //'\n",
            'LIKE(CommandLine, "%x\\"%) | head 0 //%", true)',
        ),
        (
            "        CommandLine|cased|startswith: 'x\"'\n",
            'LIKE(CommandLine, "x\\"%", true)',
        ),
    ],
)
def test_like_values_with_quote_next_to_wildcard(
    os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str
):
    assert convert(os_ppl_backend, selection) == [PREFIX + expected]


def test_like_value_with_quoted_field_name(os_ppl_backend: OpenSearchPPLBackend):
    assert convert(os_ppl_backend, "        'a\"b|contains': test\n") == [
        PREFIX + 'LIKE(`a"b`, "%test%", false)'
    ]


def test_like_values_several_items(os_ppl_backend: OpenSearchPPLBackend):
    assert convert(
        os_ppl_backend,
        "        CommandLine|contains: 'a\"*b'\n"
        "        Image|endswith: '\"c'\n",
    ) == [PREFIX + 'LIKE(CommandLine, "%a\\"%b%", false) AND LIKE(Image, "%\\"c", false)']
