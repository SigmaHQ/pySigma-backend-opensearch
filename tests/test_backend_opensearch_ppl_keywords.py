"""Keywords are searched in all fields with query_string, because a bare string literal is not a
valid boolean expression in a PPL where command."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def convert(backend: OpenSearchPPLBackend, keywords: str, condition: str = "keywords") -> list:
    return backend.convert(
        SigmaCollection.from_yaml(
            "title: Keyword Test\n"
            "status: test\n"
            "logsource:\n"
            "    category: process_creation\n"
            "    product: windows\n"
            "detection:\n"
            "    selection:\n"
            "        Image: test.exe\n"
            "    keywords:\n"
            f"{keywords}"
            f"    condition: {condition}\n"
        )
    )


PREFIX = "source=windows-process_creation-* | where "


@pytest.mark.parametrize(
    "keyword,expected",
    [
        ("        - evil\n", "query_string(['*'], '*evil*')"),
        ("        - 'ev*il'\n", "query_string(['*'], '*ev*il*')"),
        ("        - 'ev?il'\n", "query_string(['*'], '*ev?il*')"),
        ("        - 'evil thing'\n", "query_string(['*'], '*evil\\\\ thing*')"),
        ("        - \"it's\"\n", "query_string(['*'], '*it''s*')"),
        ("        - 'C:\\Windows\\'\n", "query_string(['*'], '*C\\\\:\\\\\\\\Windows\\\\\\\\*')"),
        ("        - 'a\\*b'\n", "query_string(['*'], '*a\\\\*b*')"),
        (
            "        - 'x+y-z=(a)[b]{c}<d>^\"~?:/!&|'\n",
            "query_string(['*'], '*x\\\\+y\\\\-z\\\\=\\\\(a\\\\)\\\\[b\\\\]\\\\{c\\\\}\\\\<d\\\\>"
            "\\\\^\\\\\"\\\\~?\\\\:\\\\/\\\\!\\\\&\\\\|*')",
        ),
        ("        - 4624\n", "query_string(['*'], '4624')"),
    ],
)
def test_keyword(os_ppl_backend, keyword, expected):
    assert convert(os_ppl_backend, keyword) == [PREFIX + expected]


def test_keyword_list(os_ppl_backend):
    assert convert(os_ppl_backend, "        - evil\n        - bad\n") == [
        PREFIX + "query_string(['*'], '*evil*') OR query_string(['*'], '*bad*')"
    ]


def test_keyword_with_selection(os_ppl_backend):
    assert convert(
        os_ppl_backend, "        - evil\n        - bad\n", "selection and not keywords"
    ) == [
        PREFIX
        + 'Image="test.exe" AND NOT (query_string([\'*\'], \'*evil*\') '
        + "OR query_string(['*'], '*bad*'))"
    ]


def test_keyword_regex_not_supported(os_ppl_backend):
    with pytest.raises(NotImplementedError):
        convert(os_ppl_backend, "        '|re': 'ev.l'\n")
