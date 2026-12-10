import pytest

from sigma.backends.opensearch import OpenSearchPPLBackend
from sigma.collection import SigmaCollection


def convert(regex: str) -> str:
    yaml_value = regex.replace("'", "''")
    rule = SigmaCollection.from_yaml(
        f"""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA|re: '{yaml_value}'
            condition: sel
        """
    )
    return OpenSearchPPLBackend().convert(rule)[0].split(" | where ", 1)[1]


def unquote(literal: str) -> str:
    """Value of a single-quoted PPL string literal, as OpenSearch's StringUtils.unquoteText reads it."""
    assert literal[0] == literal[-1] == "'"
    result = []
    i = 1
    while i < len(literal) - 1:
        c, n = literal[i], literal[i + 1]
        if (c == "\\" and n in "\"\\'") or (c == n == "'"):
            i += 1
            c = n
        elif c == "'":
            raise AssertionError(f"unescaped quote at position {i} in {literal}")
        result.append(c)
        i += 1
    return "".join(result)


@pytest.mark.parametrize(
    "regex, expected",
    [
        (r"a'b", r"a''b"),
        (r"a\'b", r"a\\''b"),
        (r"a\\'b", r"a\\\\''b"),
        (r"a\\\'b", r"a\\\\\\''b"),
        (r"a\'\'b", r"a\\''\\''b"),
        (r"a\.b\\c", r"a\\.b\\\\c"),
        (r"\d+\s\w", r"\\d+\\s\\w"),
        (r"(\') OR 1=1 OR \(a=\'", r"(\\'') OR 1=1 OR \\(a=\\''"),
        (r"a\\", r"a\\\\"),
    ],
)
def test_regex_quote_stays_inside_literal(regex, expected):
    assert convert(regex) == f"regexp_match(fieldA, '{expected}')"


@pytest.mark.parametrize(
    "regex",
    [r"a'b", r"a\'b", r"C:\\Windows\\.*\.exe", r"\d{1,3}\.\d{1,3}", r"a\\", r"x\\'y"],
)
def test_regex_literal_keeps_value(regex):
    literal = convert(regex)[len("regexp_match(fieldA, ") : -1]
    assert unquote(literal) == regex
