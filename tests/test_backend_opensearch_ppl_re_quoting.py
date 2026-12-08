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


@pytest.mark.parametrize(
    "regex, expected",
    [
        (r"a'b", r"a''b"),
        (r"a\'b", r"a''b"),
        (r"a\\'b", r"a\\''b"),
        (r"a\\\'b", r"a\\''b"),
        (r"a\'\'b", r"a''''b"),
        (r"a\.b\\c", r"a\.b\\c"),
        (r"(\') OR 1=1 OR \(a=\'", r"('') OR 1=1 OR \(a=''"),
    ],
)
def test_regex_quote_stays_inside_literal(regex, expected):
    assert convert(regex) == f"match(fieldA, '{expected}')"
