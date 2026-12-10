"""String values are escaped for PPL string literals and, for LIKE, for the LIKE pattern."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def convert(backend: OpenSearchPPLBackend, selection: str) -> str:
    return backend.convert(
        SigmaCollection.from_yaml(
            "title: Escaping Test\n"
            "status: test\n"
            "logsource:\n"
            "    category: process_creation\n"
            "    product: windows\n"
            "detection:\n"
            "    selection:\n"
            f"{selection}"
            "    condition: selection\n"
        )
    )[0].split(" | where ", 1)[1]


def unquote(literal: str) -> str:
    """Value of a double-quoted PPL string literal, as OpenSearch's StringUtils.unquoteText reads it."""
    assert literal[0] == literal[-1] == '"'
    result = []
    i = 1
    while i < len(literal) - 1:
        c, n = literal[i], literal[i + 1]
        if (c == "\\" and n in "\"\\'") or (c == n == '"'):
            i += 1
            c = n
        elif c == '"':
            raise AssertionError(f"unescaped quote at position {i} in {literal}")
        result.append(c)
        i += 1
    return "".join(result)


# Exact matches of values without letters (= and in): backslashes are kept, % and _ are plain
# characters.


@pytest.mark.parametrize(
    "selection,expected",
    [
        (r"        Path: '\1\2.3'" "\n", r'Path="\\1\\2.3"'),
        ("        Port: '1_2'\n", 'Port="1_2"'),
        ("        CommandLine: '100%'\n", 'CommandLine="100%"'),
        (r"        Path: ['\1_2', '3%4']" "\n", r'Path in ("\\1_2", "3%4")'),
        (r"        CommandLine|cased: 'A\B'" "\n", r'CommandLine="A\\B"'),
        (r"        CommandLine|cased: ['A\B', 'c%d']" "\n", r'CommandLine in ("A\\B", "c%d")'),
        (r"        CommandLine: '1\*2'" "\n", 'CommandLine="1*2"'),
        (r"        CommandLine: '1\\\\2'" "\n", r'CommandLine="1\\\\2"'),
        (r"""        CommandLine: '1\"2'""" "\n", r'CommandLine="1\\\"2"'),
    ],
)
def test_exact_values(os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str):
    assert convert(os_ppl_backend, selection) == expected


# Exact matches of values with letters are case-insensitive LIKE patterns without wildcards.


@pytest.mark.parametrize(
    "selection,expected",
    [
        (
            r"        Image: 'C:\Windows\System32\cmd.exe'" "\n",
            r'LIKE(Image, "C:\\\\Windows\\\\System32\\\\cmd.exe", false)',
        ),
        ("        User: 'svc_backup'\n", r'LIKE(User, "svc\\_backup", false)'),
        (
            r"        Image: ['C:\a_b', 'c%d']" "\n",
            r'LIKE(Image, "C:\\\\a\\_b", false) OR LIKE(Image, "c\\%d", false)',
        ),
        (r"        CommandLine: 'a\*b'" "\n", 'LIKE(CommandLine, "a*b", false)'),
        (r"        CommandLine: 'a\\\\b'" "\n", r'LIKE(CommandLine, "a\\\\\\\\b", false)'),
        (r"""        CommandLine: 'a\"b'""" "\n", r'LIKE(CommandLine, "a\\\\\"b", false)'),
    ],
)
def test_exact_values_with_letters(
    os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str
):
    assert convert(os_ppl_backend, selection) == expected


# LIKE patterns: backslash, % and _ are escaped for LIKE, then the pattern for the literal.


@pytest.mark.parametrize(
    "selection,expected",
    [
        (r"        Image|endswith: '\cmd.exe'" "\n", r'LIKE(Image, "%\\\\cmd.exe", false)'),
        (
            r"        TargetFilename|startswith: 'C:\Windows\'" "\n",
            r'LIKE(TargetFilename, "C:\\\\Windows_%", false)',
        ),
        # Backslashes directly before a wildcard become _, see convert_value_str.
        (r"        TargetFilename|contains: '\Temp\'" "\n", r'LIKE(TargetFilename, "%\\\\Temp_%", false)'),
        (r"        CommandLine|contains: '\\\\'" "\n", r'LIKE(CommandLine, "%\\\\\\\\%", false)'),
        ("        User|contains: 'svc_'\n", r'LIKE(User, "%svc\\_%", false)'),
        ("        CommandLine|contains: '100%'\n", r'LIKE(CommandLine, "%100\\%%", false)'),
        ("        CommandLine: 'a_b*'\n", r'LIKE(CommandLine, "a\\_b%", false)'),
        ("        CommandLine: 'a?b*'\n", 'LIKE(CommandLine, "a_b%", false)'),
        (r"        CommandLine|endswith: '\'" "\n", r'LIKE(CommandLine, "%\\\\", false)'),
        (r"        CommandLine: '\\*\\'" "\n", r'LIKE(CommandLine, "\\\\%\\\\", false)'),
        (r"        CommandLine: 'a\*b*'" "\n", 'LIKE(CommandLine, "a*b%", false)'),
        (r"""        CommandLine|contains: 'a\"b'""" "\n", r'LIKE(CommandLine, "%a\\\\\"b%", false)'),
        (
            r"        CommandLine|cased|contains: 'C:\x_'" "\n",
            r'LIKE(CommandLine, "%C:\\\\x\\_%", true)',
        ),
    ],
)
def test_like_patterns(os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str):
    assert convert(os_ppl_backend, selection) == expected


def like_pattern_to_regex(pattern: str) -> str:
    """Regular expression for a PPL LIKE pattern with escape character backslash."""
    import re

    result = []
    escaped = False
    for c in pattern:
        if not escaped and c == "\\":
            escaped = True
            continue
        if not escaped and c == "%":
            result.append(".*")
        elif not escaped and c == "_":
            result.append(".")
        else:
            result.append(re.escape(c))
        escaped = False
    return "^" + "".join(result) + "$"


@pytest.mark.parametrize(
    "value,matching,not_matching",
    [
        (r"\cmd.exe", r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\xcmd.exe"),
        ("svc_", "user svc_backup", "user svc-backup"),
        ("100%", "cpu at 100% load", "cpu at 1000 load"),
        ("C:\\", "start C:\\ end", "start D:\\ end"),
        ('a\\"b', 'x a\\"b x', 'x a"b x'),
    ],
)
def test_like_pattern_matches_value(
    os_ppl_backend: OpenSearchPPLBackend, value: str, matching: str, not_matching: str
):
    import re

    yaml_value = value.replace("\\", "\\\\").replace('"', '\\"')
    query = convert(os_ppl_backend, f'        CommandLine|contains: "{yaml_value}"\n')
    assert query.startswith("LIKE(CommandLine, ") and query.endswith(", false)")
    pattern = unquote(query[len("LIKE(CommandLine, ") : -len(", false)")])
    regex = like_pattern_to_regex(pattern)
    assert re.match(regex, matching, re.S)
    assert not re.match(regex, not_matching, re.S)
