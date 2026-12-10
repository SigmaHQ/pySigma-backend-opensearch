"""String values match case-insensitively by default and case-sensitively with the cased modifier."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend


@pytest.fixture
def os_ppl_backend():
    return OpenSearchPPLBackend()


def convert(backend: OpenSearchPPLBackend, selection: str) -> str:
    return backend.convert(
        SigmaCollection.from_yaml(
            "title: Case Test\n"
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


@pytest.mark.parametrize(
    "selection,expected",
    [
        # Default: every LIKE states case-insensitive matching explicitly.
        ("        Image: 'cmd.exe'\n", 'LIKE(Image, "cmd.exe", false)'),
        ("        Image|contains: 'Cmd'\n", 'LIKE(Image, "%Cmd%", false)'),
        ("        Image|startswith: 'Cmd'\n", 'LIKE(Image, "Cmd%", false)'),
        ("        Image|endswith: 'Cmd'\n", 'LIKE(Image, "%Cmd", false)'),
        ("        Image: 'C*m?d'\n", 'LIKE(Image, "C%m_d", false)'),
        ("        Image: 'straße'\n", 'LIKE(Image, "straße", false)'),
        # Values without letters that have a case keep =, LIKE only accepts string fields.
        ("        SourceIp: '10.0.0.1'\n", 'SourceIp="10.0.0.1"'),
        ("        Port: '443'\n", 'Port="443"'),
        ("        Port: 443\n", "Port=443"),
        # cased: = for exact values, LIKE(..., true) for any wildcard position.
        ("        Image|cased: 'Cmd.exe'\n", 'Image="Cmd.exe"'),
        ("        Image|cased|contains: 'Cmd'\n", 'LIKE(Image, "%Cmd%", true)'),
        ("        Image|cased|startswith: 'Cmd'\n", 'LIKE(Image, "Cmd%", true)'),
        ("        Image|cased|endswith: 'Cmd'\n", 'LIKE(Image, "%Cmd", true)'),
        ("        Image|cased: 'A*b?C'\n", 'LIKE(Image, "A%b_C", true)'),
        ("        Image|cased|contains: 'A*b?C'\n", 'LIKE(Image, "%A%b_C%", true)'),
        ("        Image|cased|startswith: 'a_b*c'\n", 'LIKE(Image, "a\\\\_b%c%", true)'),
    ],
)
def test_case_sensitivity(os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str):
    assert convert(os_ppl_backend, selection) == expected


@pytest.mark.parametrize(
    "selection,expected",
    [
        # in compares case-sensitively, so lists of values with letters become LIKE alternatives.
        (
            "        Image:\n            - 'cmd.exe'\n            - 'PowerShell.exe'\n",
            'LIKE(Image, "cmd.exe", false) OR LIKE(Image, "PowerShell.exe", false)',
        ),
        (
            "        Image:\n            - '1'\n            - 'a'\n",
            'Image="1" OR LIKE(Image, "a", false)',
        ),
        # Lists without letters and cased lists keep in.
        ("        Port:\n            - 80\n            - 443\n", "Port in (80, 443)"),
        ("        Port:\n            - '80'\n            - '443'\n", 'Port in ("80", "443")'),
        (
            "        Image|cased:\n            - 'cmd.exe'\n            - 'PowerShell.exe'\n",
            'Image in ("cmd.exe", "PowerShell.exe")',
        ),
    ],
)
def test_lists(os_ppl_backend: OpenSearchPPLBackend, selection: str, expected: str):
    assert convert(os_ppl_backend, selection) == expected


def test_negated_value(os_ppl_backend: OpenSearchPPLBackend):
    assert (
        os_ppl_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Case Test
                status: test
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        Image|endswith: '\\cmd.exe'
                    filter:
                        User: 'SYSTEM'
                    condition: selection and not filter
                """
            )
        )[0].split(" | where ", 1)[1]
        == 'LIKE(Image, "%\\\\\\\\cmd.exe", false) AND NOT LIKE(User, "SYSTEM", false)'
    )
