"""The PPL backend offers only output formats that it implements."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaBackendError

from sigma.backends.opensearch.opensearch_ppl import OpenSearchPPLBackend

RULE = """
title: Test
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: test.exe
  condition: selection
"""


def test_formats_are_implemented():
    for output_format in OpenSearchPPLBackend.formats:
        assert hasattr(OpenSearchPPLBackend, f"finalize_query_{output_format}")
        assert hasattr(OpenSearchPPLBackend, f"finalize_output_{output_format}")


def test_kibana_format_is_not_offered():
    with pytest.raises(SigmaBackendError, match="Unknown output format 'kibana'"):
        OpenSearchPPLBackend().convert(SigmaCollection.from_yaml(RULE), output_format="kibana")
