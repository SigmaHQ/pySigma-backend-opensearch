import pytest
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError


@pytest.fixture
def os_lucene_backend():
    return OpensearchLuceneBackend()


def test_os_lucene_and_expression(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """)
    ) == ['fieldA:valueA AND fieldB:valueB']


def test_os_lucene_or_expression(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """)
    ) == ['fieldA:valueA OR fieldB:valueB']


def test_os_lucene_and_or_expression(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """)
    ) == ['(fieldA:(valueA1 OR valueA2)) AND (fieldB:(valueB1 OR valueB2))']


def test_os_lucene_or_and_expression(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """)
    ) == ['(fieldA:valueA1 AND fieldB:valueB1) OR (fieldA:valueA2 AND fieldB:valueB2)']


def test_os_lucene_in_expression(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC*
                condition: sel
        """)
    ) == ['fieldA:(valueA OR valueB OR valueC*)']


def test_os_lucene_regex_query(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """)
    ) == ['fieldA:/.*(foo.*bar).*/ AND fieldB:foo']


def test_os_lucene_cidr_query(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """)
    ) == ['field:192.168.0.0\\/16']


def test_os_lucene_field_name_with_whitespace(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field name: value
                condition: sel
        """)
    ) == ['field\\ name:value']


def test_os_lucene_listmapmix_all(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    - fieldA: valueA
                    - fieldB: valueB
                sel2:
                    fieldC: valueC
                condition: all of sel*
        """)
    ) == ['(fieldA:valueA OR fieldB:valueB) AND fieldC:valueC']


def test_os_monitor_and_expression(os_lucene_backend: OpensearchLuceneBackend):
    rule = SigmaCollection.from_yaml("""
        title: Test
        status: test
        tags:
            - ns.tag1
            - ns.tag2
        references:
            - https://reference.org
        level: high
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: valueA
                fieldB: valueB
            condition: sel
    """)
    result = {
        "type": "monitor",
        "name": "SIGMA - {}".format(rule.rules[0].title),
        "description": rule.rules[0].description,
        "enabled": True,
        "schedule": {
            "period": {
                "interval": 5,
                "unit": "MINUTES"
            }
        },
        "inputs": [
            {
                "search": {
                    "indices": ["beats-*"],
                    "query": {
                        "size": 1,
                        "query": {
                            "bool": {
                                "must": [
                                    {
                                        "query_string": {
                                            "query": "fieldA:valueA AND fieldB:valueB",
                                            "analyze_wildcard": True
                                        }
                                    }
                                ],
                                "filter": [
                                    {
                                        "range": {
                                            "@timestamp": {
                                                "gte": "{{period_end}}||-5m",
                                                "lte": "{{period_end}}",
                                                "format": "epoch_millis"
                                            }
                                        }
                                    }
                                ]
                            }
                        }
                    }
                }
            }
        ],
        "tags": ["{}-{}".format(n.namespace, n.name) for n in rule.rules[0].tags],
        "triggers": [
            {
                "name": "generated-trigger",
                "severity": 2,
                "condition": {
                    "script": {
                        "source": "ctx.results[0].hits.total.value > 0",
                        "lang": "painless"
                    }
                },
                "actions": []
            }
        ],
        "sigma_meta_data": {
            "rule_id": str(rule.rules[0].id),
            "threat": []
        },
        "references": rule.rules[0].references
    }
    assert os_lucene_backend.convert(
        rule, output_format='monitor_rule'
    ) == [result]


def test_os_monitor_without_level(os_lucene_backend: OpensearchLuceneBackend):
    assert os_lucene_backend.convert(SigmaCollection.from_yaml("""
        title: Test
        status: test
        tags:
            - ns.tag1
            - ns.tag2
        references:
            - https://reference.org
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: valueA
                fieldB: valueB
            condition: sel
    """), "monitor_rule")[0]["triggers"][0]["severity"] == 1


def test_os_ndjson_alias(os_lucene_backend: OpensearchLuceneBackend):
    rule = SigmaCollection.from_yaml("""
        title: Test
        status: test
        tags:
            - ns.tag1
            - ns.tag2
        references:
            - https://reference.org
        level: high
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: valueA
                fieldB: valueB
            condition: sel
    """)
    assert os_lucene_backend.convert(
        rule, "dashboards_ndjson") == os_lucene_backend.convert(rule, "dashboards_ndjson")


MONITOR_RULE = """
    title: Test
    status: test
    logsource:
        category: test_category
        product: test_product
    detection:
        sel:
            fieldA: valueA
        condition: sel
"""


@pytest.mark.parametrize(
    "interval,unit,expected",
    [
        (5, "MINUTES", "{{period_end}}||-5m"),
        (2, "HOURS", "{{period_end}}||-2h"),
        (1, "DAYS", "{{period_end}}||-1d"),
    ],
)
def test_os_monitor_time_range(interval, unit, expected):
    backend = OpensearchLuceneBackend(monitor_interval=interval, monitor_interval_unit=unit)
    monitor = backend.convert(SigmaCollection.from_yaml(MONITOR_RULE), "monitor_rule")[0]
    assert monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"] == [
        {
            "range": {
                "@timestamp": {
                    "gte": expected,
                    "lte": "{{period_end}}",
                    "format": "epoch_millis",
                }
            }
        }
    ]


def test_os_monitor_time_field():
    backend = OpensearchLuceneBackend(monitor_time_field="event.created")
    monitor = backend.convert(SigmaCollection.from_yaml(MONITOR_RULE), "monitor_rule")[0]
    assert list(monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][0]["range"]) == [
        "event.created"
    ]


def test_os_monitor_unsupported_interval_unit():
    backend = OpensearchLuceneBackend(monitor_interval_unit="WEEKS")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="WEEKS"):
        backend.convert(SigmaCollection.from_yaml(MONITOR_RULE), "monitor_rule")
