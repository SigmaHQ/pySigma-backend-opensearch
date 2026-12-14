"""
OpenSearch PPL backend for Sigma rules.

This backend converts Sigma detection rules (both regular and correlation rules)
into PPL (Piped Processing Language) queries for OpenSearch.

Supports:
- Regular Sigma detection rules
- Correlation rules (event_count, value_count, temporal, temporal_ordered)
- All standard Sigma modifiers and features
"""
from typing import ClassVar, Optional, Pattern, Dict, Union, Any, List
import re
from datetime import datetime, timezone
from enum import Enum

from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.correlations import (
    SigmaCorrelationRule,
    SigmaRuleReference,
    SigmaCorrelationTypeLiteral,
    SigmaCorrelationType,
)
from sigma.exceptions import SigmaConversionError, SigmaFeatureNotSupportedByBackendError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import SigmaCompareExpression, SigmaRegularExpression, SpecialChars
from sigma.conditions import (
    ConditionItem,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)


# ============================================================================
# Custom Attributes
# ============================================================================

class OpenSearchPPLCustomAttributes(Enum):
    """
    Custom attributes that can be set in Sigma rules to configure OpenSearch PPL backend behavior.
    
    These can be used in a Sigma rule YAML like:
    
    custom:
      opensearch_ppl_index: "my-custom-index-*"
      opensearch_ppl_time_field: "event_timestamp"
      opensearch_ppl_min_time: "-7d"
      opensearch_ppl_max_time: "now"
    """
    INDEX = "opensearch_ppl_index"
    TIME_FIELD = "opensearch_ppl_time_field"
    MIN_TIME = "opensearch_ppl_min_time"
    MAX_TIME = "opensearch_ppl_max_time"


class OpenSearchPPLBackend(TextQueryBackend):
    """
    OpenSearch PPL backend for both regular and correlation Sigma rules.
    
    This backend leverages pySigma's built-in conversion infrastructure,
    requiring only configuration through class variables and minimal
    method overrides for PPL-specific behavior.
    
    Features:
    - Converts regular Sigma detection rules to PPL queries
    - Supports correlation rules with multiple correlation types
    - Handles all standard Sigma modifiers (contains, startswith, etc.)
    - Supports CIDR notation, regex, field references, and more
    """
    
    # Backend metadata
    name: ClassVar[str] = "OpenSearch PPL Backend"
    formats: ClassVar[Dict[str, str]] = {
        "default": "Plain PPL queries",
    }
    requires_pipeline: ClassVar[bool] = False

    # Index patterns taken from a rule (custom attribute or logsource) must match these
    # patterns before they are placed into the source= command.
    # Custom index attribute: index names, wildcards, comma-separated lists, cluster prefixes
    index_pattern_re: ClassVar[Pattern] = re.compile(r"^[a-zA-Z0-9_.*,:-]+$")
    # Logsource product, category and service: plain name parts only
    logsource_index_part_re: ClassVar[Pattern] = re.compile(r"^[a-zA-Z0-9_.-]+$")

    # Accepted time range values for the earliest/latest time modifiers:
    # "now" and relative times with optional snapping ("-7d", "-1month@month", "-1d@d+8h")...
    time_relative_re: ClassVar[Pattern] = re.compile(r"^[a-zA-Z0-9@+-]+$")
    # ...and absolute timestamps ("2024-01-01", "2024-01-01 00:00:00", "2024-01-01T00:00:00")
    time_absolute_re: ClassVar[Pattern] = re.compile(
        r"^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$"
    )
    
    # Operator precedence (NOT > AND > OR)
    precedence: ClassVar[tuple] = (ConditionNOT, ConditionAND, ConditionOR)
    group_expression: ClassVar[str] = "({expr})"
    
    # Boolean operators for PPL
    token_separator: str = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="
    
    # Field quoting - PPL allows unquoted alphanumeric field names
    field_quote: ClassVar[str] = "`"  # Backticks for fields with special chars
    field_quote_pattern: ClassVar[Pattern] = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
    field_quote_pattern_negation: ClassVar[bool] = True  # Quote if pattern does NOT match
    # Keywords of the PPL lexer (OpenSearchPPLLexer.g4 of OpenSearch 3.4), compared in lower case.
    # Some of them (e.g. "and", "by", "end", "int", "start", "true") are not accepted as field
    # names or are read as literals, so field names that are keywords are always quoted.
    ppl_keywords: ClassVar[frozenset] = frozenset({
        "a", "abs", "acos", "ad", "add", "adddate", "addtime", "aggregation", "aligntime",
        "allnum", "allow_leading_wildcard", "analyze_wildcard", "analyzer", "and", "anomaly_rate",
        "anomaly_score_threshold", "anti", "append", "appendcol", "appendpipe", "array",
        "array_length", "as", "asc", "ascii", "asin", "atan", "atan2", "auto", "avg", "between",
        "bin", "bins", "boolean", "boost", "brain", "bucket_nullable", "buffer_limit", "by", "c",
        "case", "cast", "category_field", "cbrt", "ceil", "ceiling", "centroids", "chart",
        "cidrmatch", "coalesce", "concat", "concat_ws", "consecutive", "conv", "convert_tz",
        "cos", "cosh", "cost", "cot", "count", "countfield", "crc32", "cross", "cume_dist",
        "curdate", "current", "current_date", "current_time", "current_timestamp", "curtime",
        "cutoff_frequency", "d", "datasources", "date", "date_add", "date_format", "date_sub",
        "datediff", "datetime", "day", "day_hour", "day_microsecond", "day_minute",
        "day_of_month", "day_of_week", "day_of_year", "day_second", "dayname", "dayofmonth",
        "dayofweek", "dayofyear", "dc", "dedup", "dedup_splitvalues", "default_field",
        "default_operator", "degrees", "delim", "dense_rank", "desc", "describe", "distance_type",
        "distinct_count", "distinct_count_approx", "divide", "double", "e", "earliest", "else",
        "enable_position_increments", "end", "escape", "estdc", "estdc_error", "eval",
        "eventstats", "exists", "exp", "expand", "explain", "expm1", "extended", "extract",
        "false", "field", "fields", "fillnull", "filter", "first", "flags", "flatten", "float",
        "floor", "forall", "frequency_threshold_percentage", "from", "from_days", "from_unixtime",
        "full", "fuzziness", "fuzzy_max_expansions", "fuzzy_prefix_length", "fuzzy_rewrite",
        "fuzzy_transpositions", "geoip", "get_format", "global", "grok", "head", "hour",
        "hour_microsecond", "hour_minute", "hour_of_day", "hour_second", "if", "ifnull", "ilike",
        "in", "index", "inner", "input", "int", "integer", "interval", "ip", "isblank", "isempty",
        "isnotnull", "isnull", "ispresent", "iterations", "join", "json", "json_append",
        "json_array", "json_array_length", "json_delete", "json_extend", "json_extract",
        "json_keys", "json_object", "json_set", "json_valid", "keepempty", "kmeans", "label",
        "last", "last_day", "latest", "left", "length", "lenient", "like", "limit", "list", "ln",
        "localtime", "localtimestamp", "locate", "log", "long", "lookup", "low_freq_operator",
        "lower", "ltrim", "makedate", "maketime", "match", "match_bool_prefix", "match_phrase",
        "match_phrase_prefix", "max", "max_determinized_states", "max_expansions", "max_match",
        "max_sample_count", "md5", "mean", "median", "method", "microsecond", "millisecond",
        "min", "minimum_should_match", "minspan", "minute", "minute_microsecond", "minute_of_day",
        "minute_of_hour", "minute_second", "ml", "mod", "mode", "modulus", "month",
        "month_of_year", "monthname", "multi_match", "multiply", "multisearch", "mvappend",
        "mvdedup", "mvindex", "mvjoin", "new_field", "not", "now", "nth", "ntile", "nullif",
        "nullstr", "num", "number_of_trees", "offset_field", "on", "operator", "or", "otherstr",
        "outer", "output", "output_after", "over", "override", "overwrite", "parse", "partitions",
        "path", "pattern", "patterns", "per_day", "per_hour", "per_minute", "per_second", "perc",
        "percent_rank", "percentile", "percentile_approx", "period_add", "period_diff",
        "phrase_slop", "pi", "position", "pow", "power", "prefix_length", "punct", "quarter",
        "query_string", "quote_analyzer", "quote_field_suffix", "radians", "rand", "range",
        "rank", "rare", "rate", "reduce", "regex", "regexp", "regexp_replace", "rename",
        "replace", "reset_after", "reset_before", "reverse", "rewrite", "rex", "right", "rint",
        "round", "row_number", "rtrim", "sample_size", "search", "sec_to_time", "second",
        "second_microsecond", "second_of_minute", "sed", "semi", "sha1", "sha2", "shingle_size",
        "show", "show_numbered_token", "showcount", "sign", "signum", "simple", "simple_pattern",
        "simple_query_string", "sin", "sinh", "slop", "sma", "sort", "source", "span",
        "sparkline", "spath", "sqrt", "standard", "start", "stats", "stddev_pop", "stddev_samp",
        "stdev", "stdevp", "str", "str_to_date", "strcmp", "streamstats", "strftime", "string",
        "subdate", "substr", "substring", "subtime", "subtract", "sum", "sumsq", "sysdate",
        "table", "take", "tan", "tie_breaker", "time", "time_decay", "time_field", "time_format",
        "time_to_sec", "time_zone", "timechart", "timediff", "timefield", "timestamp",
        "timestampadd", "timestampdiff", "to_days", "to_seconds", "top", "tostring",
        "training_data_size", "transform", "trendline", "trim", "true", "truncate", "type",
        "typeof", "unix_timestamp", "upper", "usenull", "useother", "using", "utc_date",
        "utc_time", "utc_timestamp", "value", "values", "var_pop", "var_samp",
        "variable_count_threshold", "week", "week_of_year", "weekday", "where", "window", "with",
        "wma", "xor", "year", "year_month", "yearweek", "zero_terms_query",
    })
    
    # String quoting and escaping  
    str_quote: ClassVar[str] = '"'  # Double quotes for string values
    escape_char: ClassVar[str] = '\\'
    wildcard_multi: ClassVar[str] = "%"  # PPL uses % for multi-character wildcard
    wildcard_single: ClassVar[str] = "_"  # PPL uses _ for single-character wildcard
    # Note: PPL LIKE patterns don't support backslash escape sequences
    # We need to remove backslashes from LIKE patterns in post-processing
    add_escaped: ClassVar[str] = ""  # Empty to avoid escaping backslashes
    filter_chars: ClassVar[str] = "\\"  # Remove backslashes from patterns
    
    # String matching operators with PPL's LIKE() function
    # PPL uses: LIKE(field, "pattern") with % for wildcards  
    # PPL uses: field = "exact" for exact match
    # Template values will be auto-quoted by str_quote
    # startswith, endswith and contains are not defined separately: values with wildcards
    # (including the ones added by these modifiers) are converted with
    # wildcard_match_expression, so the % wildcards are part of the quoted pattern.
    startswith_expression: ClassVar[Optional[str]] = None
    endswith_expression: ClassVar[Optional[str]] = None
    contains_expression: ClassVar[Optional[str]] = None
    wildcard_match_expression: ClassVar[str] = 'LIKE({field}, {value})'
    
    # Case-sensitive string matching with 'cased' modifier
    # PPL LIKE function with third parameter set to true enables case-sensitive matching
    # Format: LIKE(field, "pattern", true)
    # Used for case-sensitive startswith, endswith and contains, see
    # convert_condition_field_eq_val_str_case_sensitive.
    case_sensitive_match_expression: ClassVar[str] = '{field}={value}'
    case_sensitive_wildcard_match_expression: ClassVar[str] = 'LIKE({field}, {value}, true)'
    case_sensitive_startswith_expression: ClassVar[Optional[str]] = None
    case_sensitive_endswith_expression: ClassVar[Optional[str]] = None
    case_sensitive_contains_expression: ClassVar[Optional[str]] = None
    
    # CIDR notation support
    # PPL supports: cidrmatch(field, "cidr")
    cidr_expression: ClassVar[str] = 'cidrmatch({field}, "{value}")'
    
    # Regular expressions in PPL
    # PPL supports: field match 'regex' or match(field, 'regex')
    # Note: Backslashes in regex are NOT escaped because they're already within single quotes
    # Only single quotes need escaping by doubling them
    re_expression: ClassVar[str] = "match({field}, '{regex}')"
    re_escape_char: ClassVar[str] = "'"
    re_escape: ClassVar[tuple] = ("'",)
    # An odd number of backslashes in front of a doubled quote
    re_escaped_quote: ClassVar[Pattern] = re.compile(r"(?<!\\)((?:\\\\)*)\\(?='')")
    
    # Comparison operators for numeric values
    compare_op_expression: ClassVar[str] = "{field}{operator}{value}"
    compare_operators: ClassVar[Dict[Any, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }
    
    # Field existence checks
    field_exists_expression: ClassVar[str] = "isnotnull({field})"
    field_not_exists_expression: ClassVar[str] = "isnull({field})"
    
    # Null value handling - in PPL use isnull() function
    field_null_expression: ClassVar[str] = "isnull({field})"
    
    # Field-to-field comparison (fieldref modifier)
    # PPL supports direct field comparison: field1=field2
    field_equals_field_expression: ClassVar[str] = "{field1}={field2}"
    
    # List expressions (IN operator)
    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    field_in_list_expression: ClassVar[str] = "{field} in ({list})"
    or_in_operator: ClassVar[str] = "in"
    list_separator: ClassVar[str] = ", "
    
    # Value expressions (for unbound values - used in keywords)
    # A bare string literal is not a boolean expression in a PPL where command. Keywords are
    # searched in all fields with the query_string relevance function instead, like in the
    # Lucene backend: strings are matched as *value*, see convert_condition_val_str.
    unbound_value_str_expression: ClassVar[str] = "query_string(['*'], '*{value}*')"
    unbound_value_num_expression: ClassVar[str] = "query_string(['*'], '{value}')"
    # Characters with a special meaning in the query_string syntax
    query_string_escaped_chars: ClassVar[str] = '+-=&|!(){}[]<>^"~*?:\\/ \t\n\r\u3000'
    
    # Query expression template - just the condition, we add source in finish_query
    query_expression: ClassVar[str] = "{query}"
    
    ### Correlation support ###
    
    # Correlation methods supported by this backend
    correlation_methods: ClassVar[Dict[str, str]] = {
        "default": "Default method",
    }
    
    # All correlation types use the same query structure:
    # {search} | eval sigma_window = {window} | stats {aggregate} | where {condition}
    default_correlation_query: ClassVar[Dict[str, str]] = {
        "default": "{search} | eval sigma_window = {window} | stats {aggregate} | where {condition}"
    }

    # Time window of the correlation: events are grouped into fixed windows of the length of the
    # correlation timespan, aligned to the Unix epoch like span(). span() itself cannot be used,
    # because OpenSearch 3.4 fails to run stats ... by span(...) after multisearch.
    correlation_window_expression: ClassVar[str] = (
        "from_unixtime(floor(unix_timestamp({time_field}) / {seconds}) * {seconds})"
    )
    
    # Joiner between multiple rule queries (unused but kept for compatibility)
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str] = " "
    
    # Aggregation expressions for different correlation types
    default_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "count() as event_count by sigma_window, {groupby}"
    }
    
    event_count_aggregation_expression: ClassVar[Dict[str, str]] = default_aggregation_expression
    
    # Temporal correlations count the distinct rules that matched in a time window. Each
    # subsearch marks its events with the referenced rule name, see correlation_rule_name_expression.
    temporal_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "dc(sigma_rule) as unique_rules by sigma_window, {groupby}"
    }
    # Sets an alias field defined in the correlation rule in the events of a subsearch
    correlation_alias_expression: ClassVar[str] = "{query} | eval {alias} = {field}"
    # Marks the events of a subsearch of a temporal correlation with the referenced rule
    correlation_rule_name_expression: ClassVar[str] = "{query} | eval sigma_rule = '{rule}'"
    
    value_count_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "dc({field}) as value_count by sigma_window, {groupby}"
    }
    
    # Group-by expression templates
    groupby_expression: ClassVar[Dict[str, str]] = {"default": "{fields}"}
    groupby_field_expression: ClassVar[Dict[str, str]] = {"default": "{field}"}
    groupby_field_expression_joiner: ClassVar[Dict[str, str]] = {"default": ", "}
    # Separator in front of {groupby} in aggregation templates, removed if there are no
    # group-by fields
    groupby_separator_pattern: ClassVar[Pattern] = re.compile(r"(?:\s+by\s+|\s*,\s*)(?=\{groupby\})")
    
    # Correlation condition expressions
    default_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "event_count {op} {count}",
    }
    
    event_count_condition_expression: ClassVar[Dict[str, str]] = default_condition_expression
    
    # Temporal correlations check that all rules matched (distinct rule names)
    temporal_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "unique_rules >= {rule_count}"
    }
    
    value_count_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "value_count {op} {count}",
    }
    
    # Operator mapping for conditions
    correlation_condition_op: ClassVar[Dict[str, str]] = {
        "eq": "=", "ne": "!=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">=",
    }
    
    def __init__(
        self,
        processing_pipeline: Optional[ProcessingPipeline] = None,
        collect_errors: bool = False,
        min_time: Optional[str] = None,
        max_time: Optional[str] = None,
        **backend_options: Dict,
    ):
        """
        Initialize the OpenSearch PPL backend.
        
        Args:
            processing_pipeline: Optional processing pipeline for rule transformation
            collect_errors: If True, collect errors instead of raising them
            min_time: Minimum time filter (earliest). Examples: "-30d", "-7d", "2024-01-01T00:00:00"
            max_time: Maximum time filter (latest). Examples: "now", "2024-12-31T23:59:59"
            **backend_options: Additional backend options:
                - custom_logsource: Custom index pattern to override logsource-based pattern (default: None)
        """
        super().__init__(processing_pipeline, collect_errors=collect_errors, **backend_options)
        self._custom_logsource: Optional[str] = backend_options.get("custom_logsource", None)
        self._time_field: str = "@timestamp"  # Default timestamp field for correlation rules
        self._min_time: Optional[str] = min_time
        self._max_time: Optional[str] = max_time
    
    ### Field name quoting ###

    def escape_and_quote_field(self, field_name: str) -> str:
        """
        Quote a field name for PPL.

        PPL identifiers are quoted with backticks. Field names containing a backtick or a
        backslash cannot be represented reliably inside a quoted identifier and are rejected.
        """
        if "`" in field_name or "\\" in field_name:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The OpenSearch PPL backend does not support the field name '{field_name}' "
                "because it contains a backtick or a backslash."
            )
        if field_name.lower() in self.ppl_keywords:
            return self.field_quote + field_name + self.field_quote
        return super().escape_and_quote_field(field_name)

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Convert CIDR matches, quoting the field name like all other conditions."""
        cidr = cond.value
        if getattr(cidr.network.network_address, "scope_id", None) is not None:
            raise SigmaFeatureNotSupportedByBackendError(
                "The OpenSearch PPL backend does not support IPv6 zone IDs in CIDR values."
            )
        return self.cidr_expression.format(
            field=self.escape_and_quote_field(cond.field),
            value=str(cidr.network),
        )

    ### String value conversion ###

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """
        Convert case-sensitive string matches.

        Case-sensitive startswith, endswith and contains matches use LIKE with the wildcards
        as part of the quoted pattern. Other case-sensitive values use case_sensitive_match_expression.
        """
        value = cond.value
        if (
            (value.endswith(SpecialChars.WILDCARD_MULTI) and not value[:-1].contains_special())
            or (value.startswith(SpecialChars.WILDCARD_MULTI) and not value[1:].contains_special())
            or (
                value.startswith(SpecialChars.WILDCARD_MULTI)
                and value.endswith(SpecialChars.WILDCARD_MULTI)
                and not value[1:-1].contains_special()
            )
        ):
            return self.case_sensitive_wildcard_match_expression.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str(value, state),
            )
        return super().convert_condition_field_eq_val_str_case_sensitive(cond, state)

    ### Keyword conversion ###

    def convert_condition_val_str(self, cond: ConditionValueExpression, state: ConversionState) -> str:
        """
        Convert a keyword into a query_string search in all fields.

        The value is escaped for the query_string syntax (Sigma wildcards become * and ?) and
        then for a single-quoted PPL string literal, where backslashes and quotes are doubled.
        """
        value = cond.value.convert(
            escape_char="\\",
            wildcard_multi="*",
            wildcard_single="?",
            add_escaped=self.query_string_escaped_chars,
            filter_chars="",
        )
        value = value.replace("\\", "\\\\").replace("'", "''")
        return self.unbound_value_str_expression.format(value=value)

    ### Regular expression conversion ###

    def convert_value_re(self, r: SigmaRegularExpression, state: ConversionState) -> str:
        """
        Convert a regular expression for use in a single-quoted PPL string literal.

        Quotes are doubled by the base class. A backslash in front of a quote would pair with
        the first quote of the doubled pair, so the second one would end the literal. An
        escaped quote means the same as a quote in a regular expression, therefore the surplus
        backslash is dropped.
        """
        regex = super().convert_value_re(r, state)
        regex = self.re_escaped_quote.sub(r"\1", regex)
        if (len(regex) - len(regex.rstrip("\\"))) % 2:
            raise SigmaFeatureNotSupportedByBackendError(
                "The OpenSearch PPL backend does not support regular expressions that end "
                "with an unpaired backslash."
            )
        return regex

    ### Regular rule conversion methods ###
    
    def finalize_query_default(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        """
        Finalize the query by adding the source command.
        
        This method is called after the condition has been converted to add
        PPL-specific elements like the source index pattern.
        
        Args:
            rule: The Sigma rule being converted
            query: The converted condition query
            index: Query index (if rule generates multiple queries)
            state: Conversion state
            
        Returns:
            Complete PPL query with source command
        """
        # Correlation rules are already finalized
        if isinstance(rule, SigmaCorrelationRule):
            return query
        
        # Get index pattern from logsource
        index_pattern = self._get_index_pattern(rule)
        
        # Build complete PPL query
        # The query_expression template is already applied in finish_query
        # We just need to ensure the state has the index
        state.processing_state["index"] = index_pattern
        
        return query
    
    def finalize_output_default(self, queries: list[str]) -> list[str]:
        """
        Finalize the output by returning the list of queries.
        
        Args:
            queries: List of generated PPL queries
            
        Returns:
            List of PPL query strings
        """
        return queries
    
    def _get_index_pattern(self, rule: SigmaRule) -> str:
        """
        Extract OpenSearch index pattern from Sigma logsource.
        
        Maps Sigma logsource (product, category, service) to OpenSearch
        index patterns. Can be overridden with custom_logsource backend option
        or via custom attribute in the rule YAML.
        
        Priority:
        1. Custom attribute in rule YAML (opensearch_ppl_index)
        2. Backend option (custom_logsource)
        3. Logsource-based mapping
        
        Args:
            rule: Sigma rule containing logsource information
            
        Returns:
            OpenSearch index pattern (e.g., "windows-process_creation-*" or custom pattern)
        """
        # Priority 1: Check for custom attribute in rule YAML
        # Custom attributes are nested under 'custom' key
        if ('custom' in rule.custom_attributes and 
            OpenSearchPPLCustomAttributes.INDEX.value in rule.custom_attributes['custom']):
            index = rule.custom_attributes['custom'][OpenSearchPPLCustomAttributes.INDEX.value]
            if not isinstance(index, str) or not self.index_pattern_re.fullmatch(index):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"The OpenSearch PPL backend does not support the index pattern '{index}' "
                    f"in custom attribute '{OpenSearchPPLCustomAttributes.INDEX.value}'.",
                    source=rule.source,
                )
            return index
        
        # Priority 2: If custom logsource is provided via backend option, use it
        if self._custom_logsource:
            return self._custom_logsource
        
        # Priority 3: Map logsource to index pattern
        logsource = rule.logsource
        product = getattr(logsource, 'product', None)
        category = getattr(logsource, 'category', None)
        service = getattr(logsource, 'service', None)
        
        # Build index pattern from logsource components
        index_parts = []
        
        if product:
            index_parts.append(product)
        
        if category:
            index_parts.append(category)
        
        if service:
            index_parts.append(service)
        
        for part in index_parts:
            if not isinstance(part, str) or not self.logsource_index_part_re.fullmatch(part):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"The OpenSearch PPL backend cannot build an index pattern from the "
                    f"logsource value '{part}'.",
                    source=rule.source,
                )

        # Build final index pattern
        if index_parts:
            return '-'.join(index_parts) + '-*'
        else:
            # Fallback to wildcard if no logsource specified
            return '*'
    
    def finish_query(
        self, rule: SigmaRule, query: str, state: ConversionState
    ) -> str:
        """
        Finish the query before finalization.
        
        This is called before finalize_query and is where we can add
        the search command and other PPL-specific structure.
        
        Args:
            rule: The Sigma rule being converted
            query: The converted condition
            state: Conversion state
            
        Returns:
            Query with PPL search command added
        """
        # Get index pattern from logsource
        index_pattern = self._get_index_pattern(rule)
        
        # Handle deferred expressions (if any)
        query = super().finish_query(rule, query, state)
        
        # Build time modifiers using custom attributes or backend options
        min_time = self._get_min_time(rule)
        max_time = self._get_max_time(rule)
        
        # If we have time modifiers, use 'search' command syntax
        # Otherwise, use 'source=... | where ...' syntax for backward compatibility
        if min_time or max_time:
            # Build time modifiers for search command
            time_modifiers = []
            if min_time:
                time_modifiers.append(f"earliest={self._format_time_modifier(min_time)}")
            if max_time:
                time_modifiers.append(f"latest={self._format_time_modifier(max_time)}")
            
            # Construct search command: search [time_modifiers] source=<index> | where <query>
            # The query condition must come AFTER source with | where
            time_str = " ".join(time_modifiers)
            ppl_query = f"search {time_str} source={index_pattern} | where {query}"
        else:
            # Use traditional source | where syntax when no time filters
            ppl_query = f"source={index_pattern} | where {query}"
        
        return ppl_query
    
    def _get_time_field(self, rule: SigmaRule) -> str:
        """
        Get the time field for the query.
        
        Priority:
        1. Custom attribute in rule YAML (opensearch_ppl_time_field)
        2. Backend default (@timestamp)
        
        Args:
            rule: Sigma rule
            
        Returns:
            Time field name
        """
        if ('custom' in rule.custom_attributes and 
            OpenSearchPPLCustomAttributes.TIME_FIELD.value in rule.custom_attributes['custom']):
            time_field = rule.custom_attributes['custom'][OpenSearchPPLCustomAttributes.TIME_FIELD.value]
            if not isinstance(time_field, str) or not time_field:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"The OpenSearch PPL backend does not support the time field '{time_field}' "
                    f"in custom attribute '{OpenSearchPPLCustomAttributes.TIME_FIELD.value}'.",
                    source=rule.source,
                )
            return time_field
        return self._time_field
    
    def _get_min_time(self, rule: SigmaRule) -> Optional[str]:
        """
        Get the minimum time filter.
        
        Priority:
        1. Custom attribute in rule YAML (opensearch_ppl_min_time)
        2. Backend option (min_time)
        
        Args:
            rule: Sigma rule
            
        Returns:
            Minimum time value or None
        """
        if ('custom' in rule.custom_attributes and 
            OpenSearchPPLCustomAttributes.MIN_TIME.value in rule.custom_attributes['custom']):
            return rule.custom_attributes['custom'][OpenSearchPPLCustomAttributes.MIN_TIME.value]
        return self._min_time
    
    def _get_max_time(self, rule: SigmaRule) -> Optional[str]:
        """
        Get the maximum time filter.
        
        Priority:
        1. Custom attribute in rule YAML (opensearch_ppl_max_time)
        2. Backend option (max_time)
        
        Args:
            rule: Sigma rule
            
        Returns:
            Maximum time value or None
        """
        if ('custom' in rule.custom_attributes and 
            OpenSearchPPLCustomAttributes.MAX_TIME.value in rule.custom_attributes['custom']):
            return rule.custom_attributes['custom'][OpenSearchPPLCustomAttributes.MAX_TIME.value]
        return self._max_time
    
    def _format_time_modifier(self, time_str: str) -> str:
        """
        Format time modifier for PPL search command.
        
        Args:
            time_str: Time string like "-30d", "now", "2024-01-01T00:00:00", "-1month@month"
            
        Returns:
            Formatted time modifier for PPL search command
        """
        if not isinstance(time_str, str) or not (
            self.time_relative_re.fullmatch(time_str) or self.time_absolute_re.fullmatch(time_str)
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                f"The OpenSearch PPL backend does not support the time value '{time_str}'."
            )

        # Handle "now"
        if time_str.lower() == "now":
            return "now"
        
        # Handle relative time with rounding like "-1month@month", "+1d@d"
        if "@" in time_str:
            # Wrap in quotes for time rounding expressions
            return f"'{time_str}'"
        
        # Handle simple relative time like "-30d", "-7d", "-1h"
        if time_str.startswith("-") or time_str.startswith("+"):
            # Remove the dash/plus and keep the time unit as-is
            return time_str
        
        # Absolute timestamps are converted to the documented format yyyy-MM-dd HH:mm:ss.
        # PPL rejects the ISO 8601 separator T and time zones, so times with a time zone are
        # converted to UTC.
        return f"'{self._format_absolute_time(time_str)}'"

    @staticmethod
    def _format_absolute_time(time_str: str) -> str:
        """Convert an absolute time to yyyy-MM-dd HH:mm:ss[.fraction] in UTC."""
        try:
            timestamp = datetime.fromisoformat(time_str)
        except ValueError:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The OpenSearch PPL backend does not support the time value '{time_str}'."
            )
        if timestamp.tzinfo is not None:
            timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
        formatted = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        if timestamp.microsecond:
            formatted += f".{timestamp.microsecond:06d}".rstrip("0")
        return formatted
    
    ### Correlation rule conversion methods ###
    
    def convert_rule(self, rule: SigmaRule, output_format: str = "default", callback=None) -> list[str]:
        """
        Convert a Sigma rule (regular or correlation) to PPL query.
        
        Args:
            rule: The Sigma rule to convert (can be regular or correlation)
            output_format: Output format to use
            callback: Optional callback function
            
        Returns:
            List of generated PPL queries
        """
        # Check if this is a correlation rule using isinstance
        if isinstance(rule, SigmaCorrelationRule):
            return self.convert_correlation_rule(rule, method="default")
        else:
            return super().convert_rule(rule, output_format, callback)
    
    def convert_correlation_rule(
        self, rule: SigmaCorrelationRule, output_format: str = None, method: str = None, correlation_method: str = None
    ) -> list[str]:
        """
        Convert a Sigma correlation rule to PPL query.
        
        Args:
            rule: The correlation rule to convert
            output_format: Output format (not used, for compatibility)
            method: Correlation method (deprecated, use correlation_method)
            correlation_method: Correlation method to use (default: "default")
            
        Returns:
            List containing the generated PPL query
        """
        # Support both 'method' and 'correlation_method' for backward compatibility
        final_method = correlation_method or method or "default"
        if rule.type == SigmaCorrelationType.TEMPORAL_ORDERED:
            # A count of distinct rules per time window cannot check the order of the events.
            raise SigmaFeatureNotSupportedByBackendError(
                "The OpenSearch PPL backend does not support temporal_ordered correlations.",
                source=rule.source,
            )
        return self.convert_correlation_rule_from_template(rule, rule.type, final_method)
    
    def convert_correlation_rule_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
    ) -> list[str]:
        """
        Convert correlation rule using templates.
        
        Orchestrates the three phases: Search, Aggregate, Condition.
        
        Args:
            rule: The correlation rule to convert
            correlation_type: Type of correlation (event_count, value_count, etc.)
            method: Correlation method to use
            
        Returns:
            List containing the generated PPL query
        """
        # Get template - all types use default_correlation_query now
        template = self.default_correlation_query
        
        if template is None or method not in template:
            raise SigmaConversionError(
                f"Correlation method '{method}' is not supported by backend for "
                f"correlation type '{correlation_type}'."
            )
        
        if getattr(self, f"{correlation_type}_aggregation_expression", None) is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The OpenSearch PPL backend does not support {correlation_type} correlations.",
                source=rule.source,
            )

        # Generate the three phases
        search = self.convert_correlation_search(rule)
        aggregate = self.convert_correlation_aggregation_from_template(
            rule, correlation_type, method, search
        )
        condition = self.convert_correlation_condition_from_template(
            rule.condition, rule.rules, correlation_type, method, rule
        )
        
        # Build final query from template
        query = template[method].format(
            search=search,
            window=self.convert_correlation_window(rule),
            aggregate=aggregate,
            condition=condition,
        )
        
        # Note: Time filters are now applied individually per detection rule in convert_correlation_search()
        # This allows both correlation-level and detection-level time filters
        
        return [query]
    
    def convert_correlation_search(self, rule: SigmaCorrelationRule, **kwargs) -> str:
        """
        Convert the search phase of a correlation rule.
        
        Uses OpenSearch 3.4+ multisearch command for correlation rules with multiple
        subsearches, or a single search command if only one rule is referenced.
        
        Time filters logic:
        - If detection rule has custom time attributes → use them for that specific rule
        - If correlation rule has custom time attributes → apply to all detection rules without their own
        
        Args:
            rule: The correlation rule
            **kwargs: Additional arguments
            
        Returns:
            Multisearch expression combining all referred detection rules, or a
            single search query if only one rule is referenced
        """
        # Get correlation-level time filters (fallback for detection rules without their own)
        corr_min_time = self._get_min_time(rule)
        corr_max_time = self._get_max_time(rule)
        
        # Collect complete queries from all referred rules
        subsearches = []
        
        for rule_reference in rule.rules:
            referred_rule = rule_reference.rule
            for query in referred_rule.get_conversion_result():
                query = self.convert_correlation_aliases(rule, rule_reference, query)
                if rule.type == SigmaCorrelationType.TEMPORAL:
                    query = self.correlation_rule_name_expression.format(
                        query=query,
                        rule=rule_reference.reference.replace("\\", "\\\\").replace("'", "''"),
                    )
                # Check if this detection rule has its own time attributes
                detection_min_time = self._get_min_time(referred_rule)
                detection_max_time = self._get_max_time(referred_rule)
                
                # Use detection rule's time filters if present, otherwise use correlation's
                min_time = detection_min_time if detection_min_time else corr_min_time
                max_time = detection_max_time if detection_max_time else corr_max_time
                
                # Apply time filters to this specific subsearch if needed
                # Only apply if the query doesn't already have time filters (from detection rule)
                needs_time_filters = (min_time or max_time) and not query.startswith("search ")
                
                if needs_time_filters:
                    time_modifiers = []
                    if min_time:
                        time_modifiers.append(f"earliest={self._format_time_modifier(min_time)}")
                    if max_time:
                        time_modifiers.append(f"latest={self._format_time_modifier(max_time)}")
                    
                    time_str = " ".join(time_modifiers)
                    
                    # Add time modifiers to the query
                    if query.startswith("source="):
                        # Convert "source=... | where ..." to "search earliest=... source=... | where ..."
                        query = f"search {time_str} {query}"
                
                # Store complete query for multisearch
                subsearches.append(query)
        
        # If only one subsearch, return it directly (multisearch requires at least 2)
        if len(subsearches) == 1:
            query = subsearches[0]
            if not query.startswith("search "):
                query = f"search {query}"
            return f"| {query}"
        
        # Use multisearch command for multiple subsearches
        # Format: | multisearch [search source=index1 | where ...] [search source=index2 | where ...]
        formatted_subsearches = []
        for query in subsearches:
            # Wrap each query in square brackets and ensure it starts with 'search'
            if not query.startswith("search "):
                query = f"search {query}"
            formatted_subsearches.append(f"[{query}]")
        
        return "| multisearch " + " ".join(formatted_subsearches)
    
    def convert_correlation_aliases(
        self, rule: SigmaCorrelationRule, rule_reference: SigmaRuleReference, query: str
    ) -> str:
        """
        Set the alias fields of the correlation rule in the events of a subsearch.

        The value of each alias field is copied from the field that the alias definition maps
        to the referred rule, so group-by and value_count fields can use the alias name. Alias
        mappings refer to a rule by its name or ID.
        """
        referred_rule = rule_reference.rule
        names = {rule_reference.reference, referred_rule.name, str(referred_rule.id)}
        for alias in rule.aliases:
            for alias_reference, field in alias.mapping.items():
                if alias_reference.reference in names:
                    query = self.correlation_alias_expression.format(
                        query=query,
                        alias=self.escape_and_quote_field(alias.alias),
                        field=self.escape_and_quote_field(field),
                    )
        return query

    def convert_correlation_window(self, rule: SigmaCorrelationRule) -> str:
        """Expression for the start of the time window of an event, see correlation_window_expression."""
        return self.correlation_window_expression.format(
            time_field=self.escape_and_quote_field(self._get_time_field(rule)),
            seconds=rule.timespan.seconds,
        )

    def _format_timespan(self, timespan) -> str:
        """Format timespan for PPL query ("5m", "30m", "2h")."""
        if hasattr(timespan, 'spec'):
            return str(timespan.spec)
        elif hasattr(timespan, 'total_seconds'):
            seconds = int(timespan.total_seconds())
            if seconds % 3600 == 0:
                return f"{seconds // 3600}h"
            elif seconds % 60 == 0:
                return f"{seconds // 60}m"
            else:
                return f"{seconds}s"
        else:
            return str(timespan)
    
    def convert_correlation_aggregation_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
        search: str,
    ) -> str:
        """Convert the aggregation phase of a correlation rule."""
        templates = getattr(self, f"{correlation_type}_aggregation_expression", self.default_aggregation_expression)
        template = templates[method]
        
        # Get field for value_count correlation
        field = ""
        if (correlation_type == "value_count" or 
            correlation_type == SigmaCorrelationType.VALUE_COUNT) and rule.condition:
            if hasattr(rule.condition, 'fieldref') and rule.condition.fieldref:
                if not isinstance(rule.condition.fieldref, str):
                    raise SigmaFeatureNotSupportedByBackendError(
                        "The OpenSearch PPL backend supports only a single field name "
                        "in value_count correlation conditions."
                    )
                field = self.escape_and_quote_field(rule.condition.fieldref)
        
        # Format timespan for temporal correlations
        timespan = self._format_timespan(rule.timespan) if hasattr(rule, 'timespan') else "5m"
        
        groupby = self.convert_correlation_aggregation_groupby_from_template(rule.group_by, method)
        if not groupby:
            # Without group-by fields, an empty "by" clause or a trailing comma after sigma_window
            # would be a syntax error, so the separator in front of {groupby} is dropped.
            template = self.groupby_separator_pattern.sub("", template)

        return template.format(
            groupby=groupby,
            field=field,
            time_field=self._get_time_field(rule),
            timespan=timespan
        )
    
    def convert_correlation_aggregation_groupby_from_template(
        self, group_by: Optional[list[str]], method: str
    ) -> str:
        """Convert group-by fields to PPL format."""
        if not group_by:
            return ""
        
        fields = self.groupby_field_expression_joiner[method].join(
            self.groupby_field_expression[method].format(field=self.escape_and_quote_field(field))
            for field in group_by
        )
        
        return self.groupby_expression[method].format(fields=fields)
    
    def convert_correlation_condition_from_template(
        self,
        condition: Any,
        rules: list,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
        rule: SigmaCorrelationRule,
    ) -> str:
        """Convert the condition phase of a correlation rule."""
        templates = getattr(self, f"{correlation_type}_condition_expression", self.default_condition_expression)
        template = templates[method]
        
        # For temporal correlations, we need to check that all rules matched
        # So the count should be the number of rules in the correlation
        if correlation_type in [SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED, "temporal", "temporal_ordered"]:
            rule_count = len(rules)
            return template.format(rule_count=rule_count)
        
        # For other correlation types, extract operator and count from condition
        if hasattr(condition, 'op') and hasattr(condition, 'count'):
            op_str = condition.op.name  # Get enum name ('GTE')
            count = condition.count
        elif isinstance(condition, dict):
            op_str = list(condition.keys())[0].upper()
            count = list(condition.values())[0]
        else:
            raise SigmaConversionError(f"Unsupported condition format: {condition}")
        
        # Map operator to PPL format
        op_str_lower = op_str.lower()
        if op_str_lower not in self.correlation_condition_op:
            raise SigmaConversionError(f"Unsupported condition operator: {op_str}")
        
        op = self.correlation_condition_op[op_str_lower]
        
        # Get field if needed for value_count
        field = ""
        if correlation_type == "value_count" and hasattr(condition, 'fieldref'):
            field = condition.fieldref or ""
        
        return template.format(op=op, count=count, field=field)
    