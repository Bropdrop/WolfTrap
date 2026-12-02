"""Contract, boundary, and source-flow regression tests for security analysis."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from wolftrap.python_security_analysis import (
    COUNTER_NAMES, ISSUE_CODES, LIMITS, RULES, SINK_KINDS, SOURCE_KINDS,
    TRACE_KINDS, analyze_python_security,
)


def analyze(source: str):
    return analyze_python_security({"sample.py": source})


class PythonSecurityAnalysisTests(unittest.TestCase):
    def assert_rule(self, result, rule="WT-CODE-002"):
        self.assertIn(rule, {item["rule_id"] for item in result.findings})

    def assert_issue(self, result, reason):
        self.assertIn(reason, {item["reason"] for item in result.issues})

    def test_empty_input_contract(self):
        result = analyze_python_security({})
        self.assertEqual(result.findings, [])
        self.assertEqual(result.issues, [])
        self.assertEqual(set(result.counters), COUNTER_NAMES)
        self.assertFalse(any(result.counters.values()))

    def test_exported_fixed_vocabulary(self):
        result = analyze("from missing import transform\neval(transform(input()))\n")
        for finding in result.findings:
            self.assertEqual(set(finding), {"rule_id", "path", "line", "source_kind", "sink_kind", "trace"})
            self.assertIn(finding["rule_id"], RULES)
            self.assertIn(finding["source_kind"], SOURCE_KINDS)
            self.assertIn(finding["sink_kind"], SINK_KINDS)
            self.assertEqual(finding["trace"][0]["kind"], "SOURCE")
            self.assertEqual(finding["trace"][-1], {"path": finding["path"], "line": finding["line"], "kind": "SINK"})
            for location in finding["trace"]:
                self.assertEqual(set(location), {"path", "line", "kind"})
                self.assertIn(location["kind"], TRACE_KINDS)
        for issue in result.issues:
            self.assertEqual(set(issue), {"path", "line", "reason"})
            self.assertIn(issue["reason"], ISSUE_CODES)

    def test_input_and_eval_aliases(self):
        self.assert_rule(analyze("from builtins import input as read, eval as execute\nexecute(read())\n"))

    def test_flask_sources(self):
        for expression in ("request.args['x']", "request.form.get('x')", "request.values['x']", "request.data", "request.json['x']", "request.get_json()['x']", "request.get_data()"):
            with self.subTest(expression=expression):
                self.assert_rule(analyze("from flask import request\neval(" + expression + ")\n"))

    def test_relative_cross_file_wrapper(self):
        result = analyze_python_security({
            "src/pkg/__init__.py": "",
            "src/pkg/source.py": "from flask import request\ndef value():\n return request.args['code']\n",
            "src/pkg/entry.py": "from .source import value as get\ndef run():\n return eval(get())\n",
        })
        self.assert_rule(result)
        self.assertTrue(any(item["path"] == "src/pkg/entry.py" for item in result.findings))
        self.assertTrue(any(step["path"] == "src/pkg/source.py" for item in result.findings for step in item["trace"]))

    def test_package_submodule_import(self):
        result = analyze_python_security({
            "pkg/source.py": "def value():\n return input()\n",
            "entry.py": "from pkg import source\neval(source.value())\n",
        })
        self.assert_rule(result)

    def test_unknown_plain_parameter_is_not_invented_source(self):
        result = analyze("def evaluate(value):\n return eval(value)\n")
        self.assertFalse(result.findings)
        self.assert_issue(result, "UNBOUND_PARAMETER_AT_SINK")

    def test_true_and_false_branch_return_controls(self):
        for condition in ("False", "1 == 2", "False and unknown", "not True"):
            with self.subTest(condition=condition):
                self.assertFalse(analyze("if " + condition + ":\n eval(input())\n").findings)
        self.assert_rule(analyze("if True or unknown:\n eval(input())\n"))

    def test_literal_allowlist_disjunction(self):
        result = analyze("value=input()\nif value == 'one' or value == 'two':\n eval(value)\n")
        self.assertFalse(result.findings)

    def test_literal_allowlist_deny_then_continue(self):
        result = analyze("def parse():\n value=input()\n if value != 'one' and value != 'two':\n  return\n eval(value)\n")
        self.assertFalse(result.findings)

    def test_finite_membership_guard(self):
        self.assertFalse(analyze("value=input()\nallowed={'one','two'}\nif value in allowed:\n eval(value)\n").findings)
        self.assert_rule(analyze("value=input()\nif value not in {'one','two'}:\n eval(value)\n"))

    def test_unknown_allowlist_does_not_sanitize(self):
        self.assert_rule(analyze("value=input()\nif value in unknown:\n eval(value)\n"))

    def test_bound_sql_cursor_returned_by_wrapper(self):
        result = analyze("import sqlite3\ndef connect():\n return sqlite3.connect(':memory:').cursor()\nconnect().execute('SELECT '+input())\n")
        self.assert_rule(result, "WT-CODE-003")

    def test_database_method_alias_and_with_context(self):
        result = analyze("import sqlite3\nwith sqlite3.connect(':memory:') as db:\n query=db.execute\n query('SELECT '+input())\n")
        self.assert_rule(result, "WT-CODE-003")

    def test_requests_session_and_keyword_url(self):
        for statement in ("requests.Session().get(url=input())", "requests.request('GET', url=input())", "requests.api.get(input())"):
            with self.subTest(statement=statement):
                self.assert_rule(analyze("import requests\n" + statement + "\n"), "WT-CODE-004")

    def test_unknown_requests_attribute_is_not_verified_http_api(self):
        result = analyze("import requests\nrequests.logger.get(input())\n")
        self.assertFalse(result.findings)
        self.assert_issue(result, "UNRESOLVED_CALL")

    def test_urllib_request_object_preserves_url_flow(self):
        self.assert_rule(analyze("from urllib.request import Request, urlopen\nurlopen(Request(input()))\n"), "WT-CODE-004")

    def test_unknown_yaml_loader_qualifies_result(self):
        result = analyze("import yaml\nyaml.load(input(), Loader=custom)\n")
        self.assertFalse(result.findings)
        self.assert_issue(result, "UNRESOLVED_YAML_LOADER")

    def test_yaml_default_loader_not_assumed_unsafe_on_every_version(self):
        result = analyze("import yaml\nyaml.load(input())\n")
        self.assertFalse(result.findings)
        self.assert_issue(result, "UNRESOLVED_YAML_LOADER")

    def test_safe_deserializer_retains_data_for_later_code_execution(self):
        for expression in ("json.loads(input())", "yaml.safe_load(input())", "ast.literal_eval(input())"):
            with self.subTest(expression=expression):
                result = analyze("import json, yaml, ast\neval(" + expression + ")\n")
                self.assert_rule(result)
                self.assertNotIn("WT-CODE-005", {x["rule_id"] for x in result.findings})

    def test_numeric_url_provenance_is_retained(self):
        for conversion in ("int", "float", "len"):
            with self.subTest(conversion=conversion):
                result = analyze("import requests\nrequests.get('http://' + str(" + conversion + "(input())))\n")
                self.assert_rule(result, "WT-CODE-004")
                self.assert_issue(result, "UNMODELED_SANITIZER")

    def test_shlex_quoting_does_not_claim_universal_safety(self):
        result = analyze("import shlex, os\nos.system(shlex.quote(input()))\n")
        self.assert_rule(result, "WT-CODE-001")
        self.assert_issue(result, "UNMODELED_SANITIZER")

    def test_literal_shell_flag_concatenation(self):
        self.assert_rule(analyze("import subprocess\nsubprocess.run(['sh', '-'+'c', input()])\n"), "WT-CODE-001")

    def test_unsupported_interpreters_are_explicit(self):
        for executable in ("python3", "powershell.exe", "cmd.exe"):
            with self.subTest(executable=executable):
                result = analyze("import subprocess\nsubprocess.run([" + repr(executable) + ", '-c', input()])\n")
                self.assert_issue(result, "UNSUPPORTED_INTERPRETER_COMMAND")

    def test_dynamic_shell_mode_is_not_silently_clean(self):
        result = analyze("import subprocess\nsubprocess.run(input(), shell=unknown)\n")
        self.assert_issue(result, "UNRESOLVED_SHELL_MODE")

    def test_shared_container_overwrite_refreshes_alias_flow(self):
        result = analyze("values=[input()]\nalias=values\nalias[0]='fixed'\neval(''.join(values))\n")
        self.assertFalse(result.findings)
        self.assert_rule(analyze("values=['fixed']\nalias=values\nalias[0]=input()\neval(''.join(values))\n"))

    def test_aliases_survive_branch_join_before_later_mutation(self):
        result = analyze("values=['fixed']\nalias=values\nif unknown:\n pass\nelse:\n pass\nalias[0]=input()\neval(values[0])\n")
        self.assert_rule(result)

    def test_tuple_inplace_add_does_not_mutate_old_alias(self):
        result = analyze("values=('fixed',)\nalias=values\nvalues += (input(),)\neval(''.join(alias))\n")
        self.assertFalse(result.findings)

    def test_list_inplace_add_keeps_old_alias(self):
        self.assert_rule(analyze("values=['fixed']\nalias=values\nvalues += [input()]\neval(''.join(alias))\n"))

    def test_unknown_call_preserves_flow_and_coverage_issue(self):
        result = analyze("from unknown import transform\neval(transform(input()))\n")
        self.assert_rule(result)
        self.assert_issue(result, "UNRESOLVED_IMPORT")
        self.assert_issue(result, "UNRESOLVED_CALL")

    def test_function_default_is_resolved_at_definition(self):
        result = analyze("def evaluate(value=input()):\n return eval(value)\nevaluate()\n")
        self.assert_rule(result)

    def test_lambda_callable_identity(self):
        self.assert_rule(analyze("def factory():\n return lambda value: eval(value)\nfactory()(input())\n"))

    def test_class_coverage_is_explicit(self):
        self.assert_issue(analyze("class Example:\n def f(self):\n  eval(input())\n"), "UNSUPPORTED_CLASS")

    def test_independent_syntax_error_keeps_source_flow(self):
        result = analyze_python_security({"invalid.py": "def wrong(:\n", "valid.py": "eval(input())\n"})
        self.assert_rule(result)
        self.assert_issue(result, "SYNTAX_ERROR")
        self.assertEqual(result.counters["files_selected"], 2)
        self.assertEqual(result.counters["files_parsed"], 1)
        self.assertEqual(result.counters["source_bytes"], len("def wrong(:\neval(input())\n"))

    def test_source_file_bound(self):
        with patch.dict(LIMITS, {"source_files": 1}):
            result = analyze_python_security({"a.py": "eval(input())\n", "b.py": "pass\n"})
        self.assert_rule(result)
        self.assert_issue(result, "SOURCE_LIMIT")

    def test_source_byte_bound_preserves_smaller_independent_file(self):
        with patch.dict(LIMITS, {"source_bytes": 30}):
            result = analyze_python_security({"a.py": "#" * 40, "b.py": "eval(input())\n"})
        self.assert_rule(result)
        self.assert_issue(result, "SOURCE_LIMIT")

    def test_ast_bound_preserves_smaller_independent_file(self):
        with patch.dict(LIMITS, {"ast_nodes": 15}):
            result = analyze_python_security({"a.py": "x=1\n" * 30, "b.py": "eval(input())\n"})
        self.assert_rule(result)
        self.assert_issue(result, "AST_LIMIT")
        self.assertLessEqual(result.counters["ast_nodes"], 15)

    def test_step_bound_retains_completed_finding(self):
        with patch.dict(LIMITS, {"eval_steps": 10}):
            result = analyze("eval(input())\n" + "x=1\n" * 100)
        self.assert_rule(result)
        self.assert_issue(result, "STEP_LIMIT")
        self.assertLessEqual(result.counters["eval_steps"], 10)

    def test_call_depth_bound_does_not_erase_other_finding(self):
        result = analyze("def recursive(value):\n return recursive(value)\nrecursive(input())\neval(input())\n")
        self.assert_rule(result)
        self.assert_issue(result, "CALL_DEPTH_LIMIT")

    def test_expression_bound(self):
        with patch.dict(LIMITS, {"expression_depth": 3}):
            result = analyze("eval(str(str(str(input()))))\n")
        self.assert_issue(result, "EXPRESSION_DEPTH_LIMIT")

    def test_trace_bound_preserves_endpoints(self):
        with patch.dict(LIMITS, {"trace_locations": 4}):
            result = analyze("a=input()\nb=a\nc=b\nd=c\neval(d)\n")
        self.assert_rule(result)
        self.assert_issue(result, "TRACE_LIMIT")
        self.assertLessEqual(len(result.findings[0]["trace"]), 4)
        self.assertEqual(result.findings[0]["trace"][0]["kind"], "SOURCE")
        self.assertEqual(result.findings[0]["trace"][-1]["kind"], "SINK")

    def test_output_limit_is_explicit(self):
        with patch.dict(LIMITS, {"findings": 2}):
            result = analyze("eval(input())\neval(input())\neval(input())\n")
        self.assertEqual(len(result.findings), 2)
        self.assert_issue(result, "OUTPUT_LIMIT")

    def test_value_bound_on_doubling_and_record_mutation(self):
        with patch.dict(LIMITS, {"value_items": 8}):
            result = analyze("values=[0]\n" + "values+=values\n" * 60 + "record={}\n" + "\n".join(f"record[{x}]=1" for x in range(20)))
        self.assert_issue(result, "VALUE_LIMIT")
        self.assertLess(result.counters["eval_steps"], 1000)

    def test_flow_bound_is_explicit(self):
        with patch.dict(LIMITS, {"flows_per_value": 1}):
            result = analyze("one=input()\ntwo=input()\neval(one+two)\n")
        self.assertEqual(len(result.findings), 1)
        self.assert_issue(result, "FLOW_LIMIT")


if __name__ == "__main__":
    unittest.main()
