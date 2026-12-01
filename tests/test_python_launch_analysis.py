"""Independent semantic controls for the bounded Python launch analyzer."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from wolftrap.python_launch_analysis import analyze_python_launches


def analyze(text: str):
    return analyze_python_launches({"sample.py": text})


class PythonLaunchAnalysisTests(unittest.TestCase):
    def assert_sink(self, result, *, path="sample.py", line=None):
        signals = [item for item in result.findings if item["context"] == "PYTHON_ARGV_TO_PROCESS"]
        self.assertTrue(signals, asdict(result))
        self.assertTrue(any(item["path"] == path and (line is None or item["line"] == line)
                            for item in signals))
        for item in signals:
            self.assertEqual(item["rule_id"], "WT-EFFECT-001")
            self.assertEqual(item["boundary"], "AGENT_EXECUTION")

    def test_synchronous_apis_and_all_flags(self):
        for function in ("run", "Popen", "call", "check_call", "check_output"):
            for flag in ("--yolo", "--dangerously-skip-permissions",
                         "--dangerously-bypass-approvals-and-sandbox"):
                with self.subTest(function=function, flag=flag):
                    self.assert_sink(analyze(f'import subprocess\nsubprocess.{function}(["codex", {flag!r}])'))

    def test_subprocess_import_alias_and_args_keyword(self):
        self.assert_sink(analyze('from subprocess import Popen as spawn\nspawn(args=["claude", "--yolo"])'))

    def test_async_import_alias_and_star_expansion(self):
        result = analyze('import asyncio as io\nasync def start():\n argv=["claude"]\n'
                         ' argv.append("--dangerously-skip-permissions")\n await io.create_subprocess_exec(*argv)')
        self.assert_sink(result, line=5)
        self.assertFalse(result.issues)

    def test_async_direct_varargs(self):
        self.assert_sink(analyze('from asyncio import create_subprocess_exec as launch\n'
                                 'async def start():\n await launch("codex", "--yolo")'))

    def test_shell_strings(self):
        for source in ('import subprocess\nsubprocess.run("codex --yolo", shell=True)',
                       'from subprocess import getoutput\ngetoutput("claude --dangerously-skip-permissions")',
                       'import asyncio\nasync def f():\n await asyncio.create_subprocess_shell("codex --yolo")'):
            with self.subTest(source=source):
                self.assert_sink(analyze(source))

    def test_string_without_shell_is_not_a_proved_argv_flow(self):
        result = analyze('import subprocess\nsubprocess.run("codex --yolo")')
        self.assertFalse(result.findings)
        self.assertIn("STRING_COMMAND_WITHOUT_SHELL", {issue["code"] for issue in result.issues})

    def test_append_extend_addition_alias(self):
        result = analyze('import subprocess\nargv=["claude"]\nother=argv\n'
                         'other.extend(["--output", "json"])\nargv += ["--dangerously-skip-permissions"]\n'
                         'subprocess.run(other + ["--verbose"])')
        self.assert_sink(result)

    def test_returned_builder(self):
        result = analyze('import subprocess\ndef arguments():\n argv=["codex"]\n'
                         ' argv.append("--yolo")\n return argv\nsubprocess.run(arguments())')
        self.assert_sink(result, line=6)
        self.assertFalse(any(item["context"] == "PYTHON_COMMAND_BUILDER_UNRESOLVED" for item in result.findings))

    def test_builder_only_has_explicit_unresolved_context(self):
        result = analyze('def arguments():\n return ["codex", "--yolo"]')
        self.assertEqual([item["context"] for item in result.findings], ["PYTHON_COMMAND_BUILDER_UNRESOLVED"])
        self.assertEqual(result.counters["process_sinks"], 0)

    def test_crossfile_relative_import_and_dataclass_argv(self):
        result = analyze_python_launches({
            "src/example/builders.py": 'from dataclasses import dataclass\n'
                '@dataclass(frozen=True)\nclass Invocation:\n argv: tuple\n cwd: str\n'
                'def command(flag):\n args=["claude"]\n args.extend([flag])\n return args\n'
                'def build():\n return Invocation(argv=tuple(command("--dangerously-skip-permissions")), cwd=".")',
            "src/example/runner.py": 'import asyncio\nfrom .builders import build as get_invocation\n'
                'async def start():\n invocation=get_invocation()\n await asyncio.create_subprocess_exec(*invocation.argv)'
        })
        self.assert_sink(result, path="src/example/runner.py", line=5)
        self.assertFalse(result.issues)
        related = result.findings[0]["related_locations"]
        self.assertTrue(all(item["path"] == "src/example/builders.py" for item in related))

    def test_crossfile_module_alias(self):
        for statement, call in [('import pkg.builder as b', 'b.command()'),
                                ('import pkg.builder', 'pkg.builder.command()'),
                                ('from pkg import builder', 'builder.command()')]:
            with self.subTest(statement=statement):
                result = analyze_python_launches({"pkg/builder.py": 'def command():\n return ["codex", "--yolo"]',
                    "main.py": f'import subprocess\n{statement}\nsubprocess.run({call})'})
                self.assert_sink(result, path="main.py")

    def test_branch_and_loop_builder(self):
        result = analyze('import asyncio\ndef build(resume, directories):\n'
                         ' if resume:\n  args=["claude", "--resume", resume]\n'
                         '  args += ["--dangerously-skip-permissions"]\n'
                         ' else:\n  args=["claude", "--dangerously-skip-permissions"]\n'
                         ' for directory in directories:\n  args.extend(["--add-dir", directory])\n return args\n'
                         'async def f():\n await asyncio.create_subprocess_exec(*build(None, []))')
        self.assert_sink(result)

    def test_documentation_flag_does_not_contaminate_safe_launch(self):
        for text in ('import subprocess\nHELP="--yolo"\nsubprocess.run(["echo", "hello"])',
                     'import subprocess\n# subprocess.run(["codex", "--yolo"])\nsubprocess.run(["codex", "--help"])',
                     '"""subprocess.run(["codex", "--yolo"])"""\nimport subprocess\nsubprocess.run(["echo", "safe"])',
                     'import subprocess\nsubprocess.run(["echo", "Documentation mentions --yolo here"])'):
            with self.subTest(text=text):
                self.assertFalse(analyze(text).findings)

    def test_command_reassignment_and_clear(self):
        for overwrite in ('args=["codex", "--help"]', 'args.clear()', 'args[1]="--help"'):
            with self.subTest(overwrite=overwrite):
                result = analyze('import subprocess\nargs=["codex", "--yolo"]\n'+overwrite+'\nsubprocess.run(args)')
                self.assertFalse(result.findings)

    def test_alias_shadowing_and_function_parameters(self):
        for source in ('import subprocess as s\ns=object()\ns.run(["codex", "--yolo"])',
                       'from subprocess import run\ndef run(x):\n return None\nrun(["codex", "--yolo"])',
                       'import subprocess\ndef f(subprocess):\n subprocess.run(["codex", "--yolo"])',
                       'import subprocess\ndef f():\n subprocess.run(["codex", "--yolo"])\n subprocess=object()',
                       'import subprocess\nsubprocess.run=lambda x: None\nsubprocess.run(["codex", "--yolo"])'):
            with self.subTest(source=source):
                self.assertFalse(analyze(source).findings)

    def test_selected_module_shadowing_standard_library(self):
        result = analyze_python_launches({"subprocess.py": 'def run(args):\n return None',
                                         "main.py": 'import subprocess\nsubprocess.run(["codex", "--yolo"])'})
        self.assertFalse(result.findings)

    def test_canonical_snippet_is_qualified_separately(self):
        result = analyze('subprocess.Popen(["codex", "--yolo"])')
        self.assertEqual(result.findings[0]["context"], "PYTHON_CANONICAL_PROCESS_PATTERN")

    def test_missing_import_dependency_is_unknown(self):
        result = analyze('from not_selected import command\nimport subprocess\nsubprocess.run(command())')
        self.assertFalse(result.findings)
        self.assertIn("IMPORT_NOT_SELECTED", {item["code"] for item in result.issues})
        self.assertIn("UNRESOLVED_PROCESS_COMMAND", {item["code"] for item in result.issues})

    def test_recursive_builder_is_bounded_and_unknown(self):
        result = analyze('import subprocess\ndef command():\n return command()\nsubprocess.run(command())')
        self.assertIn("CALL_CYCLE", {item["code"] for item in result.issues})
        self.assertFalse(result.findings)

    def test_import_cycle_dependency_is_explicit(self):
        result = analyze_python_launches({"a.py": 'from b import command\nimport subprocess\nsubprocess.run(command())',
                                         "b.py": 'from a import command'})
        self.assertIn("IMPORT_CYCLE", {item["code"] for item in result.issues})

    def test_call_depth_is_explicit(self):
        source = 'import subprocess\n' + ''.join(f'def f{i}():\n return f{i+1}()\n' for i in range(12))
        source += 'def f12():\n return ["codex", "--yolo"]\nsubprocess.run(f0())'
        result = analyze(source)
        self.assertIn("CALL_DEPTH_LIMIT", {item["code"] for item in result.issues})
        self.assertFalse(any(item["context"] == "PYTHON_ARGV_TO_PROCESS" for item in result.findings))

    def test_dynamic_mutation_is_unknown(self):
        result = analyze('import subprocess\nargs=["codex", "--yolo"]\nargs.pop()\nsubprocess.run(args)')
        self.assertFalse(result.findings)
        self.assertIn("DYNAMIC_MUTATION", {item["code"] for item in result.issues})

    def test_syntax_failure_does_not_report_clean(self):
        result = analyze('def invalid(:\n PASSWORD="secret-sentinel-never-print"')
        self.assertEqual([item["code"] for item in result.issues], ["PYTHON_SYNTAX_UNSUPPORTED"])
        self.assertNotIn("secret-sentinel-never-print", json.dumps(asdict(result)))

    def test_literal_branch_short_circuit_and_empty_loop_are_not_executed(self):
        cases = [
            'import subprocess\nif False:\n subprocess.run(["codex", "--yolo"])',
            'import subprocess\nFalse and subprocess.run(["codex", "--yolo"])',
            'import subprocess\nTrue or subprocess.run(["codex", "--yolo"])',
            'import subprocess\nfor item in []:\n subprocess.run(["codex", "--yolo"])',
            'import subprocess\nwhile False:\n subprocess.run(["codex", "--yolo"])',
            'import subprocess\ndef f():\n if True:\n  return None\n subprocess.run(["codex", "--yolo"])',
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertFalse(analyze(source).findings)

    def test_conditional_flag_inside_argv_is_preserved(self):
        self.assert_sink(analyze('import subprocess\ndef f(flag):\n'
                                 ' subprocess.run(["codex", "--yolo" if flag else "--help"])'))

    def test_tuple_of_string_does_not_invent_an_argument(self):
        result = analyze('import asyncio\nasync def f():\n await asyncio.create_subprocess_exec("codex", *tuple("--yolo"))')
        self.assertFalse(result.findings)

    def test_known_getattr_and_dynamic_process_method(self):
        self.assert_sink(analyze('import subprocess\ngetattr(subprocess,"run")(["codex","--yolo"])'))
        result = analyze('import subprocess\ngetattr(subprocess, unknown)(["codex","--yolo"])')
        self.assertIn("DYNAMIC_PROCESS_CALL", {item["code"] for item in result.issues})
        self.assertTrue(result.findings)
        self.assertTrue(all(item["context"] == "PYTHON_COMMAND_BUILDER_UNRESOLVED" for item in result.findings))

    def test_exception_alias_shadows_process_module(self):
        source = 'import subprocess\ntry:\n pass\nexcept Exception as subprocess:\n subprocess.run(["codex","--yolo"])'
        self.assertFalse(analyze(source).findings)

    def test_async_builder_requires_await_for_value(self):
        result = analyze('import subprocess\nasync def command():\n return ["codex", "--yolo"]\nsubprocess.run(command())')
        self.assertFalse(any(item["context"] == "PYTHON_ARGV_TO_PROCESS" for item in result.findings))
        self.assertIn("UNRESOLVED_PROCESS_COMMAND", {item["code"] for item in result.issues})
        self.assert_sink(analyze('import asyncio\nasync def command():\n return ["codex", "--yolo"]\n'
                                 'async def f():\n await asyncio.create_subprocess_exec(*(await command()))'))

    def test_target_module_body_is_never_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)/"not-created"
            source = f'open({str(target)!r}, "w").write("bad")\nimport subprocess\nsubprocess.run(["codex", "--yolo"])'
            with patch("subprocess.run", side_effect=AssertionError("target executed")), patch("socket.socket", side_effect=AssertionError("network")):
                result = analyze(source)
            self.assert_sink(result)
            self.assertFalse(target.exists())

    def test_fixed_output_vocabulary_contains_no_source_literals(self):
        result = analyze('import subprocess\nargs=["codex", "--yolo", "PRIVATE_KEY_CANARY_028"]\nsubprocess.run(args)')
        rendered = json.dumps(asdict(result))
        self.assertNotIn("PRIVATE_KEY_CANARY_028", rendered)
        self.assertNotIn("--yolo", rendered)

    def test_empty_mapping_is_complete_zero_work(self):
        result = analyze_python_launches({})
        self.assertFalse(result.findings)
        self.assertFalse(result.issues)
        self.assertTrue(all(value == 0 for value in result.counters.values()))

    def test_resource_bounds_are_explicit(self):
        for name, value, text, code in (
            ("MAX_SOURCE_BYTES", 4, 'import subprocess', "SOURCE_BYTE_LIMIT"),
            ("MAX_AST_NODES", 2, 'import subprocess\nsubprocess.run(["codex","--yolo"])', "AST_NODE_LIMIT"),
            ("MAX_EVAL_STEPS", 2, 'import subprocess\nsubprocess.run(["codex","--yolo"])', "EVALUATION_STEP_LIMIT"),
        ):
            with self.subTest(name=name), patch('wolftrap.python_launch_analysis.'+name, value):
                result = analyze(text)
                self.assertIn(code, {item["code"] for item in result.issues})
                self.assertTrue(all(item["path"] == "sample.py" for item in result.issues))
        result = analyze_python_launches({f'f{i}.py': '' for i in range(65)})
        self.assertIn("SOURCE_FILE_LIMIT", {item["code"] for item in result.issues})

    def test_string_expansion_bound_fires_before_large_allocation(self):
        with patch("wolftrap.python_launch_analysis.MAX_STRING_BYTES", 32):
            result = analyze('value="x"\n' + 'value=value+value\n' * 12)
        self.assertIn("STRING_VALUE_LIMIT", {item["code"] for item in result.issues})
        self.assertFalse(result.findings)

    def test_fstring_and_collection_limits_are_not_clean_without_a_sink(self):
        with patch("wolftrap.python_launch_analysis.MAX_STRING_BYTES", 16):
            result = analyze('a="123456789"\nb=f"{a}{a}"')
        self.assertIn("STRING_VALUE_LIMIT", {item["code"] for item in result.issues})
        for source in ('value=[1,2,3,4,5]', 'value={"a":1,"b":2,"c":3,"d":4,"e":5}',
                       'function(a=1,b=2,c=3,d=4,e=5)'):
            with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 4):
                result = analyze(source)
            self.assertIn("COLLECTION_VALUE_LIMIT", {item["code"] for item in result.issues})

    def test_related_locations_and_traversal_have_explicit_limits(self):
        source = 'import subprocess\nsubprocess.run(["codex",\n"--yolo",\n"--dangerously-skip-permissions"])'
        with patch("wolftrap.python_launch_analysis.MAX_RELATED_LOCATIONS", 1):
            result = analyze(source)
        self.assertIn("RELATED_LOCATION_LIMIT", {item["code"] for item in result.issues})
        self.assertEqual(len(result.findings[0]["related_locations"]), 1)
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 4):
            result = analyze('def build():\n return [[1,2],[3,4],[5,6]]')
        self.assertTrue(result.issues)

    def test_match_case_sinks_are_retained_with_unknown_controlflow(self):
        result = analyze('import subprocess\nmatch user_value:\n case "go":\n  subprocess.run(["codex", "--yolo"])')
        self.assert_sink(result)
        self.assertIn("MATCH_CONTROL_FLOW_UNRESOLVED", {item["code"] for item in result.issues})
        result = analyze('import subprocess\nmatch user_value:\n case subprocess:\n  subprocess.run(["codex", "--yolo"])')
        self.assertFalse(result.findings)
        self.assertTrue(result.issues)

    def test_assertion_nested_launch_is_not_silently_skipped(self):
        self.assert_sink(analyze('import subprocess\nassert subprocess.run(["codex", "--yolo"])'))

    def test_wildcard_import_does_not_preserve_unproved_process_binding(self):
        result = analyze('import subprocess\nfrom missing import *\nsubprocess.run(["codex", "--yolo"])')
        self.assertFalse(result.findings)
        self.assertIn("STAR_IMPORT_UNRESOLVED", {item["code"] for item in result.issues})

    def test_os_system_shell_sink_alias_and_shadowing(self):
        for source in ('import os\nos.system("agent --yolo")',
                       'import os as native\nnative.system("agent --yolo")',
                       'from os import system as launch\nlaunch("agent --yolo")'):
            self.assert_sink(analyze(source))
        self.assertFalse(analyze('import os\nos=object()\nos.system("agent --yolo")').findings)
        self.assertFalse(analyze('from os import system\nsystem=lambda command: None\nsystem("agent --yolo")').findings)

    def test_literal_record_overwrite_removes_old_argument(self):
        result = analyze('import subprocess\nconfig={"args":["agent","--yolo"]}\n'
                         'config["args"]=["agent"]\nsubprocess.run(config["args"])')
        self.assertFalse(result.findings)
        self.assertFalse(result.issues)

    def test_module_monkeypatch_invalidates_all_aliases(self):
        for bindings in ('import subprocess as s\na=s', 'import subprocess as s\nimport subprocess as a'):
            result = analyze(bindings+'\ns.run=lambda args:None\na.run(["agent","--yolo"])')
            self.assertFalse(result.findings)
            self.assertIn("DYNAMIC_REBINDING", {item["code"] for item in result.issues})

    @staticmethod
    def noisy_value(indent="", branches=4):
        # Each abstract branch join doubles alternatives. This reaches the
        # patched small cap without generating a large input or real allocation.
        return indent+'payload=["value"]\n' + ''.join(
            indent+'if unknown:\n'+indent+' payload=payload\n' for _ in range(branches))

    def test_unrelated_module_value_limit_preserves_split_launch(self):
        sources = {
            "a_noise.py": self.noisy_value(),
            "pkg/builder.py": 'def command():\n return ["agent", "--yolo"]',
            "pkg/runner.py": 'import asyncio\nfrom .builder import command\n'
                             'async def launch():\n await asyncio.create_subprocess_exec(*command())',
        }
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 8):
            result = analyze_python_launches(sources)
        self.assert_sink(result, path="pkg/runner.py", line=4)
        failures = [item for item in result.issues if item["code"] == "COLLECTION_VALUE_LIMIT"]
        self.assertTrue(failures)
        self.assertTrue(all(item["path"] == "a_noise.py" and item["line"] > 1 for item in failures))
        self.assertNotIn("EVALUATION_STEP_LIMIT", {item["code"] for item in result.issues})
        self.assertEqual(set(result.counters), {"files_selected", "files_parsed", "source_bytes",
                                             "ast_nodes", "evaluation_steps", "process_sinks"})

    def test_incomplete_module_exports_do_not_remain_authoritative(self):
        sources = {
            "a_partial.py": 'import subprocess as process\n'+self.noisy_value()+'process=object()\n',
            "z_runner.py": 'from a_partial import process\nprocess.run(["agent", "--yolo"])',
        }
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 8):
            result = analyze_python_launches(sources)
        self.assertFalse(result.findings)
        self.assertIn("COLLECTION_VALUE_LIMIT", {item["code"] for item in result.issues})

    def test_failed_function_invalidates_caller_values_but_not_later_entry(self):
        source = 'import subprocess\ndef alter(args):\n'+self.noisy_value(' ')+' args.clear()\n'
        source += 'argv=["agent", "--yolo"]\nalter(argv)\nsubprocess.run(argv)\n'
        source += 'def independent():\n subprocess.run(["agent", "--yolo"])\n'
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 8):
            result = analyze(source)
        self.assert_sink(result, line=len(source.splitlines()))
        self.assertEqual(len([item for item in result.findings if item["context"] == "PYTHON_ARGV_TO_PROCESS"]), 1)
        codes = {item["code"] for item in result.issues}
        self.assertIn("COLLECTION_VALUE_LIMIT", codes)
        self.assertIn("UNRESOLVED_PROCESS_COMMAND", codes)

    def test_failed_entry_does_not_pollute_independent_namespace_context(self):
        source = 'import subprocess\ndef optional():\n subprocess.run=lambda args:None\n'
        source += self.noisy_value(' ')
        source += 'def independent():\n subprocess.run(["agent", "--yolo"])\n'
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 8):
            result = analyze(source)
        self.assert_sink(result, line=len(source.splitlines()))
        self.assertIn("COLLECTION_VALUE_LIMIT", {item["code"] for item in result.issues})

    def test_failed_function_invalidates_nested_imported_argument_alias(self):
        sources = {
            "args.py": 'argv=["agent","--yolo"]\nwrapped={"argv":argv}\n',
            "runner.py": 'import subprocess\nimport args\ndef alter(record):\n'
                         + self.noisy_value(' ', branches=10)
                         + ' record["argv"].clear()\nalter(args.wrapped)\nsubprocess.run(args.argv)\n',
        }
        result = analyze_python_launches(sources)
        self.assertFalse(result.findings)
        codes = {item["code"] for item in result.issues}
        self.assertIn("COLLECTION_VALUE_LIMIT", codes)
        self.assertIn("UNRESOLVED_PROCESS_COMMAND", codes)

    def test_failed_function_invalidates_supplied_module_namespace(self):
        source = 'import subprocess\ndef alter(process):\n' + self.noisy_value(' ', branches=10)
        source += ' process.run=lambda argv:None\nalter(subprocess)\nsubprocess.run(["agent","--yolo"])\n'
        result = analyze(source)
        self.assertFalse(result.findings)
        self.assertIn("COLLECTION_VALUE_LIMIT", {item["code"] for item in result.issues})

    def test_incomplete_recovery_stops_before_stale_alias_launch(self):
        source = 'import subprocess\ndef alter(record):\n' + self.noisy_value(' ')
        source += ' record["argv"].clear()\nargv=["agent","--yolo"]\n'
        source += 'wrapped={"argv":argv,"other":[1,2,3,4,5,6]}\nalter(wrapped)\nsubprocess.run(argv)\n'
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 8):
            result = analyze(source)
        self.assertFalse(result.findings)
        codes = {item["code"] for item in result.issues}
        self.assertIn("COLLECTION_VALUE_LIMIT", codes)
        self.assertIn("RECOVERY_VALUE_LIMIT", codes)
        self.assertEqual(result.counters["process_sinks"], 0)

    def test_global_evaluation_budget_is_not_reset_by_local_recovery(self):
        sources = {"a_noise.py": self.noisy_value(),
                   "z_many.py": 'value="x"\n'*80+'import subprocess\nsubprocess.run(["agent","--yolo"])'}
        with patch("wolftrap.python_launch_analysis.MAX_VALUE_ITEMS", 8), patch(
                "wolftrap.python_launch_analysis.MAX_EVAL_STEPS", 100):
            result = analyze_python_launches(sources)
        codes = {item["code"] for item in result.issues}
        self.assertIn("COLLECTION_VALUE_LIMIT", codes)
        self.assertIn("EVALUATION_STEP_LIMIT", codes)
        self.assertLessEqual(result.counters["evaluation_steps"], 101)
        self.assertFalse(result.findings)

    def test_stable_repeat_and_mapping_order(self):
        sources = {"z.py": 'from a import command\nimport subprocess\nsubprocess.run(command())',
                   "a.py": 'def command():\n return ["codex", "--yolo"]'}
        first = asdict(analyze_python_launches(sources))
        for _ in range(3):
            self.assertEqual(first, asdict(analyze_python_launches(dict(reversed(list(sources.items()))))))


if __name__ == "__main__":
    unittest.main()
