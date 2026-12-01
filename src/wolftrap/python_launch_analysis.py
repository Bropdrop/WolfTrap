"""Bounded, source-only Python command-flow triage.

This module interprets a small abstract domain, never Python target code.  It
reads only the supplied source mapping: imports are names, not importlib calls.
A resolved finding is a possible syntactic flow, not proof a process executed.
Unknown commands and exhausted budgets are reported separately from no match.
Output contains fixed vocabulary and locations, never source/argument literals.
"""

from __future__ import annotations

import ast
import copy
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

MAX_SOURCE_FILES = 64
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_AST_NODES = 60_000
MAX_EVAL_STEPS = 120_000
MAX_CALL_DEPTH = 8
MAX_EXPRESSION_DEPTH = 48
MAX_VALUE_ITEMS = 512
MAX_STRING_BYTES = 65_536
MAX_RELATED_LOCATIONS = 128
MAX_OUTPUT_ITEMS = 256

_FLAGS = frozenset({"--yolo", "--dangerously-skip-permissions",
                    "--dangerously-bypass-approvals-and-sandbox"})
_SYNC = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_SHELL = frozenset({"getoutput", "getstatusoutput"})
_ASYNC = frozenset({"create_subprocess_exec", "create_subprocess_shell"})


@dataclass(frozen=True)
class PythonLaunchAnalysis:
    findings: list[dict[str, Any]]
    issues: list[dict[str, Any]]
    counters: dict[str, int]


@dataclass
class _Value:
    kind: str = "unknown"
    data: Any = None
    origins: frozenset[tuple[str, int]] = frozenset()
    reasons: frozenset[str] = frozenset()


@dataclass
class _Function:
    path: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    closure: dict[str, _Value] | None = None
    decorated: bool = False

    def __deepcopy__(self, memo: dict[int, Any]) -> _Function:
        # AST definitions and their lexical identity are immutable to this pass.
        return self


@dataclass
class _Module:
    path: str
    name: str
    node: ast.Module
    env: dict[str, _Value] = field(default_factory=dict)
    loading: bool = False
    loaded: bool = False
    incomplete: bool = False


class _Limit(Exception):
    pass


class _ValueLimit(Exception):
    pass


class _RecoveryLimit(Exception):
    pass


def _unknown(*reasons: str) -> _Value:
    return _Value(reasons=frozenset(reasons or ("DYNAMIC_VALUE",)))


def _children(value: _Value) -> list[_Value]:
    if value.kind in {"seq", "choice"}:
        return value.data
    if value.kind == "record":
        return list(value.data.values())
    return []


def _origins(value: _Value) -> frozenset[tuple[str, int]]:
    result = set(value.origins)
    pending = list(_children(value))
    seen: set[int] = set()
    while pending and len(seen) <= MAX_VALUE_ITEMS:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        result.update(item.origins)
        pending.extend(_children(item))
    return frozenset(result)


def _reasons(value: _Value) -> set[str]:
    result = set(value.reasons)
    pending = list(_children(value))
    seen: set[int] = set()
    while pending and len(seen) <= MAX_VALUE_ITEMS:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        result.update(item.reasons)
        pending.extend(_children(item))
    if pending:
        raise _ValueLimit
    return result


def _merge(left: _Value, right: _Value) -> _Value:
    if left is right:
        return left
    if left.kind == right.kind and left.kind in {"module", "external_module", "sink", "builtin", "dataclass_decorator", "record_class"} and left.data == right.data:
        return _Value(left.kind, left.data, left.origins | right.origins, left.reasons | right.reasons)
    if left.kind == right.kind == "unknown":
        return _unknown(*(left.reasons | right.reasons))
    if left.kind == right.kind == "function" and left.data is right.data:
        return left
    if left.kind == right.kind == "record":
        if len(left.data.keys() | right.data.keys()) > MAX_VALUE_ITEMS:
            raise _ValueLimit
        return _Value("record", {name: _merge(left.data.get(name, _unknown()), right.data.get(name, _unknown()))
                                  for name in left.data.keys() | right.data.keys()})
    if left.kind == right.kind == "scalar" and left.data == right.data:
        return _Value("scalar", left.data, left.origins | right.origins)
    choices = (left.data if left.kind == "choice" else [left]) + (
        right.data if right.kind == "choice" else [right])
    if len(choices) > MAX_VALUE_ITEMS:
        raise _ValueLimit
    return _Value("choice", choices)


def _local_names(node: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    if not isinstance(node, ast.Module):
        names.update(arg.arg for arg in [*node.args.posonlyargs, *node.args.args,
                                        *node.args.kwonlyargs])
        if node.args.vararg:
            names.add(node.args.vararg.arg)
        if node.args.kwarg:
            names.add(node.args.kwarg.arg)
    pending = list(node.body)
    while pending:
        child = pending.pop()
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(child.name)
            continue
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            names.add(child.id)
        elif isinstance(child, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.split(".")[0] for alias in child.names)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            names.add(child.name)
        pending.extend(ast.iter_child_nodes(child))
    return names


def _truth(value: _Value) -> bool | None:
    if value.kind == "scalar" and type(value.data) in {str, bytes, int, float, complex, bool, type(None)}:
        return bool(value.data)
    if value.kind == "seq":
        return bool(value.data)
    return None


def _terminates(nodes: list[ast.stmt]) -> bool:
    if not nodes:
        return False
    last = nodes[-1]
    if isinstance(last, (ast.Return, ast.Raise)):
        return True
    if isinstance(last, (ast.With, ast.AsyncWith)):
        return _terminates(last.body)
    if isinstance(last, ast.If):
        return _terminates(last.body) and _terminates(last.orelse)
    return False


class _Analyzer:
    def __init__(self) -> None:
        self.modules: dict[str, _Module] = {}
        self.functions: list[_Function] = []
        self.findings: list[dict[str, Any]] = []
        self.issues: list[dict[str, Any]] = []
        self.sinks: set[tuple[str, int, int]] = set()
        self.builders: list[tuple[str, int, frozenset[tuple[str, int]]]] = []
        self.resolved_origins: set[tuple[str, int]] = set()
        self.active: list[tuple[str, int]] = []
        self.steps = 0
        self.nodes = 0
        self.output_limited = False
        self.default_path = ""
        self.invalidated_namespaces: set[tuple[str, str]] = set()
        self.current_path = ""
        self.current_line = 1
        self.incomplete_functions: set[tuple[str, int]] = set()

    def issue(self, path: str, line: int, code: str) -> None:
        path = path or self.default_path
        item = {"path": path, "line": max(1, line), "code": code}
        if item in self.issues:
            return
        if len(self.issues) < MAX_OUTPUT_ITEMS:
            self.issues.append(item)
        else:
            self.output_limited = True
            self.issues[-1] = {"path": self.default_path, "line": 1, "code": "OUTPUT_LIMIT"}

    def step(self) -> None:
        self.steps += 1
        if self.steps > MAX_EVAL_STEPS:
            raise _Limit

    def module_for(self, name: str) -> _Module | None:
        exact = [module for module in self.modules.values() if module.name == name]
        if len(exact) == 1:
            return exact[0]
        matches = [module for module in self.modules.values()
                   if module.name.endswith("." + name)]
        return matches[0] if len(matches) == 1 else None

    def import_name(self, name: str) -> _Value:
        module = self.module_for(name)
        if module is not None:
            self.load(module)
            if module.loading:
                return _unknown("IMPORT_CYCLE")
            if module.incomplete:
                return _unknown("MODULE_ANALYSIS_INCOMPLETE")
            return _Value("module", module.path)
        if name in {"subprocess", "asyncio", "os", "dataclasses"}:
            return _Value("external_module", name)
        return _unknown("IMPORT_NOT_SELECTED")

    def attribute(self, value: _Value, name: str) -> _Value:
        if value.kind in {"module", "external_module"} and (value.kind, value.data) in self.invalidated_namespaces:
            return _unknown("DYNAMIC_REBINDING")
        if value.kind == "choice":
            items = [self.attribute(item, name) for item in value.data]
            return self.merge_values(items)
        if value.kind == "record":
            return value.data.get(name, _unknown("DYNAMIC_ATTRIBUTE"))
        if value.kind == "module":
            module = self.modules[value.data]
            if module.incomplete:
                return _unknown("MODULE_ANALYSIS_INCOMPLETE")
            return module.env.get(name, _unknown("IMPORT_SYMBOL_UNRESOLVED"))
        if value.kind == "external_module":
            if value.data == "subprocess" and name in _SYNC | _SHELL:
                return _Value("sink", ("subprocess", name), reasons=value.reasons)
            if value.data == "asyncio" and name in _ASYNC:
                return _Value("sink", ("asyncio", name), reasons=value.reasons)
            if value.data == "os" and name == "system":
                return _Value("sink", ("os", name), reasons=value.reasons)
            if value.data == "dataclasses" and name == "dataclass":
                return _Value("dataclass_decorator")
        reasons = _reasons(value) | {"DYNAMIC_ATTRIBUTE"}
        if value.kind == "external_module" and value.data in {"subprocess", "asyncio"} and name == "__dict__":
            reasons.add("PROCESS_NAMESPACE_UNRESOLVED")
        return _unknown(*reasons)

    def merge_values(self, values: list[_Value]) -> _Value:
        if not values:
            return _Value("scalar", None)
        result = values[0]
        for value in values[1:]:
            result = _merge(result, value)
        return result

    def load(self, module: _Module) -> None:
        if module.loaded or module.loading:
            return
        module.loading = True
        self.current_path, self.current_line = module.path, 1
        try:
            self.block(module.node.body, module.env, module.path, 0, module_scope=True)
            module.loaded = True
        except _ValueLimit:
            # A bounded local failure cannot suppress independent selected files.
            # No partially initialized module exports remain authoritative, and
            # subsequent imports do not repeatedly retry the failing unit.
            self.issue(self.current_path or module.path, self.current_line, "COLLECTION_VALUE_LIMIT")
            module.env = {name: _unknown("MODULE_ANALYSIS_INCOMPLETE")
                          for name in _local_names(module.node) | module.env.keys()}
            module.incomplete = True
            module.loaded = True
        finally:
            module.loading = False

    def imported(self, node: ast.ImportFrom, path: str, env: dict[str, _Value]) -> None:
        current = self.modules[path]
        package = current.name.split(".")
        if not path.endswith("/__init__.py"):
            package = package[:-1]
        if node.level:
            if node.level > len(package) + 1:
                root = ""
            else:
                root = ".".join(package[:len(package) - node.level + 1])
            name = ".".join(part for part in (root, node.module or "") if part)
        else:
            name = node.module or ""
        module = self.import_name(name)
        for alias in node.names:
            if alias.name == "*":
                self.issue(path, node.lineno, "STAR_IMPORT_UNRESOLVED")
                for name in list(env):
                    env[name] = _unknown("STAR_IMPORT_UNRESOLVED")
                continue
            value = self.attribute(module, alias.name)
            if value.kind == "unknown":
                child = self.module_for(name + "." + alias.name)
                if child is not None:
                    self.load(child)
                    value = _Value("module", child.path)
            env[alias.asname or alias.name] = value

    def assign(self, target: ast.expr, value: _Value, env: dict[str, _Value],
               path: str, depth: int) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = value.data if value.kind == "seq" else []
            for index, item in enumerate(target.elts):
                self.assign(item, values[index] if index < len(values) else _unknown(),
                            env, path, depth)
        elif isinstance(target, ast.Attribute):
            base = self.evaluate(target.value, env, path, depth + 1)
            if base.kind == "record":
                base.data[target.attr] = value
            elif base.kind in {"external_module", "module"}:
                # Module objects are shared across aliases and repeated imports.
                # Invalidate by abstract namespace identity, not just one name.
                self.invalidated_namespaces.add((base.kind, base.data))
                self.issue(path, target.lineno, "DYNAMIC_REBINDING")
        elif isinstance(target, ast.Subscript):
            base = self.evaluate(target.value, env, path, depth + 1)
            index = self.evaluate(target.slice, env, path, depth + 1)
            if base.kind == "seq" and index.kind == "scalar" and type(index.data) is int:
                if -len(base.data) <= index.data < len(base.data):
                    base.data[index.data] = value
            elif base.kind == "record" and index.kind == "scalar" and isinstance(index.data, str):
                if index.data not in base.data and len(base.data) >= MAX_VALUE_ITEMS:
                    self.issue(path, target.lineno, "COLLECTION_VALUE_LIMIT")
                    base.kind, base.data = "unknown", None
                    base.reasons = frozenset({"VALUE_LIMIT"})
                else:
                    base.data[index.data] = value
            elif base.kind in {"seq", "record"}:
                base.kind, base.data = "unknown", None
                base.reasons = frozenset({"DYNAMIC_MUTATION"})

    def combined(self, left: _Value, right: _Value, path: str, line: int) -> _Value:
        if left.kind == right.kind == "scalar" and isinstance(left.data, str) and isinstance(right.data, str):
            if len(left.data.encode("utf-8", errors="surrogatepass")) + len(right.data.encode("utf-8", errors="surrogatepass")) > MAX_STRING_BYTES:
                self.issue(path, line, "STRING_VALUE_LIMIT")
                return _unknown("VALUE_LIMIT")
            text = left.data + right.data
            return _Value("scalar", text, left.origins | right.origins)
        if left.kind == right.kind == "seq":
            if len(left.data) + len(right.data) <= MAX_VALUE_ITEMS:
                return _Value("seq", left.data + right.data)
            self.issue(path, line, "COLLECTION_VALUE_LIMIT")
            return _unknown("VALUE_LIMIT")
        if left.kind == "choice" or right.kind == "choice":
            lvalues = left.data if left.kind == "choice" else [left]
            rvalues = right.data if right.kind == "choice" else [right]
            if len(lvalues) * len(rvalues) <= 16:
                return self.merge_values([self.combined(a, b, path, line) for a in lvalues for b in rvalues])
            self.issue(path, line, "CHOICE_EXPANSION_LIMIT")
            return _unknown("VALUE_LIMIT")
        return _unknown(*(_reasons(left) | _reasons(right) | {"DYNAMIC_VALUE"}))

    def evaluate(self, node: ast.AST | None, env: dict[str, _Value], path: str,
                 depth: int = 0) -> _Value:
        self.current_path = path
        self.current_line = getattr(node, "lineno", self.current_line)
        self.step()
        if node is None:
            return _Value("scalar", None)
        if depth > MAX_EXPRESSION_DEPTH:
            self.issue(path, getattr(node, "lineno", 1), "EXPRESSION_DEPTH_LIMIT")
            return _unknown("EXPRESSION_DEPTH_LIMIT")
        ev = lambda child: self.evaluate(child, env, path, depth + 1)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, bytes)):
                size = len(node.value.encode("utf-8", errors="surrogatepass")) if isinstance(node.value, str) else len(node.value)
                if size > MAX_STRING_BYTES:
                    self.issue(path, node.lineno, "STRING_VALUE_LIMIT")
                    return _unknown("VALUE_LIMIT")
            origins = frozenset({(path, node.lineno)}) if isinstance(node.value, str) else frozenset()
            return _Value("scalar", node.value, origins)
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if node.id in {"subprocess", "asyncio", "os"}:
                return _Value("external_module", node.id, reasons=frozenset({"CANONICAL_NAMESPACE_ONLY"}))
            if node.id in {"list", "tuple", "str", "getattr", "staticmethod", "classmethod"}:
                return _Value("builtin", node.id)
            return _unknown("UNBOUND_NAME")
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items: list[_Value] = []
            for item in node.elts:
                if isinstance(item, ast.Starred):
                    value = ev(item.value)
                    items.extend(value.data if value.kind == "seq" else [value])
                else:
                    items.append(ev(item))
                if len(items) > MAX_VALUE_ITEMS:
                    self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
                    return _unknown("VALUE_LIMIT")
            return _Value("seq", items)
        if isinstance(node, ast.Dict):
            if len(node.keys) > MAX_VALUE_ITEMS:
                self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
                return _unknown("VALUE_LIMIT")
            return _Value("record", {key.value: ev(value) for key, value in zip(node.keys, node.values)
                                    if isinstance(key, ast.Constant) and isinstance(key.value, str)})
        if isinstance(node, ast.Attribute):
            return self.attribute(ev(node.value), node.attr)
        if isinstance(node, ast.Subscript):
            value, index = ev(node.value), ev(node.slice)
            if value.kind == "seq" and index.kind == "scalar" and type(index.data) is int:
                if -len(value.data) <= index.data < len(value.data):
                    return value.data[index.data]
            if value.kind == "record" and index.kind == "scalar" and isinstance(index.data, str):
                return value.data.get(index.data, _unknown())
            return _unknown(*(_reasons(value) | {"DYNAMIC_INDEX"}))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.combined(ev(node.left), ev(node.right), path, node.lineno)
        if isinstance(node, ast.BoolOp):
            result = ev(node.values[0])
            for expression in node.values[1:]:
                truth = _truth(result)
                if (isinstance(node.op, ast.And) and truth is False) or (isinstance(node.op, ast.Or) and truth is True):
                    return result
                next_value = ev(expression)
                result = next_value if truth is not None else _merge(result, next_value)
            return result
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            truth = _truth(ev(node.operand))
            return _Value("scalar", not truth) if truth is not None else _unknown()
        if isinstance(node, ast.IfExp):
            truth = _truth(ev(node.test))
            if truth is not None:
                return ev(node.body if truth else node.orelse)
            return _merge(ev(node.body), ev(node.orelse))
        if isinstance(node, ast.NamedExpr):
            value = ev(node.value)
            self.assign(node.target, value, env, path, depth)
            return value
        if isinstance(node, ast.Await):
            value = ev(node.value)
            return value.data if value.kind == "awaitable" else _unknown("AWAIT_UNRESOLVED")
        if isinstance(node, ast.Call):
            return self.call(node, env, path, depth)
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            string_bytes = 0
            origins: set[tuple[str, int]] = set()
            for item in node.values:
                value = ev(item.value if isinstance(item, ast.FormattedValue) else item)
                if value.kind != "scalar" or not isinstance(value.data, str):
                    return _unknown("DYNAMIC_STRING")
                string_bytes += len(value.data.encode("utf-8", errors="surrogatepass"))
                if string_bytes > MAX_STRING_BYTES:
                    self.issue(path, node.lineno, "STRING_VALUE_LIMIT")
                    return _unknown("VALUE_LIMIT")
                parts.append(value.data)
                origins.update(value.origins)
            return _Value("scalar", "".join(parts), frozenset(origins))
        # Inspect nested calls without pretending arbitrary operations preserve argv.
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                ev(child)
        return _unknown("UNSUPPORTED_EXPRESSION")

    def call(self, node: ast.Call, env: dict[str, _Value], path: str, depth: int) -> _Value:
        ev = lambda child: self.evaluate(child, env, path, depth + 1)
        if len(node.args) + len(node.keywords) > MAX_VALUE_ITEMS:
            self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
            return _unknown("VALUE_LIMIT")
        if isinstance(node.func, ast.Attribute):
            base = ev(node.func.value)
            if base.kind in {"seq", "choice"} and node.func.attr in {"append", "extend", "clear", "pop", "remove", "reverse", "sort"}:
                args = [ev(arg) for arg in node.args]
                choices = base.data if base.kind == "choice" else [base]
                for value in choices:
                    if value.kind != "seq":
                        continue
                    if node.func.attr == "append" and len(args) == 1:
                        value.data.append(args[0])
                    elif node.func.attr == "extend" and len(args) == 1 and args[0].kind == "seq":
                        value.data.extend(args[0].data)
                    elif node.func.attr == "clear":
                        value.data.clear()
                    elif node.func.attr == "reverse":
                        value.data.reverse()
                    else:
                        value.kind, value.data = "unknown", None
                        value.reasons = frozenset({"DYNAMIC_MUTATION"})
                    if value.kind == "seq" and len(value.data) > MAX_VALUE_ITEMS:
                        self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
                        value.kind, value.data = "unknown", None
                        value.reasons = frozenset({"VALUE_LIMIT"})
                return _Value("scalar", None)
        target = ev(node.func)
        args: list[_Value] = []
        for arg in node.args:
            if isinstance(arg, ast.Starred):
                value = ev(arg.value)
                args.extend(value.data if value.kind == "seq" else [value])
            else:
                args.append(ev(arg))
            if len(args) > MAX_VALUE_ITEMS:
                self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
                return _unknown("VALUE_LIMIT")
        kwargs = {item.arg: ev(item.value) for item in node.keywords if item.arg is not None}
        if target.kind == "sink":
            self.sink(node, target.data, args, kwargs, path, canonical=bool(target.reasons))
            return _Value("awaitable", _unknown()) if target.data[0] == "asyncio" else _unknown()
        if target.kind == "builtin" and target.data == "getattr" and len(args) >= 2:
            if args[1].kind == "scalar" and isinstance(args[1].data, str):
                return self.attribute(args[0], args[1].data)
            if args[0].kind == "external_module" and args[0].data in {"subprocess", "asyncio"}:
                return _unknown("PROCESS_NAMESPACE_UNRESOLVED")
            return _unknown("DYNAMIC_ATTRIBUTE")
        if target.kind == "builtin" and target.data in {"list", "tuple"}:
            def convert(value: _Value) -> _Value:
                if value.kind == "seq":
                    return _Value("seq", list(value.data))
                if value.kind == "choice":
                    return self.merge_values([convert(item) for item in value.data])
                if value.kind == "scalar" and isinstance(value.data, str) and len(value.data) <= MAX_VALUE_ITEMS:
                    return _Value("seq", [_Value("scalar", char, value.origins) for char in value.data])
                if value.kind == "scalar" and isinstance(value.data, str):
                    self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
                    return _unknown("VALUE_LIMIT")
                return _unknown(*(_reasons(value) | {"DYNAMIC_ITERABLE"}))
            return convert(args[0]) if args else _Value("seq", [])
        if target.kind == "function":
            result = self.invoke(target.data, args, kwargs, path, node.lineno)
            if "FUNCTION_ANALYSIS_INCOMPLETE" in result.reasons:
                # Partial symbolic mutation must not leave aliases in this
                # caller looking like fully resolved command values.
                for name, value in list(env.items()):
                    if value.kind in {"seq", "record", "choice"}:
                        env[name] = _unknown("FUNCTION_ANALYSIS_INCOMPLETE")
            if isinstance(target.data.node, ast.AsyncFunctionDef):
                return _Value("awaitable", result)
            return result
        if target.kind == "record_class":
            fields = target.data
            record = {name: args[index] if index < len(args) else _unknown()
                      for index, name in enumerate(fields)}
            record.update({name: value for name, value in kwargs.items() if name in fields})
            return _Value("record", record)
        if "PROCESS_NAMESPACE_UNRESOLVED" in _reasons(target):
            self.issue(path, node.lineno, "DYNAMIC_PROCESS_CALL")
            origins = set().union(*(self.flag_origins(arg) for arg in args)) if args else set()
            if origins:
                self.finding(path, node.lineno, "PYTHON_COMMAND_BUILDER_UNRESOLVED", origins)
        return _unknown(*(_reasons(target) | {"DYNAMIC_CALL"}))

    def flag_origins(self, value: _Value, *, shell: bool = False) -> set[tuple[str, int]]:
        if value.kind == "choice":
            return set().union(*(self.flag_origins(item, shell=shell) for item in value.data))
        if value.kind == "seq":
            result: set[tuple[str, int]] = set()
            pending = list(value.data)
            seen: set[int] = set()
            while pending and len(seen) <= MAX_VALUE_ITEMS:
                item = pending.pop()
                if id(item) in seen:
                    continue
                seen.add(id(item))
                if item.kind == "scalar" and isinstance(item.data, str) and item.data in _FLAGS:
                    result.update(item.origins)
                elif item.kind in {"seq", "choice"}:
                    pending.extend(item.data)
            if pending:
                self.issue(self.default_path, 1, "VALUE_TRAVERSAL_LIMIT")
            return result
        if shell and value.kind == "scalar" and isinstance(value.data, str):
            try:
                words = shlex.split(value.data, posix=True)
            except ValueError:
                return set()
            return set(value.origins) if any(word in _FLAGS for word in words) else set()
        if value.kind == "record":
            for name in ("argv", "command", "args"):
                if name in value.data:
                    return self.flag_origins(value.data[name], shell=shell)
        return set()

    def sink(self, node: ast.Call, target: tuple[str, str], args: list[_Value],
             kwargs: dict[str, _Value], path: str, *, canonical: bool = False) -> None:
        self.sinks.add((path, node.lineno, node.col_offset))
        module, name = target
        shell_setting = kwargs.get("shell", _Value("scalar", False))
        shell = name in _SHELL or (module == "os" and name == "system") or name == "create_subprocess_shell" or (
            shell_setting.kind == "scalar" and shell_setting.data is True)
        command = (_Value("seq", args) if module == "asyncio" and name == "create_subprocess_exec"
                   else args[0] if args else kwargs.get("args", kwargs.get("cmd", _unknown())))
        origins = self.flag_origins(command, shell=shell)
        if origins:
            context = "PYTHON_CANONICAL_PROCESS_PATTERN" if canonical else "PYTHON_ARGV_TO_PROCESS"
            self.finding(path, node.lineno, context, origins)
            self.resolved_origins.update(origins)
        reasons = _reasons(command)
        if command.kind in {"unknown", "awaitable"} or reasons:
            self.issue(path, node.lineno, "UNRESOLVED_PROCESS_COMMAND")
            for reason in sorted(reasons & {"IMPORT_NOT_SELECTED", "IMPORT_SYMBOL_UNRESOLVED", "IMPORT_CYCLE",
                                            "CALL_DEPTH_LIMIT", "CALL_CYCLE", "VALUE_LIMIT", "DYNAMIC_MUTATION",
                                            "DECORATED_FUNCTION_UNRESOLVED", "EXPRESSION_DEPTH_LIMIT"}):
                self.issue(path, node.lineno, reason)
        if command.kind == "scalar" and isinstance(command.data, str) and not shell and any(
                flag in command.data for flag in _FLAGS):
            self.issue(path, node.lineno, "STRING_COMMAND_WITHOUT_SHELL")

    def finding(self, path: str, line: int, context: str, origins: set[tuple[str, int]]) -> None:
        if len(origins) > MAX_RELATED_LOCATIONS:
            self.issue(path, line, "RELATED_LOCATION_LIMIT")
        bounded_origins = sorted(origins)[:MAX_RELATED_LOCATIONS]
        item = {"path": path, "line": line, "rule_id": "WT-EFFECT-001",
                "boundary": "AGENT_EXECUTION", "context": context,
                "related_locations": [{"path": source, "line": number}
                                      for source, number in bounded_origins]}
        if item not in self.findings:
            if len(self.findings) < MAX_OUTPUT_ITEMS:
                self.findings.append(item)
            else:
                self.output_limited = True

    def invoke(self, function: _Function, args: list[_Value], kwargs: dict[str, _Value],
               caller_path: str, caller_line: int) -> _Value:
        self.current_path, self.current_line = function.path, function.node.lineno
        try:
            return self._invoke(function, args, kwargs, caller_path, caller_line)
        except _ValueLimit:
            self.issue(self.current_path or function.path, self.current_line, "COLLECTION_VALUE_LIMIT")
            self.incomplete_functions.add((function.path, function.node.lineno))
            # Aliases to nested arguments may live in other selected modules.
            # Invalidate the reachable objects in place before dropping roots.
            self.invalidate_reachable([*args, *kwargs.values()])
            return _unknown("FUNCTION_ANALYSIS_INCOMPLETE", "VALUE_LIMIT")

    def invalidate_reachable(self, values: list[_Value]) -> None:
        pending = list(values)
        seen: set[int] = set()
        while pending:
            value = pending.pop()
            if id(value) in seen:
                continue
            if len(seen) >= MAX_VALUE_ITEMS:
                # Continuing after incomplete invalidation could certify a
                # stale alias. Stop the whole analysis explicitly instead.
                self.issue(self.current_path, self.current_line, "RECOVERY_VALUE_LIMIT")
                raise _RecoveryLimit
            seen.add(id(value))
            self.step()
            if value.kind in {"module", "external_module"}:
                self.invalidated_namespaces.add((value.kind, value.data))
                if value.kind == "module":
                    pending.extend(self.modules[value.data].env.values())
            elif value.kind in {"seq", "record", "choice"}:
                pending.extend(_children(value))
                value.kind, value.data = "unknown", None
                value.origins = frozenset()
                value.reasons = frozenset({"FUNCTION_ANALYSIS_INCOMPLETE"})

    def _invoke(self, function: _Function, args: list[_Value], kwargs: dict[str, _Value],
                caller_path: str, caller_line: int) -> _Value:
        key = (function.path, id(function.node))
        if function.decorated:
            return _unknown("DECORATED_FUNCTION_UNRESOLVED")
        if key in self.active:
            self.issue(caller_path, caller_line, "CALL_CYCLE")
            return _unknown("CALL_CYCLE")
        if len(self.active) >= MAX_CALL_DEPTH:
            self.issue(caller_path, caller_line, "CALL_DEPTH_LIMIT")
            return _unknown("CALL_DEPTH_LIMIT")
        env = copy.deepcopy(function.closure if function.closure is not None else self.modules[function.path].env)
        for name in _local_names(function.node):
            env[name] = _unknown("LOCAL_VALUE_UNRESOLVED")
        positional = [*function.node.args.posonlyargs, *function.node.args.args]
        defaults = [None] * (len(positional) - len(function.node.args.defaults)) + list(function.node.args.defaults)
        for index, (argument, default) in enumerate(zip(positional, defaults)):
            env[argument.arg] = args[index] if index < len(args) else kwargs.get(
                argument.arg, self.evaluate(default, env, function.path) if default is not None else _unknown())
        for argument, default in zip(function.node.args.kwonlyargs, function.node.args.kw_defaults):
            env[argument.arg] = kwargs.get(argument.arg, self.evaluate(default, env, function.path)
                                          if default is not None else _unknown())
        if function.node.args.vararg:
            env[function.node.args.vararg.arg] = _Value("seq", args[len(positional):])
        if function.node.args.kwarg:
            env[function.node.args.kwarg.arg] = _Value("record", dict(kwargs))
        self.active.append(key)
        try:
            returns = self.block(function.node.body, env, function.path, 0)
        finally:
            self.active.pop()
        return self.merge_values(returns)

    def block(self, nodes: list[ast.stmt], env: dict[str, _Value], path: str, depth: int,
              *, module_scope: bool = False) -> list[_Value]:
        if depth > MAX_EXPRESSION_DEPTH:
            self.issue(path, getattr(nodes[0], "lineno", 1) if nodes else 1, "BLOCK_DEPTH_LIMIT")
            return [_unknown("BLOCK_DEPTH_LIMIT")]
        returns: list[_Value] = []
        for node in nodes:
            self.current_path, self.current_line = path, node.lineno
            self.step()
            ev = lambda expression: self.evaluate(expression, env, path)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    value = self.import_name(alias.name)
                    if alias.asname is None and "." in alias.name:
                        for name in reversed(alias.name.split(".")[1:]):
                            value = _Value("record", {name: value})
                    env[alias.asname or alias.name.split(".")[0]] = value
            elif isinstance(node, ast.ImportFrom):
                self.imported(node, path, env)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function = _Function(path, node, None if module_scope else dict(env), bool(node.decorator_list))
                env[node.name] = _Value("function", function)
            elif isinstance(node, ast.ClassDef):
                decorators = [ev(item.func if isinstance(item, ast.Call) else item) for item in node.decorator_list]
                safe = len(decorators) == 1 and decorators[0].kind == "dataclass_decorator"
                safe = safe and not node.bases and not any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                                                           for item in node.body)
                fields = [item.target.id for item in node.body if isinstance(item, ast.AnnAssign)
                          and isinstance(item.target, ast.Name)]
                if len(fields) > MAX_VALUE_ITEMS:
                    self.issue(path, node.lineno, "COLLECTION_VALUE_LIMIT")
                    safe = False
                env[node.name] = _Value("record_class", fields) if safe else _unknown("CONSTRUCTOR_UNRESOLVED")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = ev(node.value)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    self.assign(target, value, env, path, depth)
            elif isinstance(node, ast.AugAssign):
                old, value = ev(node.target), ev(node.value)
                combined = self.combined(old, value, path, node.lineno) if isinstance(node.op, ast.Add) else _unknown()
                if old.kind == combined.kind == "seq":
                    old.data[:] = combined.data
                else:
                    self.assign(node.target, combined, env, path, depth)
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    self.assign(target, _unknown("DELETED_VALUE"), env, path, depth)
            elif isinstance(node, ast.Expr):
                ev(node.value)
            elif isinstance(node, ast.Return):
                value = ev(node.value)
                origins = self.flag_origins(value)
                if origins:
                    self.builders.append((path, node.lineno, frozenset(origins)))
                returns.append(value)
                break
            elif isinstance(node, ast.If):
                truth = _truth(ev(node.test))
                if truth is not None:
                    selected = node.body if truth else node.orelse
                    returns.extend(self.block(selected, env, path, depth + 1))
                    if _terminates(selected):
                        break
                else:
                    left, right = copy.deepcopy(env), copy.deepcopy(env)
                    returns.extend(self.block(node.body, left, path, depth + 1))
                    returns.extend(self.block(node.orelse, right, path, depth + 1))
                    for name in left.keys() | right.keys():
                        env[name] = _merge(left.get(name, _unknown()), right.get(name, _unknown()))
                    if _terminates(node.body) and _terminates(node.orelse):
                        break
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                before = copy.deepcopy(env)
                if isinstance(node, (ast.For, ast.AsyncFor)):
                    iterable = ev(node.iter)
                    if iterable.kind == "seq" and not iterable.data:
                        returns.extend(self.block(node.orelse, env, path, depth + 1))
                        continue
                    self.assign(node.target, self.merge_values(iterable.data) if iterable.kind == "seq"
                                else _unknown(), env, path, depth)
                else:
                    if _truth(ev(node.test)) is False:
                        returns.extend(self.block(node.orelse, env, path, depth + 1))
                        continue
                returns.extend(self.block(node.body, env, path, depth + 1))
                for name in before.keys() | env.keys():
                    env[name] = _merge(before.get(name, _unknown()), env.get(name, _unknown()))
                returns.extend(self.block(node.orelse, env, path, depth + 1))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    value = ev(item.context_expr)
                    if item.optional_vars:
                        self.assign(item.optional_vars, value, env, path, depth)
                returns.extend(self.block(node.body, env, path, depth + 1))
            elif isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                branches = [(node.body, None), *((handler.body, handler.name) for handler in node.handlers)]
                snapshots = []
                for branch, exception_name in branches:
                    snapshot = copy.deepcopy(env)
                    if exception_name:
                        snapshot[exception_name] = _unknown("EXCEPTION_VALUE")
                    returns.extend(self.block(branch, snapshot, path, depth + 1))
                    snapshots.append(snapshot)
                for name in set().union(*(set(snapshot) for snapshot in snapshots)):
                    env[name] = self.merge_values([snapshot.get(name, _unknown()) for snapshot in snapshots])
                returns.extend(self.block(node.orelse + node.finalbody, env, path, depth + 1))
            elif isinstance(node, ast.Match):
                # Case dispatch/guards are outside the supported flow language.
                # Preserve independently visible case sinks while marking unknown.
                self.issue(path, node.lineno, "MATCH_CONTROL_FLOW_UNRESOLVED")
                ev(node.subject)
                branches = [copy.deepcopy(env)]
                for case in node.cases:
                    branch = copy.deepcopy(env)
                    for pattern in ast.walk(case.pattern):
                        name = getattr(pattern, "name", None)
                        rest = getattr(pattern, "rest", None)
                        if isinstance(name, str):
                            branch[name] = _unknown("PATTERN_BINDING")
                        if isinstance(rest, str):
                            branch[rest] = _unknown("PATTERN_BINDING")
                    if case.guard:
                        self.evaluate(case.guard, branch, path)
                    returns.extend(self.block(case.body, branch, path, depth + 1))
                    branches.append(branch)
                for name in set().union(*(set(branch) for branch in branches)):
                    env[name] = self.merge_values([branch.get(name, _unknown()) for branch in branches])
            elif isinstance(node, ast.Assert):
                truth = _truth(ev(node.test))
                if truth is not True and node.msg:
                    ev(node.msg)
                if truth is False:
                    break
                if truth is None:
                    self.issue(path, node.lineno, "ASSERT_CONTROL_FLOW_UNRESOLVED")
            elif isinstance(node, (ast.Break, ast.Continue)):
                self.issue(path, node.lineno, "LOOP_CONTROL_FLOW_UNRESOLVED")
                break
            elif isinstance(node, ast.Pass):
                continue
            elif isinstance(node, ast.Raise):
                if node.exc:
                    ev(node.exc)
                break
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    env[name] = _unknown("NONLOCAL_MUTATION_UNRESOLVED")
                self.issue(path, node.lineno, "NONLOCAL_MUTATION_UNRESOLVED")
            else:
                # Future statement forms must never disappear into a clean scan.
                self.issue(path, getattr(node, "lineno", 1), "UNSUPPORTED_STATEMENT")
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        ev(child)
        return returns


def analyze_python_launches(sources: Mapping[str, str]) -> PythonLaunchAnalysis:
    """Analyze selected Python source text without filesystem/import execution.

    The caller owns source selection, path privacy/aliasing, and result rendering.
    Every selected syntax error or hard bound produces an explicit issue. Import
    resolution never searches the filesystem or fetches an unselected module.
    """
    analyzer = _Analyzer()
    total_bytes = 0
    try:
        items = sorted(sources.items())
        analyzer.default_path = items[0][0] if items else ""
        if len(items) > MAX_SOURCE_FILES:
            analyzer.issue("", 1, "SOURCE_FILE_LIMIT")
            items = []
        for path, source in items:
            if not isinstance(path, str) or not isinstance(source, str):
                analyzer.issue("", 1, "SOURCE_TYPE_UNSUPPORTED")
                continue
            normalized = PurePosixPath(path)
            if normalized.is_absolute() or ".." in normalized.parts or normalized.suffix != ".py":
                analyzer.issue(path, 1, "SOURCE_PATH_UNSUPPORTED")
                continue
            total_bytes += len(source.encode("utf-8", errors="surrogatepass"))
            if total_bytes > MAX_SOURCE_BYTES:
                analyzer.issue(path, 1, "SOURCE_BYTE_LIMIT")
                break
            try:
                tree = ast.parse(source, filename="<selected-python>")
            except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
                line = getattr(error, "lineno", 1)
                analyzer.issue(path, line if type(line) is int else 1, "PYTHON_SYNTAX_UNSUPPORTED")
                continue
            count = sum(1 for _ in ast.walk(tree))
            analyzer.nodes += count
            if analyzer.nodes > MAX_AST_NODES:
                analyzer.issue(path, 1, "AST_NODE_LIMIT")
                break
            name = ".".join(normalized.with_suffix("").parts)
            if name.startswith("src."):
                name = name[4:]
            if name.endswith(".__init__"):
                name = name[:-9]
            analyzer.modules[path] = _Module(path, name, tree)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    analyzer.functions.append(_Function(path, node))
        for module in analyzer.modules.values():
            analyzer.load(module)
        # Analyze each source body as a possible entry point, with symbolic inputs.
        for function in analyzer.functions:
            symbolic = {argument.arg: _unknown() for argument in [*function.node.args.posonlyargs,
                        *function.node.args.args, *function.node.args.kwonlyargs]}
            # Entry-point bodies are independent possible executions. A failed
            # symbolic entry must not mutate the next entry's namespace model.
            namespaces = set(analyzer.invalidated_namespaces)
            try:
                analyzer.invoke(function, [], symbolic, function.path, function.node.lineno)
            finally:
                analyzer.invalidated_namespaces = namespaces
        for path, line, origins in analyzer.builders:
            remaining = set(origins) - analyzer.resolved_origins
            if remaining:
                analyzer.finding(path, line, "PYTHON_COMMAND_BUILDER_UNRESOLVED", remaining)
        if analyzer.output_limited:
            analyzer.issue("", 1, "OUTPUT_LIMIT")
    except _Limit:
        analyzer.issue("", 1, "EVALUATION_STEP_LIMIT")
    except _ValueLimit:
        analyzer.issue("", 1, "COLLECTION_VALUE_LIMIT")
    except _RecoveryLimit:
        # The source-local issue was recorded before abandoning partial work.
        pass
    except (RecursionError, MemoryError):
        analyzer.issue("", 1, "ANALYSIS_RESOURCE_LIMIT")
    # Sorting and de-duplication use only stable locations and fixed vocabulary.
    findings = sorted(analyzer.findings, key=lambda item: (item["path"], item["line"], item["context"],
                                                          str(item["related_locations"])))
    issues = sorted(analyzer.issues, key=lambda item: (item["path"], item["line"], item["code"]))
    return PythonLaunchAnalysis(findings, issues, {
        "files_selected": len(sources), "files_parsed": len(analyzer.modules),
        "source_bytes": total_bytes, "ast_nodes": analyzer.nodes,
        "evaluation_steps": analyzer.steps, "process_sinks": len(analyzer.sinks),
    })
