"""Bounded Python source-to-sink security review, without target execution.

The abstract interpreter resolves a deliberately small set of APIs.  A finding
is a possible source flow and never a demonstrated exploit, authentication
decision, or proof of runtime reachability.  Unknown transforms retain their
inputs and produce coverage issues; arbitrary function arguments are not
invented sources.  Every exported observation uses fixed vocabulary and source
locations, never source text, identifiers, credential values, or exception text.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any


RULES = {
    "WT-CODE-001": {"title": "Untrusted input reaches shell command text", "cwe": "CWE-78", "potential_severity": "HIGH"},
    "WT-CODE-002": {"title": "Untrusted input reaches dynamic Python execution", "cwe": "CWE-95", "potential_severity": "HIGH"},
    "WT-CODE-003": {"title": "Untrusted input reaches SQL query text", "cwe": "CWE-89", "potential_severity": "HIGH"},
    "WT-CODE-004": {"title": "Untrusted input reaches an outbound request URL", "cwe": "CWE-918", "potential_severity": "HIGH"},
    "WT-CODE-005": {"title": "Untrusted input reaches unsafe deserialization", "cwe": "CWE-502", "potential_severity": "HIGH"},
}
LIMITS = {
    "source_files": 64, "source_bytes": 2 * 1024 * 1024,
    "ast_nodes": 60000, "eval_steps": 120000, "call_depth": 8,
    "expression_depth": 48, "value_items": 128, "flows_per_value": 16,
    "trace_locations": 64, "findings": 256, "issues": 256,
}
SOURCE_KINDS = frozenset({"CONSOLE_INPUT", "PROCESS_ARGUMENT", "HTTP_REQUEST"})
SINK_KINDS = frozenset({"SHELL_COMMAND", "DYNAMIC_CODE", "SQL_QUERY", "HTTP_URL", "UNSAFE_DESERIALIZATION"})
TRACE_KINDS = frozenset({"SOURCE", "ASSIGNMENT", "TRANSFORM", "CALL_ARGUMENT", "RETURN", "SINK"})
ISSUE_CODES = frozenset({
    "SYNTAX_ERROR", "SOURCE_LIMIT", "AST_LIMIT", "STEP_LIMIT", "CALL_DEPTH_LIMIT",
    "EXPRESSION_DEPTH_LIMIT", "VALUE_LIMIT", "FLOW_LIMIT", "TRACE_LIMIT", "OUTPUT_LIMIT",
    "UNRESOLVED_IMPORT", "IMPORT_CYCLE", "AMBIGUOUS_MODULE", "UNRESOLVED_CALL",
    "UNRESOLVED_SINK_INPUT", "UNRESOLVED_SHELL_MODE", "UNRESOLVED_YAML_LOADER",
    "UNSUPPORTED_PROCESS_ARGUMENT_SHAPE", "UNSUPPORTED_INTERPRETER_COMMAND",
    "UNSUPPORTED_SYNTAX", "UNSUPPORTED_CLASS", "UNSUPPORTED_DECORATOR",
    "LOOP_FLOW_APPROXIMATION", "EXCEPTION_FLOW_APPROXIMATION", "UNSUPPORTED_MUTATION",
    "UNMODELED_SANITIZER", "UNBOUND_PARAMETER_AT_SINK", "CALL_BINDING_UNRESOLVED",
})
COUNTER_NAMES = frozenset({"files_selected", "files_parsed", "source_bytes", "ast_nodes", "eval_steps", "functions_analyzed", "sinks_considered"})

_EXTERNAL_ROOTS = frozenset({"ast", "asyncio", "builtins", "flask", "json", "os", "pickle", "requests", "shlex", "sqlite3", "subprocess", "sys", "urllib", "yaml"})
_BUILTINS = frozenset({"input", "eval", "exec", "compile", "str", "bytes", "int", "float", "bool", "len", "list", "tuple", "set", "dict", "open", "print", "range"})
_PROCESS = frozenset({"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "asyncio.create_subprocess_exec"})
_SHELL = frozenset({"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"})
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_STRING_METHODS = frozenset({"encode", "decode", "strip", "lstrip", "rstrip", "lower", "upper", "casefold", "replace", "removeprefix", "removesuffix", "format", "format_map", "join", "split", "rsplit"})


@dataclass(frozen=True)
class PythonSecurityAnalysis:
    findings: list[dict[str, Any]]
    issues: list[dict[str, Any]]
    counters: dict[str, int]


@dataclass(frozen=True)
class _Flow:
    source_kind: str
    trace: tuple[tuple[str, int, str], ...]


@dataclass
class _Value:
    kind: str = "unknown"
    data: Any = None
    flows: tuple[_Flow, ...] = ()
    uncertain: bool = True
    parameter: bool = False
    mutable_sequence: bool = True


@dataclass
class _Function:
    path: str
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
    closure: dict[str, _Value] | None = None
    defaults: tuple[_Value, ...] = ()
    kw_defaults: dict[str, _Value] = field(default_factory=dict)


@dataclass
class _Module:
    path: str
    name: str
    node: ast.Module
    env: dict[str, _Value] = field(default_factory=dict)
    loading: bool = False
    loaded: bool = False


class _Limit(Exception):
    pass


def _literal(value: Any) -> _Value:
    return _Value("literal", value, uncertain=False)


def _reference(name: str) -> _Value:
    return _Value("reference", name, uncertain=False)


def _truth(value: _Value) -> bool | None:
    if value.kind == "literal":
        return bool(value.data)
    if value.kind in {"sequence", "record"}:
        return bool(value.data)
    return None


def _local_names(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    result = {a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]}
    if node.args.vararg:
        result.add(node.args.vararg.arg)
    if node.args.kwarg:
        result.add(node.args.kwarg.arg)
    pending = list(node.body) if not isinstance(node, ast.Lambda) else [node.body]
    while pending:
        item = pending.pop()
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            result.add(item.name)
            continue
        if isinstance(item, ast.Lambda):
            continue
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
            result.add(item.id)
        elif isinstance(item, (ast.Import, ast.ImportFrom)):
            result.update(a.asname or a.name.split(".")[0] for a in item.names)
        elif isinstance(item, ast.ExceptHandler) and item.name:
            result.add(item.name)
        pending.extend(ast.iter_child_nodes(item))
    return result


class _Analyzer:
    def __init__(self, sources: Mapping[str, str]):
        self.sources = dict(sources)
        self.modules: dict[str, _Module] = {}
        self.names: dict[str, str | None] = {}
        self.findings: dict[tuple[Any, ...], dict[str, Any]] = {}
        self.issues: set[tuple[str, int, str]] = set()
        self.functions: list[_Function] = []
        self.counters = {name: 0 for name in COUNTER_NAMES}
        self.counters["files_selected"] = len(sources)
        self.counters["source_bytes"] = sum(len(text.encode("utf-8")) for text in sources.values())
        self.call_depth = 0
        self.expression_depth = 0
        self.active_functions: list[_Function] = []

    def issue(self, path: str, node: ast.AST | int, reason: str) -> None:
        line = node if isinstance(node, int) else getattr(node, "lineno", 1)
        line = max(1, min(line, self.sources[path].count("\n") + 1))
        item = (path, line, reason)
        if len(self.issues) < LIMITS["issues"]:
            self.issues.add(item)
        elif not any(x[2] == "OUTPUT_LIMIT" for x in self.issues):
            self.issues.discard(max(self.issues))
            self.issues.add((path, line, "OUTPUT_LIMIT"))

    def step(self, path: str, node: ast.AST) -> None:
        if self.counters["eval_steps"] >= LIMITS["eval_steps"]:
            self.issue(path, node, "STEP_LIMIT")
            raise _Limit
        self.counters["eval_steps"] += 1

    def combine(self, values: list[_Value] | tuple[_Value, ...], path: str, node: ast.AST,
                *, kind: str = "data", data: Any = None, mutable_sequence: bool = True) -> _Value:
        chosen: dict[tuple[str, str, int], _Flow] = {}
        # Container aliases share their contents, not cached aggregate flow.
        # Re-read bounded contents after mutation to avoid stale-taint false
        # positives and lost-taint misses. Cycles are reported, never followed.
        pending = list(values)
        seen: set[int] = set()
        leaves: list[_Value] = []
        while pending and len(seen) < LIMITS["value_items"]:
            value = pending.pop()
            if id(value) in seen:
                continue
            seen.add(id(value))
            if value.kind == "sequence":
                pending.extend(value.data)
            elif value.kind == "record":
                pending.extend(value.data.values())
            else:
                leaves.append(value)
        if pending:
            self.issue(path, node, "VALUE_LIMIT")
        for value in leaves:
            for flow in value.flows:
                key = (flow.source_kind, flow.trace[0][0], flow.trace[0][1])
                old = chosen.get(key)
                if old is None or (len(flow.trace), flow.trace) < (len(old.trace), old.trace):
                    chosen[key] = flow
        if len(chosen) > LIMITS["flows_per_value"]:
            self.issue(path, node, "FLOW_LIMIT")
        flows = tuple(chosen[k] for k in sorted(chosen)[:LIMITS["flows_per_value"]])
        return _Value(kind, data, flows, bool(pending) or any(v.uncertain for v in leaves), any(v.parameter for v in leaves), mutable_sequence)

    def refresh(self, value: _Value, path: str, node: ast.AST) -> _Value:
        if value.kind in {"sequence", "record"}:
            summary = self.combine([value], path, node)
            value.flows, value.uncertain, value.parameter = summary.flows, summary.uncertain, summary.parameter
        return value

    @staticmethod
    def clone_env(env: dict[str, _Value]) -> dict[str, _Value]:
        """Copy abstract mutable containers while retaining alias identities."""
        memo: dict[int, _Value] = {}
        containers: dict[int, Any] = {}

        def clone(value: _Value) -> _Value:
            if id(value) in memo:
                return memo[id(value)]
            result = _Value(value.kind, value.data, value.flows, value.uncertain, value.parameter, value.mutable_sequence)
            memo[id(value)] = result
            if value.kind == "sequence":
                if id(value.data) not in containers:
                    items: list[_Value] = []
                    containers[id(value.data)] = items
                    items.extend(clone(item) for item in value.data)
                result.data = containers[id(value.data)]
            elif value.kind == "record":
                if id(value.data) not in containers:
                    record: dict[Any, _Value] = {}
                    containers[id(value.data)] = record
                    record.update({key: clone(item) for key, item in value.data.items()})
                result.data = containers[id(value.data)]
            elif value.kind == "method":
                result.data = (clone(value.data[0]), value.data[1])
            return result

        return {key: clone(value) for key, value in env.items()}

    def mark(self, value: _Value, path: str, node: ast.AST, kind: str) -> _Value:
        if not value.flows:
            return value
        point = (path, getattr(node, "lineno", 1), kind)
        flows = []
        for flow in value.flows:
            if flow.trace[-1] == point:
                flows.append(flow)
            elif len(flow.trace) >= LIMITS["trace_locations"] - 1:
                self.issue(path, node, "TRACE_LIMIT")
                # Preserve both the source and newest operation.  This is a
                # bounded partial witness, explicitly qualified by the issue.
                flows.append(_Flow(flow.source_kind, flow.trace[:LIMITS["trace_locations"] - 2] + (point,)))
            else:
                flows.append(_Flow(flow.source_kind, flow.trace + (point,)))
        return _Value(value.kind, value.data, tuple(flows), value.uncertain, value.parameter, value.mutable_sequence)

    def source(self, path: str, node: ast.AST, kind: str) -> _Value:
        return _Value("data", flows=(_Flow(kind, ((path, node.lineno, "SOURCE"),)),), uncertain=False)

    def merge(self, a: _Value, b: _Value, path: str, node: ast.AST) -> _Value:
        if a is b:
            return a
        if a.kind == b.kind and a.kind in {"literal", "reference", "module", "connection", "cursor", "http_session"} and a.data == b.data:
            return self.combine([a, b], path, node, kind=a.kind, data=a.data)
        if a.kind == b.kind == "function" and a.data is b.data:
            return a
        if a.kind == b.kind == "sequence" and len(a.data) == len(b.data) and a.mutable_sequence == b.mutable_sequence:
            items = [self.merge(x, y, path, node) for x, y in zip(a.data, b.data)]
            return self.combine(items, path, node, kind="sequence", data=items, mutable_sequence=a.mutable_sequence)
        if a.kind == b.kind == "record" and set(a.data) == set(b.data):
            items = {key: self.merge(a.data[key], b.data[key], path, node) for key in a.data}
            return self.combine(list(items.values()), path, node, kind="record", data=items)
        return self.combine([a, b], path, node)

    def merge_envs(self, envs: list[dict[str, _Value]], path: str, node: ast.AST) -> dict[str, _Value]:
        if not envs:
            return {}
        result = dict(envs[0])
        for env in envs[1:]:
            merged: dict[str, _Value] = {}
            aliases: dict[tuple[Any, ...], _Value] = {}
            for key in sorted(result.keys() | env.keys()):
                left, right = result.get(key, _Value()), env.get(key, _Value())
                signature = (left.kind, id(left.data), right.kind, id(right.data))
                aliased = left.kind == right.kind and left.kind in {"sequence", "record"}
                if aliased and signature in aliases:
                    merged[key] = aliases[signature]
                else:
                    merged[key] = self.merge(left, right, path, node)
                    if aliased:
                        aliases[signature] = merged[key]
            result = merged
        return result

    def add_finding(self, rule: str, sink: str, value: _Value, path: str, node: ast.AST) -> None:
        value = self.refresh(value, path, node)
        self.counters["sinks_considered"] += 1
        if value.uncertain:
            self.issue(path, node, "UNBOUND_PARAMETER_AT_SINK" if value.parameter else "UNRESOLVED_SINK_INPUT")
        for flow in value.flows:
            key = (rule, path, node.lineno, flow.source_kind, flow.trace[0][0], flow.trace[0][1])
            trace = flow.trace + ((path, node.lineno, "SINK"),)
            finding = {"rule_id": rule, "path": path, "line": node.lineno,
                       "source_kind": flow.source_kind, "sink_kind": sink,
                       "trace": [{"path": p, "line": line, "kind": kind} for p, line, kind in trace]}
            old = self.findings.get(key)
            if old is not None:
                if len(trace) < len(old["trace"]):
                    self.findings[key] = finding
            elif len(self.findings) < LIMITS["findings"]:
                self.findings[key] = finding
            else:
                self.issue(path, node, "OUTPUT_LIMIT")

    def parse(self) -> None:
        used = 0
        for index, (path, text) in enumerate(sorted(self.sources.items())):
            size = len(text.encode("utf-8"))
            if index >= LIMITS["source_files"] or used + size > LIMITS["source_bytes"]:
                self.issue(path, 1, "SOURCE_LIMIT")
                continue
            used += size
            try:
                node = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
                self.issue(path, getattr(error, "lineno", 1) or 1, "SYNTAX_ERROR")
                continue
            count = sum(1 for _ in ast.walk(node))
            if self.counters["ast_nodes"] + count > LIMITS["ast_nodes"]:
                self.issue(path, 1, "AST_LIMIT")
                continue
            self.counters["ast_nodes"] += count
            self.counters["files_parsed"] += 1
            parts = list(PurePosixPath(path).with_suffix("").parts)
            if parts and parts[-1] == "__init__":
                parts.pop()
            name = ".".join(parts)
            module = _Module(path, name, node)
            self.modules[path] = module
            aliases = {name}
            if parts and parts[0] == "src":
                aliases.add(".".join(parts[1:]))
            for alias in aliases:
                if alias in self.names and self.names[alias] != path:
                    self.names[alias] = None
                    self.issue(path, 1, "AMBIGUOUS_MODULE")
                else:
                    self.names[alias] = path

    def load(self, path: str) -> _Module:
        module = self.modules[path]
        if module.loading:
            self.issue(path, 1, "IMPORT_CYCLE")
            return module
        if not module.loaded:
            module.loading = True
            try:
                env, _, _ = self.block(module.node.body, module.env, path)
                module.env = env
            except (_Limit, RecursionError):
                self.issue(path, 1, "STEP_LIMIT")
            finally:
                module.loading = False
                module.loaded = True
        return module

    def imported(self, name: str, path: str, node: ast.AST) -> _Value:
        if name in self.names:
            target = self.names[name]
            if target is None:
                self.issue(path, node, "AMBIGUOUS_MODULE")
                return _Value()
            self.load(target)
            return _Value("module", target, uncertain=False)
        if any(key.startswith(name + ".") for key in self.names):
            return _reference(name)
        if name.split(".")[0] not in _EXTERNAL_ROOTS:
            self.issue(path, node, "UNRESOLVED_IMPORT")
        return _reference(name)

    def attribute(self, value: _Value, name: str, path: str, node: ast.AST) -> _Value:
        if value.kind == "module":
            module = self.load(value.data)
            if name in module.env:
                return module.env[name]
            full = module.name + "." + name
            if full in self.names:
                return self.imported(full, path, node)
            self.issue(path, node, "UNRESOLVED_IMPORT")
            return _Value()
        if value.kind == "reference":
            full = value.data + "." + name
            if full in self.names:
                return self.imported(full, path, node)
            if full == "sys.argv":
                return self.source(path, node, "PROCESS_ARGUMENT")
            if full in {"flask.request.args", "flask.request.form", "flask.request.values", "flask.request.data", "flask.request.json", "flask.request.stream"}:
                return self.source(path, node, "HTTP_REQUEST")
            return _reference(full)
        if value.kind == "record" and name in value.data:
            return value.data[name]
        return _Value("method", (value, name), value.flows, value.uncertain, value.parameter)

    def expression(self, node: ast.AST | None, env: dict[str, _Value], path: str) -> _Value:
        if node is None:
            return _literal(None)
        self.step(path, node)
        self.expression_depth += 1
        try:
            if self.expression_depth > LIMITS["expression_depth"]:
                self.issue(path, node, "EXPRESSION_DEPTH_LIMIT")
                return _Value()
            return self._expression(node, env, path)
        finally:
            self.expression_depth -= 1

    def _expression(self, node: ast.AST, env: dict[str, _Value], path: str) -> _Value:
        if isinstance(node, ast.Constant):
            return _literal(node.value)
        if isinstance(node, ast.Name):
            return self.refresh(env.get(node.id, _reference("builtins." + node.id) if node.id in _BUILTINS else _Value()), path, node)
        if isinstance(node, ast.Attribute):
            return self.attribute(self.expression(node.value, env, path), node.attr, path, node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items: list[_Value] = []
            for child in node.elts[:LIMITS["value_items"]]:
                value = self.expression(child.value if isinstance(child, ast.Starred) else child, env, path)
                if isinstance(child, ast.Starred) and value.kind == "sequence":
                    items.extend(value.data)
                else:
                    items.append(value)
            if len(node.elts) > LIMITS["value_items"] or len(items) > LIMITS["value_items"]:
                self.issue(path, node, "VALUE_LIMIT")
                items = items[:LIMITS["value_items"]]
            return self.combine(items, path, node, kind="sequence", data=items, mutable_sequence=isinstance(node, ast.List))
        if isinstance(node, ast.Dict):
            items: dict[Any, _Value] = {}
            others: list[_Value] = []
            for key, child in list(zip(node.keys, node.values))[:LIMITS["value_items"]]:
                value = self.expression(child, env, path)
                name = self.expression(key, env, path)
                if key is None and value.kind == "record":
                    items.update(value.data)
                elif name.kind == "literal" and isinstance(name.data, (str, int, bool, type(None))):
                    items[name.data] = value
                else:
                    others.extend([name, value])
            if len(node.keys) > LIMITS["value_items"]:
                self.issue(path, node, "VALUE_LIMIT")
            if others:
                return self.combine([*items.values(), *others], path, node)
            return self.combine(list(items.values()), path, node, kind="record", data=items)
        if isinstance(node, ast.Subscript):
            value = self.expression(node.value, env, path)
            if isinstance(node.slice, ast.Slice):
                lower = self.expression(node.slice.lower, env, path)
                upper = self.expression(node.slice.upper, env, path)
                step = self.expression(node.slice.step, env, path)
                if value.kind == "sequence" and lower.kind == upper.kind == step.kind == "literal" and all(type(x.data) in {int, type(None)} for x in (lower, upper, step)) and step.data != 0:
                    items = value.data[slice(lower.data, upper.data, step.data)]
                    return self.combine(items, path, node, kind="sequence", data=items, mutable_sequence=value.mutable_sequence)
                if value.kind == "sequence":
                    self.issue(path, node, "UNSUPPORTED_SYNTAX")
                return self.mark(value, path, node, "TRANSFORM")
            key = self.expression(node.slice, env, path)
            if value.kind == "sequence" and key.kind == "literal" and type(key.data) is int:
                try:
                    return value.data[key.data]
                except IndexError:
                    return _Value()
            if value.kind == "record" and key.kind == "literal" and isinstance(key.data, (str, int, bool, type(None))):
                return value.data.get(key.data, _Value())
            return self.mark(value, path, node, "TRANSFORM")
        if isinstance(node, ast.BinOp):
            left, right = self.expression(node.left, env, path), self.expression(node.right, env, path)
            if isinstance(node.op, ast.Add) and left.kind == right.kind == "literal" and type(left.data) is type(right.data) and isinstance(left.data, (str, bytes)):
                if len(left.data) + len(right.data) <= LIMITS["source_bytes"]:
                    return _literal(left.data + right.data)
                self.issue(path, node, "VALUE_LIMIT")
            if isinstance(node.op, ast.Add) and left.kind == right.kind == "sequence":
                items = left.data + right.data
                if len(items) > LIMITS["value_items"]:
                    self.issue(path, node, "VALUE_LIMIT")
                    items = items[:LIMITS["value_items"]]
                return self.combine(items, path, node, kind="sequence", data=items, mutable_sequence=left.mutable_sequence)
            return self.mark(self.combine([left, right], path, node), path, node, "TRANSFORM")
        if isinstance(node, ast.JoinedStr):
            return self.mark(self.combine([self.expression(x, env, path) for x in node.values], path, node), path, node, "TRANSFORM")
        if isinstance(node, ast.FormattedValue):
            return self.expression(node.value, env, path)
        if isinstance(node, ast.UnaryOp):
            value = self.expression(node.operand, env, path)
            if isinstance(node.op, ast.Not):
                truth = _truth(value)
                return _literal(not truth) if truth is not None else _Value("data", uncertain=False)
            if value.kind == "literal" and type(value.data) in {int, float, complex}:
                if isinstance(node.op, ast.USub):
                    return _literal(-value.data)
                if isinstance(node.op, ast.UAdd):
                    return value
                if isinstance(node.op, ast.Invert) and type(value.data) is int:
                    return _literal(~value.data)
            return self.mark(value, path, node, "TRANSFORM")
        if isinstance(node, ast.BoolOp):
            values = []
            unknown = False
            for item in node.values:
                value = self.expression(item, env, path)
                values.append(value)
                truth = _truth(value)
                if (isinstance(node.op, ast.And) and truth is False) or (isinstance(node.op, ast.Or) and truth is True):
                    return self.combine(values, path, node) if unknown else value
                unknown = unknown or truth is None
            if not unknown:
                return values[-1]
            return self.combine(values, path, node)
        if isinstance(node, ast.Compare):
            left = self.expression(node.left, env, path)
            known = True
            for operation, item in zip(node.ops, node.comparators):
                right = self.expression(item, env, path)
                result = None
                if left.kind == right.kind == "literal":
                    if isinstance(operation, ast.Eq):
                        result = left.data == right.data
                    elif isinstance(operation, ast.NotEq):
                        result = left.data != right.data
                    elif isinstance(operation, (ast.Is, ast.IsNot)) and (left.data is None or right.data is None or type(left.data) is type(right.data) is bool):
                        result = left.data is right.data
                        if isinstance(operation, ast.IsNot):
                            result = not result
                if result is False:
                    return _literal(False)
                known = known and result is True
                left = right
            if known:
                return _literal(True)
            return _Value("data", uncertain=False)
        if isinstance(node, ast.IfExp):
            test = self.expression(node.test, env, path)
            truth = _truth(test)
            if truth is not None:
                return self.expression(node.body if truth else node.orelse, env, path)
            return self.merge(self.expression(node.body, env, path), self.expression(node.orelse, env, path), path, node)
        if isinstance(node, ast.NamedExpr):
            value = self.expression(node.value, env, path)
            self.assign(node.target, value, env, path, node)
            return value
        if isinstance(node, ast.Lambda):
            return self.function(node, env, path)
        if isinstance(node, ast.Call):
            function = self.expression(node.func, env, path)
            args: list[_Value] = []
            for child in node.args:
                value = self.expression(child.value if isinstance(child, ast.Starred) else child, env, path)
                if isinstance(child, ast.Starred):
                    if value.kind == "sequence":
                        args.extend(value.data)
                    else:
                        self.issue(path, node, "CALL_BINDING_UNRESOLVED")
                        args.append(value)
                else:
                    args.append(value)
            kwargs = {}
            for item in node.keywords:
                value = self.expression(item.value, env, path)
                if item.arg:
                    kwargs[item.arg] = value
                elif value.kind == "record" and all(isinstance(x, str) for x in value.data):
                    kwargs.update(value.data)
                else:
                    self.issue(path, node, "CALL_BINDING_UNRESOLVED")
                    kwargs[None] = value
            return self.call(function, args, kwargs, path, node)
        if isinstance(node, (ast.Await, ast.Yield, ast.YieldFrom)):
            if not isinstance(node, ast.Await):
                self.issue(path, node, "UNSUPPORTED_SYNTAX")
            return self.expression(node.value, env, path)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            self.issue(path, node, "LOOP_FLOW_APPROXIMATION")
            local = dict(env)
            for generator in node.generators:
                value = self.expression(generator.iter, local, path)
                self.assign(generator.target, self.combine(value.data, path, node) if value.kind == "sequence" else value, local, path, node)
                for test in generator.ifs:
                    self.expression(test, local, path)
            value = self.expression(node.value if isinstance(node, ast.DictComp) else node.elt, local, path)
            return self.combine([value], path, node, kind="sequence", data=[value])
        self.issue(path, node, "UNSUPPORTED_SYNTAX")
        values = [self.expression(child, env, path) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        return self.combine([*values, _Value()], path, node)

    def function(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
                 env: dict[str, _Value], path: str) -> _Value:
        function = _Function(path, node, dict(env) if self.active_functions else None,
                             tuple(self.expression(x, env, path) for x in node.args.defaults),
                             {arg.arg: self.expression(value, env, path) for arg, value in zip(node.args.kwonlyargs, node.args.kw_defaults) if value is not None})
        self.functions.append(function)
        if not isinstance(node, ast.Lambda):
            for decorator in node.decorator_list:
                name = decorator.func if isinstance(decorator, ast.Call) else decorator
                resolved = self.expression(name, env, path)
                if not (resolved.kind == "reference" and resolved.data.endswith((".route", ".get", ".post"))):
                    self.issue(path, decorator, "UNSUPPORTED_DECORATOR")
        return _Value("function", function, uncertain=False)

    def invoke(self, function: _Function, args: list[_Value], kwargs: dict[Any, _Value],
               path: str, node: ast.AST, *, baseline: bool = False) -> _Value:
        if self.call_depth >= LIMITS["call_depth"] or any(function.path == active.path and function.node is active.node for active in self.active_functions):
            self.issue(path, node, "CALL_DEPTH_LIMIT")
            return self.combine([*args, *kwargs.values(), _Value()], path, node)
        self.counters["functions_analyzed"] += 1
        parameters = [*function.node.args.posonlyargs, *function.node.args.args]
        bound: dict[str, _Value] = {name: _Value(parameter=True) for name in _local_names(function.node)}
        for index, parameter in enumerate(parameters):
            if index < len(args):
                value = args[index]
            elif parameter.arg in kwargs and parameter not in function.node.args.posonlyargs:
                value = kwargs[parameter.arg]
            elif index >= len(parameters) - len(function.defaults):
                value = function.defaults[index - (len(parameters) - len(function.defaults))]
            else:
                value = _Value(parameter=True)
                if not baseline:
                    self.issue(path, node, "CALL_BINDING_UNRESOLVED")
            bound[parameter.arg] = self.mark(value, function.path, parameter, "CALL_ARGUMENT")
        for parameter in function.node.args.kwonlyargs:
            value = kwargs.get(parameter.arg, function.kw_defaults.get(parameter.arg, _Value(parameter=True)))
            if parameter.arg not in kwargs and parameter.arg not in function.kw_defaults and not baseline:
                self.issue(path, node, "CALL_BINDING_UNRESOLVED")
            bound[parameter.arg] = self.mark(value, function.path, parameter, "CALL_ARGUMENT")
        extra = args[len(parameters):]
        if function.node.args.vararg:
            bound[function.node.args.vararg.arg] = self.combine(extra, path, node, kind="sequence", data=extra)
        elif extra:
            self.issue(path, node, "CALL_BINDING_UNRESOLVED")
        remaining = {key: value for key, value in kwargs.items() if key not in {p.arg for p in [*parameters, *function.node.args.kwonlyargs]}}
        if function.node.args.kwarg:
            bound[function.node.args.kwarg.arg] = self.combine(list(remaining.values()), path, node, kind="record", data=remaining)
        elif remaining:
            self.issue(path, node, "CALL_BINDING_UNRESOLVED")
        env = dict(self.modules[function.path].env)
        if function.closure:
            env.update(function.closure)
        env.update(bound)
        if baseline:
            env = self.clone_env(env)
        self.active_functions.append(function)
        self.call_depth += 1
        try:
            if isinstance(function.node, ast.Lambda):
                return self.mark(self.expression(function.node.body, env, function.path), function.path, function.node, "RETURN")
            _, returned, fallthrough = self.block(function.node.body, env, function.path)
            if fallthrough:
                returned.append(_literal(None))
            if not returned:
                return _literal(None)
            value = returned[0]
            for other in returned[1:]:
                value = self.merge(value, other, path, node)
            return value
        finally:
            self.call_depth -= 1
            self.active_functions.pop()

    @staticmethod
    def argument(args: list[_Value], kwargs: dict[Any, _Value], index: int, *names: str) -> _Value:
        if index < len(args):
            return args[index]
        for name in names:
            if name in kwargs:
                return kwargs[name]
        return _Value()

    def call(self, function: _Value, args: list[_Value], kwargs: dict[Any, _Value],
             path: str, node: ast.AST) -> _Value:
        if function.kind == "function":
            return self.invoke(function.data, args, kwargs, path, node)
        values = [*args, *kwargs.values()]
        first = self.argument(args, kwargs, 0)
        if function.kind == "method":
            receiver, method = function.data
            if receiver.kind in {"connection", "cursor"}:
                if method == "cursor":
                    return _Value("cursor", uncertain=False)
                if method in {"execute", "executemany", "executescript"}:
                    query = self.argument(args, kwargs, 0, "sql", "sql_script")
                    self.add_finding("WT-CODE-003", "SQL_QUERY", query, path, node)
                    return _Value("cursor", uncertain=False)
            if receiver.kind == "http_session" and method in _HTTP_METHODS | {"request"}:
                index = 1 if method == "request" else 0
                self.add_finding("WT-CODE-004", "HTTP_URL", self.argument(args, kwargs, index, "url"), path, node)
                return _Value()
            if method == "get":
                if receiver.kind == "record" and first.kind == "literal" and isinstance(first.data, (str, int, bool, type(None))):
                    return receiver.data.get(first.data, args[1] if len(args) > 1 else _literal(None))
                if receiver.uncertain or receiver.parameter:
                    self.issue(path, node, "UNRESOLVED_CALL")
                return self.mark(self.combine([receiver, *values], path, node), path, node, "TRANSFORM")
            if method in _STRING_METHODS:
                if receiver.uncertain or receiver.parameter:
                    self.issue(path, node, "UNRESOLVED_CALL")
                return self.mark(self.combine([receiver, *values], path, node), path, node, "TRANSFORM")
            if receiver.kind == "sequence" and method in {"append", "extend", "insert"}:
                if not receiver.mutable_sequence:
                    self.issue(path, node, "UNSUPPORTED_MUTATION")
                    return _Value()
                value = args[1] if method == "insert" and len(args) > 1 else first
                added = value.data if method == "extend" and value.kind == "sequence" else [value]
                if method == "insert":
                    if first.kind == "literal" and type(first.data) is int and len(args) > 1:
                        receiver.data.insert(first.data, value)
                    else:
                        self.issue(path, node, "UNSUPPORTED_MUTATION")
                        receiver.data.extend(added)
                else:
                    receiver.data.extend(added)
                if len(receiver.data) > LIMITS["value_items"]:
                    self.issue(path, node, "VALUE_LIMIT")
                    del receiver.data[LIMITS["value_items"]:]
                merged = self.combine(receiver.data, path, node)
                receiver.flows, receiver.uncertain = merged.flows, merged.uncertain
                return _literal(None)
            values = [receiver, *values]
        name = function.data if function.kind == "reference" else ""
        if name == "builtins.input":
            return self.source(path, node, "CONSOLE_INPUT")
        if name in {"flask.request.get_json", "flask.request.get_data"}:
            return self.source(path, node, "HTTP_REQUEST")
        if name in _SHELL:
            self.add_finding("WT-CODE-001", "SHELL_COMMAND", self.argument(args, kwargs, 0, "command", "cmd"), path, node)
            return _Value()
        if name in _PROCESS:
            command = self.argument(args, kwargs, 0, "args", "program")
            if name == "asyncio.create_subprocess_exec":
                command = self.combine(args, path, node, kind="sequence", data=args)
            shell = kwargs.get("shell", _literal(False))
            mode = _truth(shell)
            if mode is True:
                actual = command.data[0] if command.kind == "sequence" and command.data else command
                self.add_finding("WT-CODE-001", "SHELL_COMMAND", actual, path, node)
            elif mode is None:
                self.issue(path, node, "UNRESOLVED_SHELL_MODE")
            elif command.kind == "sequence" and command.data:
                executable = command.data[0]
                if executable.kind == "literal" and isinstance(executable.data, str):
                    base = PurePosixPath(executable.data).name
                    if base in {"sh", "bash", "dash", "zsh", "ksh"}:
                        if len(command.data) >= 3 and command.data[1].kind == "literal" and command.data[1].data in {"-c", "-lc"}:
                            self.add_finding("WT-CODE-001", "SHELL_COMMAND", command.data[2], path, node)
                        elif command.flows or command.uncertain:
                            self.issue(path, node, "UNSUPPORTED_INTERPRETER_COMMAND")
                    elif base in {"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "python", "python3"} and (command.flows or command.uncertain):
                        self.issue(path, node, "UNSUPPORTED_INTERPRETER_COMMAND")
                elif executable.flows or executable.uncertain:
                    self.issue(path, node, "UNSUPPORTED_PROCESS_ARGUMENT_SHAPE")
            elif command.flows or command.uncertain:
                self.issue(path, node, "UNSUPPORTED_PROCESS_ARGUMENT_SHAPE")
            return _Value()
        if name in {"builtins.eval", "builtins.exec"}:
            self.add_finding("WT-CODE-002", "DYNAMIC_CODE", self.argument(args, kwargs, 0, "source", "object"), path, node)
            return _Value()
        if name == "sqlite3.connect":
            return _Value("connection", uncertain=False)
        if name in {"requests.Session", "requests.sessions.Session"}:
            return _Value("http_session", uncertain=False)
        if name in {prefix + method for prefix in ("requests.", "requests.api.") for method in _HTTP_METHODS | {"request"}}:
            index = 1 if name.endswith(".request") else 0
            self.add_finding("WT-CODE-004", "HTTP_URL", self.argument(args, kwargs, index, "url"), path, node)
            return _Value()
        if name == "urllib.request.Request":
            return self.mark(self.argument(args, kwargs, 0, "url"), path, node, "TRANSFORM")
        if name == "urllib.request.urlopen":
            self.add_finding("WT-CODE-004", "HTTP_URL", self.argument(args, kwargs, 0, "url"), path, node)
            return _Value()
        if name in {"pickle.loads", "pickle.load", "yaml.unsafe_load", "yaml.unsafe_load_all"}:
            self.add_finding("WT-CODE-005", "UNSAFE_DESERIALIZATION", self.argument(args, kwargs, 0, "data", "file", "stream"), path, node)
            return self.mark(first, path, node, "TRANSFORM")
        if name in {"yaml.load", "yaml.load_all"}:
            loader = self.argument(args, kwargs, 1, "Loader")
            payload = self.argument(args, kwargs, 0, "stream")
            if loader.kind == "reference" and loader.data in {"yaml.Loader", "yaml.CLoader", "yaml.UnsafeLoader", "yaml.CUnsafeLoader"}:
                self.add_finding("WT-CODE-005", "UNSAFE_DESERIALIZATION", payload, path, node)
            elif not (loader.kind == "reference" and loader.data in {"yaml.SafeLoader", "yaml.CSafeLoader"}):
                self.issue(path, node, "UNRESOLVED_YAML_LOADER")
            return self.mark(payload, path, node, "TRANSFORM")
        if name in {"json.loads", "json.load", "yaml.safe_load", "yaml.safe_load_all", "ast.literal_eval", "builtins.str", "builtins.bytes", "builtins.compile"}:
            return self.mark(first, path, node, "TRANSFORM")
        if name in {"builtins.int", "builtins.float", "builtins.bool", "builtins.len"}:
            # Numeric conversion is not a universal sanitizer: a numeric
            # hostname can still select an internal address. Retain provenance
            # until there is a sound rule- and context-specific safety model.
            if name == "builtins.bool" and _truth(first) is not None:
                return _literal(_truth(first))
            if name == "builtins.len" and first.kind == "literal" and isinstance(first.data, (str, bytes)):
                return _literal(len(first.data))
            if first.flows:
                self.issue(path, node, "UNMODELED_SANITIZER")
            return self.mark(first, path, node, "TRANSFORM")
        if name in {"builtins.list", "builtins.tuple", "builtins.set"}:
            if first.kind == "sequence":
                items = list(first.data)
                return self.combine(items, path, node, kind="sequence", data=items, mutable_sequence=name == "builtins.list")
            return first if args else _Value("sequence", [], uncertain=False, mutable_sequence=name == "builtins.list")
        if name == "builtins.dict":
            if args and first.kind == "record":
                return first
            return self.combine(list(kwargs.values()), path, node, kind="record", data=dict(kwargs))
        if name in {"builtins.print", "builtins.range"}:
            return _Value("data", uncertain=False)
        if name == "shlex.quote":
            self.issue(path, node, "UNMODELED_SANITIZER")
            return self.mark(first, path, node, "TRANSFORM")
        if name == "flask.Flask":
            return _reference("flask.app")
        if name.startswith("flask.app.") and name.rsplit(".", 1)[-1] in {"route", "get", "post"}:
            return _reference(name)
        if any(value.flows or value.parameter for value in values):
            self.issue(path, node, "UNRESOLVED_CALL")
        result = self.combine([*values, _Value()], path, node)
        return self.mark(result, path, node, "TRANSFORM")

    def assign(self, target: ast.AST, value: _Value, env: dict[str, _Value], path: str, node: ast.AST) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = self.mark(value, path, node, "ASSIGNMENT")
        elif isinstance(target, (ast.Tuple, ast.List)):
            for index, child in enumerate(target.elts):
                selected = value.data[index] if value.kind == "sequence" and index < len(value.data) else value
                self.assign(child, selected, env, path, node)
        elif isinstance(target, ast.Subscript):
            container = self.expression(target.value, env, path)
            key = self.expression(target.slice, env, path)
            if container.kind == "record" and key.kind == "literal" and isinstance(key.data, (str, int, bool, type(None))):
                if key.data not in container.data and len(container.data) >= LIMITS["value_items"]:
                    self.issue(path, node, "VALUE_LIMIT")
                    return
                container.data[key.data] = value
                merged = self.combine(list(container.data.values()), path, node)
                container.flows, container.uncertain = merged.flows, merged.uncertain
            elif container.kind == "sequence" and container.mutable_sequence and key.kind == "literal" and type(key.data) is int and -len(container.data) <= key.data < len(container.data):
                container.data[key.data] = value
                merged = self.combine(container.data, path, node)
                container.flows, container.uncertain = merged.flows, merged.uncertain
            else:
                self.issue(path, node, "UNSUPPORTED_MUTATION")
        else:
            self.issue(path, node, "UNSUPPORTED_MUTATION")

    def refine(self, test: ast.AST, env: dict[str, _Value], truth: bool, path: str) -> None:
        """Narrow only explicit equality / finite literal membership guards."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            self.refine(test.operand, env, not truth, path)
            return
        if isinstance(test, ast.BoolOp):
            if (isinstance(test.op, ast.And) and truth) or (isinstance(test.op, ast.Or) and not truth):
                for child in test.values:
                    self.refine(child, env, truth, path)
            else:
                alternatives = []
                for child in test.values:
                    local = self.clone_env(env)
                    self.refine(child, local, truth, path)
                    alternatives.append(local)
                merged = self.merge_envs(alternatives, path, test)
                env.clear()
                env.update(merged)
            return
        if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and len(test.ops) == len(test.comparators) == 1):
            return
        operator = test.ops[0]
        other = test.comparators[0]
        positive = (isinstance(operator, (ast.Eq, ast.In)) and truth) or (isinstance(operator, (ast.NotEq, ast.NotIn)) and not truth)
        if not positive:
            return
        if isinstance(operator, (ast.Eq, ast.NotEq)) and isinstance(other, ast.Constant):
            env[test.left.id] = _literal(other.value)
        elif isinstance(operator, (ast.In, ast.NotIn)):
            allowed = env.get(other.id) if isinstance(other, ast.Name) else None
            if isinstance(other, (ast.List, ast.Tuple, ast.Set)) and all(isinstance(x, ast.Constant) for x in other.elts):
                allowed = _Value("sequence", [_literal(x.value) for x in other.elts], uncertain=False)
            if allowed is not None and allowed.kind == "sequence" and allowed.data and all(x.kind == "literal" for x in allowed.data):
                env[test.left.id] = _Value("data", uncertain=False)

    def block(self, nodes: list[ast.stmt], env: dict[str, _Value], path: str) -> tuple[dict[str, _Value], list[_Value], bool]:
        returned: list[_Value] = []
        for node in nodes:
            self.step(path, node)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                env[node.name] = self.function(node, env, path)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    value = self.imported(alias.name, path, node)
                    env[alias.asname or alias.name.split(".")[0]] = value if alias.asname or "." not in alias.name else _reference(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                name = node.module or ""
                if node.level:
                    parts = self.modules[path].name.split(".")
                    if not path.endswith("/__init__.py"):
                        parts.pop()
                    parts = parts[:max(0, len(parts) - node.level + 1)]
                    name = ".".join([*parts, *([name] if name else [])])
                module = self.imported(name, path, node)
                for alias in node.names:
                    if alias.name == "*":
                        self.issue(path, node, "UNRESOLVED_IMPORT")
                    else:
                        env[alias.asname or alias.name] = self.attribute(module, alias.name, path, node)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = self.expression(node.value, env, path)
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    self.assign(target, value, env, path, node)
            elif isinstance(node, ast.AugAssign):
                left, right = self.expression(node.target, env, path), self.expression(node.value, env, path)
                if isinstance(node.op, ast.Add) and left.kind == right.kind == "sequence":
                    # Python list += mutates the existing list, including all
                    # aliases. Bound before doubling potentially large values.
                    remaining = max(0, LIMITS["value_items"] - len(left.data))
                    if len(right.data) > remaining:
                        self.issue(path, node, "VALUE_LIMIT")
                    if left.mutable_sequence:
                        left.data.extend(right.data[:remaining])
                        value = self.refresh(left, path, node)
                    else:
                        items = left.data + right.data[:remaining]
                        value = self.combine(items, path, node, kind="sequence", data=items, mutable_sequence=False)
                else:
                    value = self.combine([left, right], path, node)
                self.assign(node.target, value, env, path, node)
            elif isinstance(node, ast.Expr):
                self.expression(node.value, env, path)
            elif isinstance(node, ast.Return):
                returned.append(self.mark(self.expression(node.value, env, path), path, node, "RETURN"))
                return env, returned, False
            elif isinstance(node, (ast.Raise, ast.Break, ast.Continue)):
                if isinstance(node, ast.Raise):
                    self.expression(node.exc, env, path)
                return env, returned, False
            elif isinstance(node, ast.If):
                truth = _truth(self.expression(node.test, env, path))
                branches = [(node.body, True), (node.orelse, False)] if truth is None else [(node.body if truth else node.orelse, truth)]
                survivors = []
                for branch, outcome in branches:
                    local = self.clone_env(env)
                    self.refine(node.test, local, outcome, path)
                    result, values, falls = self.block(branch, local, path)
                    returned.extend(values)
                    if falls:
                        survivors.append(result)
                if not survivors:
                    return env, returned, False
                env = self.merge_envs(survivors, path, node)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                value = self.expression(node.test if isinstance(node, ast.While) else node.iter, env, path)
                if isinstance(node, ast.While) and _truth(value) is False:
                    env, values, falls = self.block(node.orelse, env, path)
                    returned.extend(values)
                    if not falls:
                        return env, returned, False
                    continue
                self.issue(path, node, "LOOP_FLOW_APPROXIMATION")
                local = self.clone_env(env)
                if not isinstance(node, ast.While):
                    item = self.combine(value.data, path, node) if value.kind == "sequence" else value
                    self.assign(node.target, item, local, path, node)
                body_env, values, _ = self.block(node.body, local, path)
                returned.extend(values)
                env = self.merge_envs([env, body_env], path, node)
                env, values, falls = self.block(node.orelse, env, path)
                returned.extend(values)
                if not falls:
                    return env, returned, False
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    value = self.expression(item.context_expr, env, path)
                    if item.optional_vars:
                        self.assign(item.optional_vars, value, env, path, node)
                env, values, falls = self.block(node.body, env, path)
                returned.extend(values)
                if not falls:
                    return env, returned, False
            elif isinstance(node, (ast.Try, ast.TryStar)):
                self.issue(path, node, "EXCEPTION_FLOW_APPROXIMATION")
                survivors = []
                for branch in [node.body, *(handler.body for handler in node.handlers)]:
                    result, values, falls = self.block(branch, self.clone_env(env), path)
                    returned.extend(values)
                    if falls:
                        survivors.append(result)
                env = self.merge_envs(survivors or [env], path, node)
                env, values, falls = self.block([*node.orelse, *node.finalbody], env, path)
                returned.extend(values)
                if not survivors or not falls:
                    return env, returned, False
            elif isinstance(node, ast.ClassDef):
                self.issue(path, node, "UNSUPPORTED_CLASS")
                env[node.name] = _Value()
            elif isinstance(node, ast.Assert):
                # Assertions can be removed by Python optimization, so do not
                # treat them as authorization or sanitization evidence.
                self.expression(node.test, env, path)
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = _Value()
                    else:
                        self.issue(path, node, "UNSUPPORTED_MUTATION")
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.issue(path, node, "UNSUPPORTED_MUTATION")
            elif not isinstance(node, ast.Pass):
                self.issue(path, node, "UNSUPPORTED_SYNTAX")
        return env, returned, True

    def run(self) -> PythonSecurityAnalysis:
        self.parse()
        for path in sorted(self.modules):
            self.load(path)
        # Inspect function bodies as possible entry points, without inventing
        # taint for parameters.  Concrete local calls are also analyzed with
        # their actual abstract arguments above.
        initial_functions = list(self.functions)
        seen: set[tuple[str, int]] = set()
        for function in initial_functions:
            identity = (function.path, function.node.lineno)
            if identity in seen:
                continue
            seen.add(identity)
            try:
                self.invoke(function, [], {}, function.path, function.node, baseline=True)
            except (_Limit, RecursionError):
                self.issue(function.path, function.node, "STEP_LIMIT")
        findings = [self.findings[key] for key in sorted(self.findings)]
        issues = [{"path": path, "line": line, "reason": reason} for path, line, reason in sorted(self.issues)]
        return PythonSecurityAnalysis(findings, issues, dict(self.counters))


def analyze_python_security(sources: Mapping[str, str]) -> PythonSecurityAnalysis:
    """Review the supplied Python snapshot; never load target modules or code.

    Locations refer exclusively to keys in ``sources``.  Callers should apply
    descriptor-safe reads and bounded inventory selection before this pass.
    ``issues`` qualify analysis gaps; zero findings is not a security verdict.
    """
    return _Analyzer(sources).run()
