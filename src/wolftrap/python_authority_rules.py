"""Bounded Python authority-default patterns, without importing target code.

These AST patterns identify conditional review leads, not authorization failures
or reachable effects. They do not resolve imports, evaluate settings, follow
calls, or establish the listener's runtime interface or authentication policy.
Only fixed vocabulary and line numbers leave this module.
"""

from __future__ import annotations

import ast
from pathlib import Path


RULES = {
    "WT-EFFECT-014": "Optional owner or sender guard leaves missing configuration unguarded",
    "WT-EFFECT-015": "All-interface host and disabled-auth defaults coexist",
}

MAX_SOURCE_BYTES = 256 * 1024
MAX_AST_NODES = 50000
MAX_AST_DEPTH = 96
MAX_SIGNALS = 256
_UNSUPPORTED = "unsupported or out-of-bounds Python authority inspection"

_OWNER_NAMES = frozenset({
    "allowed_user_id", "allowed_sender_id", "allowed_owner_id", "owner_id",
    "authorized_user_id", "authorized_sender_id", "authorized_owner_id",
    "allowed_telegram_user_id", "expected_owner_id",
    "allowed_users", "allowed_user_ids", "allowed_senders", "allowed_sender_ids",
    "allowed_owners", "allowed_owner_ids", "authorized_users", "authorized_user_ids",
    "user_allowlist", "sender_allowlist", "owner_allowlist",
})
_SENDER_NAMES = frozenset({
    "user", "sender", "caller", "actor", "principal", "requester", "member",
    "user_id", "sender_id", "caller_id", "actor_id", "principal_id",
    "requester_id", "member_id", "author_id",
})
_SENDER_OBJECTS = frozenset({
    "user", "sender", "caller", "actor", "principal", "requester", "member",
    "author", "effective_user",
})
_HOST_NAMES = frozenset({
    "host", "bind_host", "listen_host", "server_host", "http_host", "api_host",
})
_AUTH_NAMES = frozenset({
    "auth_enabled", "authentication_enabled", "proxy_auth_enabled",
    "api_auth_enabled", "require_auth", "require_authentication",
    "auth_required", "authentication_required", "enable_auth", "enable_authentication",
})
_WILDCARDS = frozenset({"0.0.0.0", "::"})
_LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical"})


def _reference(node: ast.AST) -> tuple[str, ...] | None:
    """Recognize a simple name or dotted attribute without evaluating it."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return (node.id, *reversed(parts))


def _normalized_reference(node: ast.AST) -> tuple[str, ...] | None:
    # Handle the common owner.strip() and str(sender.id) spellings only.
    if isinstance(node, ast.Call) and not node.keywords:
        if (isinstance(node.func, ast.Attribute) and node.func.attr == "strip"
                and not node.args):
            node = node.func.value
        elif isinstance(node.func, ast.Name) and node.func.id == "str" and len(node.args) == 1:
            node = node.args[0]
    return _reference(node)


def _owner(node: ast.AST) -> tuple[str, ...] | None:
    ref = _reference(node)
    return ref if ref and ref[-1].casefold() in _OWNER_NAMES else None


def _sender(node: ast.AST) -> tuple[str, ...] | None:
    ref = _normalized_reference(node)
    if ref and (ref[-1].casefold() in _SENDER_NAMES or (
            len(ref) > 1 and ref[-1] == "id" and ref[-2].casefold() in _SENDER_OBJECTS)):
        return ref
    return None


def _optional_owner_guard(node: ast.AST) -> tuple[str, ...] | None:
    # Extra conjuncts, arbitrary predicates, aliases, and indirect data flow are
    # deliberately outside this rule's contract.
    if not isinstance(node, ast.BoolOp) or not isinstance(node.op, ast.And) or len(node.values) != 2:
        return None
    owner = _owner(node.values[0])
    compare = node.values[1]
    if owner is None or not isinstance(compare, ast.Compare) or len(compare.ops) != 1:
        return None
    left, right = compare.left, compare.comparators[0]
    operator = compare.ops[0]
    if isinstance(operator, (ast.NotEq, ast.NotIn)):
        if _normalized_reference(right) == owner and _sender(left) not in (None, owner):
            return owner
    if isinstance(operator, ast.NotEq):
        if _normalized_reference(left) == owner and _sender(right) not in (None, owner):
            return owner
    return None


def _denial_return(node: ast.AST) -> bool:
    return isinstance(node, ast.Return) and (
        node.value is None or isinstance(node.value, ast.Constant)
        and (node.value.value is None or node.value.value is False))


def _denial_block(body: list[ast.stmt]) -> bool:
    # The final direct return/raise makes the matched rejection explicit.
    return bool(body) and (_denial_return(body[-1]) or isinstance(body[-1], ast.Raise))


def _missing_owner_denied(node: ast.If) -> tuple[str, ...] | None:
    if not _denial_block(node.body) or node.orelse:
        return None
    tests = node.test.values if isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.Or) else [node.test]
    for test in tests:
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            ref = _owner(test.operand)
            if ref is not None:
                return ref
    return None


def _is_log_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    ref = _reference(node.func)
    return bool(ref and len(ref) >= 2 and ref[-1] in _LOG_METHODS
                and ref[-2] in {"logger", "logging", "log"})


class _OwnerInspector:
    """Small structured-block recognizer; no general control-flow inference."""

    def __init__(self) -> None:
        self.signals: list[dict[str, object]] = []
        self._tails: dict[tuple[int, bool], tuple[tuple[bool, ...], bool]] = {}

    def _continuations(self, body: list[ast.stmt], following: bool) -> tuple[tuple[bool, ...], bool]:
        key = (id(body), following)
        if key in self._tails:
            return self._tails[key]
        tails = [False] * len(body)
        possible = following
        for index in range(len(body) - 1, -1, -1):
            statement = body[index]
            tails[index] = possible
            if isinstance(statement, ast.Return):
                possible = not _denial_return(statement)
            elif isinstance(statement, ast.Raise):
                possible = False
            elif isinstance(statement, ast.Expr):
                value = statement.value
                if isinstance(value, ast.Await):
                    value = value.value
                if isinstance(value, ast.Call) and not _is_log_call(value):
                    possible = True
            elif isinstance(statement, ast.If):
                possible = (self._continuations(statement.body, possible)[1]
                            or self._continuations(statement.orelse, possible)[1])
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                possible = self._continuations(statement.body, possible)[1]
            # Loops, exception edges, assignments with side effects, and native
            # extensions are not used to establish a continuing authorization path.
        result = (tuple(tails), possible)
        self._tails[key] = result
        return result

    def inspect(self, body: list[ast.stmt], present: frozenset[tuple[str, ...]] = frozenset(),
                following: bool = False) -> None:
        tails, _ = self._continuations(body, following)
        known = set(present)
        for index, statement in enumerate(body):
            if isinstance(statement, (ast.Return, ast.Raise)):
                break  # Do not inspect an obviously unreachable later sibling.
            if isinstance(statement, ast.If):
                owner = _optional_owner_guard(statement.test)
                next_statement = body[index + 1] if index + 1 < len(body) else None
                following_guard = (_missing_owner_denied(next_statement)
                                   if isinstance(next_statement, ast.If) else None)
                if (owner is not None and owner not in known and owner != following_guard
                        and _denial_block(statement.body) and tails[index]):
                    self.signals.append({
                        "rule_id": "WT-EFFECT-014", "line": statement.lineno,
                        "boundary": "SENDER_AUTHORIZATION",
                        "context": "OPTIONAL_OWNER_MISMATCH_GUARD_REVIEW",
                    })
                    if len(self.signals) > MAX_SIGNALS:
                        raise ValueError(_UNSUPPORTED)
                truthy = _owner(statement.test)
                falsey = (_owner(statement.test.operand) if isinstance(statement.test, ast.UnaryOp)
                          and isinstance(statement.test.op, ast.Not) else None)
                self.inspect(statement.body, frozenset(known | ({truthy} if truthy else set())), tails[index])
                self.inspect(statement.orelse, frozenset(known | ({falsey} if falsey else set())), tails[index])
                guard = _missing_owner_denied(statement)
                # Only a direct preceding deny-missing guard carries a fact to
                # its next sibling. Calls, assignments, or other control flow
                # invalidate it; no broad whole-file "safe marker" suppression.
                known = {guard} if guard else set()
            elif isinstance(statement, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                self.inspect(statement.body, frozenset(), tails[index])
                if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                    self.inspect(statement.orelse, frozenset(), tails[index])
                known.clear()
            elif isinstance(statement, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                for branch in (statement.body, statement.orelse, statement.finalbody):
                    self.inspect(branch, frozenset(), tails[index])
                for handler in statement.handlers:
                    self.inspect(handler.body, frozenset(), tails[index])
                known.clear()
            elif isinstance(statement, ast.Match):
                for case in statement.cases:
                    self.inspect(case.body, frozenset(), tails[index])
                known.clear()
            elif not isinstance(statement, ast.Pass):
                known.clear()


def _remove_field_binding(names: set[tuple[str, ...]], binding: str) -> None:
    names.difference_update(ref for ref in tuple(names) if ref[0] == binding)


def _field_import(node: ast.Import | ast.ImportFrom, names: set[tuple[str, ...]]) -> None:
    # Only imports in the inspected module/class scope affect its Field names.
    # No import is performed, and aliases in unrelated functions do not leak in.
    for alias in node.names:
        binding = alias.asname or alias.name.split(".")[0]
        _remove_field_binding(names, binding)
        if (isinstance(node, ast.ImportFrom) and node.module == "pydantic"
                and node.level == 0 and alias.name == "Field"):
            names.add((binding,))
        elif isinstance(node, ast.Import) and alias.name == "pydantic":
            names.add((binding, "Field"))


def _setting(node: ast.AST, target: str, field_names: set[tuple[str, ...]]) -> tuple[str, object] | None:
    name = target.casefold()
    default = node
    if isinstance(node, ast.Call):
        if _reference(node.func) not in field_names or node.args or any(keyword.arg is None for keyword in node.keywords):
            return None
        keywords = {keyword.arg: keyword.value for keyword in node.keywords}
        if len(keywords) != len(node.keywords) or "default_factory" in keywords or "default" not in keywords:
            return None
        default = keywords["default"]
        alias = keywords.get("validation_alias", keywords.get("alias"))
        if name not in _HOST_NAMES | _AUTH_NAMES and isinstance(alias, ast.Constant) and isinstance(alias.value, str):
            name = alias.value.casefold()
    if not isinstance(default, ast.Constant):
        return None
    if name in _HOST_NAMES and isinstance(default.value, str) and default.value in _WILDCARDS:
        return ("host", default.value)
    if name in _AUTH_NAMES and default.value is False:
        return ("auth", False)
    return None


def _settings_signals(tree: ast.Module) -> list[dict[str, object]]:
    signals = []
    pending: list[tuple[ast.Module | ast.ClassDef, set[tuple[str, ...]]]] = [
        (tree, {("Field",), ("pydantic", "Field")})]
    while pending:
        scope, field_names = pending.pop()
        defaults: dict[str, tuple[str, int] | None] = {}
        for statement in scope.body:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                _field_import(statement, field_names)
                for alias in statement.names:
                    defaults[alias.asname or alias.name.split(".")[0]] = None
                continue
            if isinstance(statement, ast.ClassDef):
                pending.append((statement, set(field_names)))
                defaults[statement.name] = None
                _remove_field_binding(field_names, statement.name)
                continue
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults[statement.name] = None
                _remove_field_binding(field_names, statement.name)
                continue
            if isinstance(statement, ast.Assign):
                targets, value = statement.targets, statement.value
            elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
                targets, value = [statement.target], statement.value
            elif isinstance(statement, ast.AugAssign):
                targets, value = [statement.target], None
            elif isinstance(statement, ast.Delete):
                targets, value = statement.targets, None
            else:
                continue
            for target in targets:
                if not isinstance(target, ast.Name):
                    for child in ast.walk(target):
                        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                            defaults[child.id] = None
                            _remove_field_binding(field_names, child.id)
                    continue
                setting = _setting(value, target.id, field_names) if value is not None else None
                # A later ordinary assignment invalidates a previously observed
                # default for that same attribute; separate scopes never combine.
                defaults[target.id] = (setting[0], statement.lineno) if setting else None
                _remove_field_binding(field_names, target.id)
        hosts = [value[1] for value in defaults.values() if value and value[0] == "host"]
        auth = any(value and value[0] == "auth" for value in defaults.values())
        if hosts and auth:
            signals.append({
                "rule_id": "WT-EFFECT-015", "line": min(hosts),
                "boundary": "NETWORK_AUTH_DEFAULTS",
                "context": "WILDCARD_BIND_AND_AUTH_OFF_DEFAULTS_REVIEW",
            })
            if len(signals) > MAX_SIGNALS:
                raise ValueError(_UNSUPPORTED)
    return signals


def inspect_python_authority_source(filename: str, source: str) -> list[dict[str, object]]:
    """Return conditional signals for two explicit Python AST pattern families.

    Invalid/too-large syntax raises a value-only error so the caller can mark
    coverage inconclusive. Missing matches never certify runtime authorization.
    Field aliases and settings are read as syntax only, never imported/evaluated.
    """
    if Path(filename).suffix.lower() != ".py":
        return []
    try:
        if len(source) > MAX_SOURCE_BYTES or len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
            raise ValueError
        tree = ast.parse(source)
        nodes = []
        pending = [(tree, 0)]
        while pending:
            node, depth = pending.pop()
            nodes.append(node)
            if len(nodes) > MAX_AST_NODES or depth > MAX_AST_DEPTH:
                raise ValueError
            pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
        inspector = _OwnerInspector()
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inspector.inspect(node.body)
        signals = inspector.signals + _settings_signals(tree)
        if len(signals) > MAX_SIGNALS:
            raise ValueError
        return sorted(signals, key=lambda signal: (signal["line"], signal["rule_id"]))
    except (SyntaxError, ValueError, RecursionError, MemoryError, UnicodeError):
        raise ValueError(_UNSUPPORTED) from None
