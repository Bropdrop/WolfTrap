"""Bounded, offline inspection of local CI and container build definitions.

The scanner does not run target code, contact a service, or prove exploitation.
Every static signal requires human verification before a vulnerability claim.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .report import _atomic_write, write_json_report

MAX_WORKFLOWS = 64
MAX_WORKFLOW_DIRECTORY_ENTRIES = 256
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_MATRIX_COMBINATIONS = 256
MAX_MATRIX_AXES = 16
REPORT_NAME = "build-scan.json"
SARIF_NAME = "build-scan.sarif"
MARKDOWN_NAME = "build-scan.md"
MANIFEST_NAME = "build-scan.manifest.json"

RULES = {
    "WT-GHA-001": (
        "Privileged pull-request execution chain",
        "A privileged pull-request workflow checks out untrusted code and executes it.",
        "Separate privileged metadata handling from untrusted execution; minimize token permissions.",
    ),
    "WT-GHA-002": (
        "Untrusted expression interpolated into a shell script",
        "A potentially attacker-controlled event or free-form dispatch value enters a run script.",
        "Pass the value through an environment variable and validate it as data.",
    ),
    "WT-GHA-003": (
        "Mutable action reference",
        "An external action is not pinned to a full commit SHA.",
        "Pin reviewed actions to complete 40-character commit SHAs.",
    ),
    "WT-GHA-004": (
        "Workflow token permissions unknown",
        "Token privileges cannot be established from this workflow alone.",
        "Declare minimum workflow and job permissions explicitly.",
    ),
    "WT-GHA-005": (
        "Privileged artifact trust chain",
        "A workflow-run job downloads untrusted artifacts with write-capable authority.",
        "Treat cross-workflow artifacts as untrusted and avoid privileged consumption.",
    ),
    "WT-GHA-006": (
        "Pull-request artifact crosses a privileged workflow boundary",
        "A pull-request workflow can upload an artifact later downloaded from that run by a write-capable workflow.",
        "Validate the artifact's provenance and content before any privileged use; isolate PR build data from credentials and write tokens.",
    ),
    "WT-GHA-007": (
        "Pull-request execution on an explicitly self-hosted runner",
        "A pull-request-triggered job selects a self-hosted runner whose isolation and lifetime cannot be established from the workflow.",
        "Avoid PR-controlled jobs on persistent self-hosted runners; use isolated ephemeral runners and restrictive approval policies.",
    ),
    "WT-GHA-008": (
        "Workflow immediately executes a remote shell download",
        "A workflow run step pipes or substitutes fetched content directly into a shell.",
        "Download reviewed immutable artifacts, verify a pinned digest, and separate fetching from controlled execution.",
    ),
    "WT-DOCKER-001": (
        "Base image not pinned by digest",
        "A tag-only base image can resolve to different bytes in a future build.",
        "Consider immutable digests and an explicit security-update process.",
    ),
    "WT-DOCKER-002": (
        "Remotely fetched build script executed",
        "A container build step pipes remotely obtained content to a shell.",
        "Use reviewed artifacts with verified integrity before controlled execution.",
    ),
}


@dataclass(frozen=True)
class BuildScanOutcome:
    report: dict[str, Any]
    exit_code: int


class UnscannableInput(ValueError):
    """Input outside supported inspection constraints."""


def _record_issue(
    issues: list[dict[str, Any]], path: str, line: int, stage: str, reason: str,
) -> None:
    """Store fixed-vocabulary diagnostics, never expressions or parser excerpts."""
    item = {"path": path, "line": line, "stage": stage, "reason": reason}
    identity = (path, line, reason)
    if not any((prior["path"], prior["line"], prior["reason"]) == identity for prior in issues):
        issues.append(item)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: Any, *, pretty: bool = True) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def _line(text: str, needle: str) -> int:
    for number, value in enumerate(text.splitlines(), 1):
        if needle.lower() in value.lower():
            return number
    return 1


def _factor(name: str, path: str, line: int) -> dict[str, Any]:
    return {"condition": name, "path": path, "line": line}


def _finding(
    rule_id: str,
    path: str,
    line: int,
    factors: list[dict[str, Any]],
    *,
    severity: str,
    trace: dict[str, Any] | None = None,
) -> dict[str, Any]:
    title, explanation, mitigation = RULES[rule_id]
    identity = {"rule": rule_id, "path": path, "factors": factors}
    if trace is not None:
        identity["trace"] = trace
    stable = _sha(_json_bytes(identity, pretty=False))
    optional_write = rule_id in {"WT-GHA-001", "WT-GHA-002", "WT-GHA-008"}
    counterfactuals = []
    if len(factors) > 1:
        for factor in factors:
            still_matches = optional_write and factor["condition"] == "write_capable_token"
            counterfactuals.append({
                "remove_condition": factor["condition"],
                "rule_still_matches": still_matches,
                "risk_after_removal": "MEDIUM_REVIEW" if still_matches else "NOT_DETECTED_IN_CURRENT_MODEL",
                "limitation": "Removing a detector factor is not proof that the build is secure.",
            })
    result = {
        "id": "WT-BUILD-" + stable[:20].upper(),
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "classification": "REVIEW_REQUIRED",
        "confidence": "CONDITIONAL_STATIC",
        "path": path,
        "line": line,
        "explanation": explanation,
        "mitigation": mitigation,
        "factors": factors,
        "counterfactuals": counterfactuals,
    }
    if trace is not None:
        result["trace"] = trace
    return result


def _yaml_document(text: str, *, with_nodes: bool = False) -> Any:
    try:
        import yaml
    except ImportError as exc:
        raise UnscannableInput("YAML parser unavailable; install the build-scan extra") from exc

    class BoundedLoader(yaml.BaseLoader):
        nodes = 0

        def compose_node(self, parent: Any, index: Any) -> Any:
            if self.check_event(yaml.AliasEvent):
                raise yaml.YAMLError("aliases disabled")
            self.nodes += 1
            if self.nodes > 4096:
                raise yaml.YAMLError("node count exceeded")
            return super().compose_node(parent, index)

        def construct_mapping(self, node: Any, deep: bool = False) -> dict[str, Any]:
            keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
            if (
                any(not isinstance(key, str) for key in keys)
                or len(set(keys)) != len(keys)
                or "<<" in keys
            ):
                raise yaml.YAMLError("duplicate, merge, or non-string workflow keys")
            return super().construct_mapping(node, deep=deep)

    loader = BoundedLoader(text)
    try:
        root_node = loader.get_single_node()
        document = loader.construct_document(root_node) if root_node is not None else None
    except (yaml.YAMLError, RecursionError) as exc:
        raise UnscannableInput("malformed or unsupported workflow YAML") from exc
    finally:
        loader.dispose()
    if not isinstance(document, dict) or "<<" in document:
        raise UnscannableInput("workflow mapping missing or merge keys unsupported")
    return (document, root_node) if with_nodes else document


def _workflow_locations(
    root_node: Any, *, field_lines: dict[tuple[str, str], int] | None = None,
) -> tuple[dict[str, int], dict[tuple[str, int], int]]:
    """Use YAML scalar source marks, never first-occurrence text search.

    Distinguishes identical action references in separate jobs and ignores
    comments or similar values in unrelated YAML fields.
    """
    from yaml.nodes import MappingNode, ScalarNode, SequenceNode

    def child(node: Any, key: str) -> Any:
        if not isinstance(node, MappingNode):
            return None
        for name, value in node.value:
            if isinstance(name, ScalarNode) and name.value == key:
                return value
        return None

    jobs_node = child(root_node, "jobs")
    if not isinstance(jobs_node, MappingNode):
        raise UnscannableInput("workflow YAML source positions unavailable")
    job_lines: dict[str, int] = {}
    uses_lines: dict[tuple[str, int], int] = {}
    for name, job in jobs_node.value:
        if not isinstance(name, ScalarNode):
            raise UnscannableInput("workflow YAML job position unavailable")
        job_lines[name.value] = name.start_mark.line + 1
        if field_lines is not None:
            for field in ("runs-on", "permissions", "steps"):
                value = child(job, field)
                if value is not None:
                    field_lines[name.value, field] = value.start_mark.line + 1
        steps = child(job, "steps")
        if steps is None:
            continue
        if not isinstance(steps, SequenceNode):
            # The job checker records the unsupported shape. Other jobs retain
            # their source positions and remain independently inspectable.
            continue
        for index, step in enumerate(steps.value):
            uses = child(step, "uses")
            if uses is not None:
                if not isinstance(uses, ScalarNode):
                    continue
                uses_lines[name.value, index] = uses.start_mark.line + 1
    return job_lines, uses_lines


def _triggers(value: Any) -> set[str]:
    if isinstance(value, str) and value:
        return {value}
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return set(value)
    if isinstance(value, dict) and value:
        return set(value)
    raise UnscannableInput("missing or unsupported workflow triggers")


def _writable(permissions: Any) -> bool:
    if permissions == "write-all":
        return True
    if permissions == "read-all":
        return False
    if isinstance(permissions, dict) and all(
        isinstance(value, str) and value in {"none", "read", "write"}
        for value in permissions.values()
    ):
        return any(value == "write" for value in permissions.values())
    raise UnscannableInput("token permission semantics are unsupported")


def _literal_matrix_value(value: Any, depth: int = 0) -> bool:
    if depth > MAX_MATRIX_AXES:
        return False
    if isinstance(value, str):
        return "${{" not in value
    if isinstance(value, list):
        return all(_literal_matrix_value(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and "${{" not in key
                   and _literal_matrix_value(item, depth + 1)
                   for key, item in value.items())
    return False


def _ambiguous_matrix_scalar(value: Any) -> bool:
    """BaseLoader preserves text, not YAML scalar types; do not invent equality.

    Conservatively decline typed-looking strings even if originally quoted.
    String labels such as self-hosted and ubuntu-latest remain unambiguous.
    """
    if isinstance(value, str):
        return (value.lower() in {"true", "false", "yes", "no", "on", "off", "null", "~", ".nan", ".inf", "-.inf", "+.inf"}
                or bool(re.fullmatch(r"[+-]?(?:0[xX][0-9a-fA-F]+|0[oObB][0-9]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)", value)))
    if isinstance(value, dict):
        return any(_ambiguous_matrix_scalar(item) for item in value.values())
    if isinstance(value, list):
        return any(_ambiguous_matrix_scalar(item) for item in value)
    return False


def _literal_matrix_rows(strategy: Any) -> list[dict[str, Any]]:
    """Expand only bounded literal data; never evaluate GitHub expressions.

    Excludes apply to the axis product first. Include entries may extend each
    surviving original row without replacing original axis values. An include
    that fits no original row becomes its own row; later includes do not amend
    those standalone rows. This is GitHub's documented include/exclude order.
    """
    if not isinstance(strategy, dict) or not isinstance(strategy.get("matrix"), dict):
        raise UnscannableInput("pull-request runner label expression is unresolved")
    matrix = strategy["matrix"]
    if not _literal_matrix_value(matrix):
        raise UnscannableInput("pull-request runner matrix contains unsupported or dynamic values")
    axes = {key: value for key, value in matrix.items() if key not in {"include", "exclude"}}
    if len(axes) > MAX_MATRIX_AXES:
        raise UnscannableInput("runner matrix exceeds the literal axis bound")
    include, exclude = matrix.get("include", []), matrix.get("exclude", [])
    if (not isinstance(include, list) or not isinstance(exclude, list)
            or len(include) > MAX_MATRIX_COMBINATIONS or len(exclude) > MAX_MATRIX_COMBINATIONS
            or any(not isinstance(item, dict) or not item for item in [*include, *exclude])):
        raise UnscannableInput("runner matrix include or exclude shape is unsupported")
    if (include or exclude) and _ambiguous_matrix_scalar(matrix):
        raise UnscannableInput("runner matrix scalar types require separate analysis")
    originals: list[dict[str, Any]] = [{}] if axes else []
    for name, values in axes.items():
        if not isinstance(values, list) or not values:
            raise UnscannableInput("runner matrix axes must be nonempty literal lists")
        if len(originals) * len(values) > MAX_MATRIX_COMBINATIONS:
            raise UnscannableInput("runner matrix exceeds the literal combination bound")
        originals = [{**row, name: value} for row in originals for value in values]
    originals = [row for row in originals
                 if not any(all(key in row and row[key] == value for key, value in item.items())
                            for item in exclude)]
    expanded = [dict(row) for row in originals]
    extras: list[dict[str, Any]] = []
    for item in include:
        matched = False
        for original, row in zip(originals, expanded):
            if all(key not in original or original[key] == value for key, value in item.items()):
                row.update(item)
                matched = True
        if not matched:
            extras.append(dict(item))
        if len(expanded) + len(extras) > MAX_MATRIX_COMBINATIONS:
            raise UnscannableInput("runner matrix exceeds the literal combination bound")
    if not axes and not include:
        raise UnscannableInput("runner matrix has no supported literal combinations")
    return expanded + extras


def _runner_analysis(runs_on: Any, strategy: Any = None) -> tuple[bool, list[str]]:
    """Return established self-hosted evidence and independent unknowns.

    Only whole `${{ matrix.key }}` selectors (including dotted object fields)
    resolve. Calls, operators, interpolation and generated matrices stay unknown.
    Custom literal labels/group names do not establish hosted isolation.
    """
    labels = runs_on.get("labels") if isinstance(runs_on, dict) else runs_on
    if labels is None:
        return False, []
    values = [labels] if isinstance(labels, str) else labels
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        return False, ["pull-request runner label selector is unsupported"]
    known = any(value.strip().lower() == "self-hosted" for value in values)
    if not any("${{" in value for value in values):
        return known, []
    try:
        rows = _literal_matrix_rows(strategy)
    except UnscannableInput as exc:
        return known, [str(exc)]
    errors: list[str] = []
    for row in rows:
        for value in values:
            if "${{" not in value:
                continue
            match = re.fullmatch(r"\$\{\{\s*matrix\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}", value)
            selected: Any = row
            if match:
                for key in match[1].split("."):
                    selected = selected.get(key) if isinstance(selected, dict) else None
            else:
                selected = None
            if isinstance(selected, str) and not _ambiguous_matrix_scalar(selected):
                known = known or selected.strip().lower() == "self-hosted"
            elif (isinstance(labels, str) and isinstance(selected, list) and selected
                  and all(isinstance(label, str) and not _ambiguous_matrix_scalar(label) for label in selected)):
                known = known or any(label.strip().lower() == "self-hosted" for label in selected)
            else:
                errors.append("pull-request runner label expression is unresolved")
    return known, sorted(set(errors))


def _self_hosted_runner(runs_on: Any) -> bool:
    """Keep the original strict private helper available for existing callers."""
    known, errors = _runner_analysis(runs_on)
    if errors:
        raise UnscannableInput(errors[0])
    return known


def _untrusted_checkout(value: str) -> bool:
    return any(term in value.lower() for term in (
        "pull_request.head.sha",
        "pull_request.head.ref",
        "pull_request.head.repo",
        "github.head_ref",
        "refs/pull/",
    ))


def _executes_source(run: str) -> bool:
    return bool(re.search(
        r"(?i)(?:^|[\s;&|])(?:make|npm|pnpm|yarn|cargo|mvn|gradle|pytest|tox|python|bash|sh|go|\.\/)\b",
        run,
    ))


def _risky_expressions(run: str, free_form: set[str]) -> list[str]:
    expressions = re.findall(r"\x24\{\{\s*([^}]+?)\s*\}\}", run)
    event_markers = (
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.comment.body",
        "github.head_ref",
    )
    results = []
    for expression in expressions:
        value = expression.strip().lower()
        if any(marker in value for marker in event_markers):
            results.append(expression.strip())
        if any(re.search(rf"\binputs\.{re.escape(name)}\b", value) for name in free_form):
            results.append(expression.strip())
    return sorted(set(results))


def _immediate_remote_shell_lines(run: str) -> list[str]:
    """Recognize bounded fetch-and-execute patterns without executing a step.

    Only shell script values from parsed YAML steps are inspected. This is not
    a comprehensive shell interpreter or a malware attribution rule.
    """
    patterns = (
        r"\b(?:curl|wget)\b[^|;\n]{0,400}\|\s*(?:sh|bash)\b",
        r"\b(?:sh|bash)\s+-c\s+['\"]?\$\(\s*(?:curl|wget)\b",
        r"\b(?:sh|bash|source)\s+<\(\s*(?:curl|wget)\b",
        r"\beval\s+['\"]?\$\(\s*(?:curl|wget)\b",
    )
    hits = []
    for raw in run.splitlines():
        candidate = raw.strip()
        if candidate.startswith("#"):
            continue
        if any(re.search(pattern, candidate, flags=re.IGNORECASE) for pattern in patterns):
            hits.append(candidate)
    return hits


def _scan_workflow(
    path: str, text: str, *, issues: list[dict[str, Any]] | None = None,
    job_outcomes: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    strict = issues is None
    issues = [] if issues is None else issues
    job_outcomes = [] if job_outcomes is None else job_outcomes
    document, root_node = _yaml_document(text, with_nodes=True)
    field_lines: dict[tuple[str, str], int] = {}
    job_lines, uses_lines = _workflow_locations(root_node, field_lines=field_lines)
    try:
        triggers = _triggers(document.get("on"))
    except UnscannableInput as exc:
        _record_issue(issues, path, 1, "workflow", str(exc))
        triggers = set()
    jobs = document.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise UnscannableInput("missing or unsupported workflow jobs")
    dispatch = document.get("on", {}).get("workflow_dispatch") if isinstance(document.get("on"), dict) else None
    free_form: set[str] = set()
    if isinstance(dispatch, dict) and isinstance(dispatch.get("inputs", {}), dict):
        free_form = {
            name.lower()
            for name, details in dispatch.get("inputs", {}).items()
            if isinstance(name, str)
            and isinstance(details, dict)
            and details.get("type", "string") == "string"
        }

    findings: list[dict[str, Any]] = []
    for job_name, job in sorted(jobs.items()):
        job_line = job_lines[str(job_name)]
        prior_issues, prior_findings = len(issues), len(findings)

        def finish_job(*, unsupported: bool = False) -> None:
            job_outcomes.append({
                "job_id_sha256": _sha(str(job_name).encode("utf-8")),
                "line": job_line,
                "status": "UNSUPPORTED" if unsupported else "PARTIAL" if len(issues) > prior_issues else "COMPLETE",
                "findings": len(findings) - prior_findings,
                "unknowns": len(issues) - prior_issues,
            })

        if not isinstance(job, dict):
            _record_issue(issues, path, job_line, "job", "unsupported workflow job shape")
            finish_job(unsupported=True)
            continue
        if triggers.intersection({"pull_request", "pull_request_target"}):
            self_hosted, runner_errors = _runner_analysis(job.get("runs-on"), job.get("strategy"))
            runner_line = field_lines.get((str(job_name), "runs-on"), job_line)
            for error in runner_errors:
                _record_issue(issues, path, runner_line, "runner", error)
            if self_hosted:
                trigger = "pull_request_target" if "pull_request_target" in triggers else "pull_request"
                findings.append(_finding(
                    "WT-GHA-007", path, runner_line,
                    [
                        _factor("pull_request_trigger", path, _line(text, trigger)),
                        _factor("explicit_self_hosted_runner", path, runner_line),
                    ],
                    severity="HIGH",
                ))
        permissions = job.get("permissions", document.get("permissions"))
        try:
            writable = _writable(permissions) if permissions is not None else False
        except UnscannableInput as exc:
            _record_issue(issues, path, field_lines.get((str(job_name), "permissions"), job_line), "permissions", str(exc))
            writable = False  # no write-capability factor is established
        if permissions is None:
            line = job_lines[str(job_name)]
            findings.append(_finding(
                "WT-GHA-004", path, line,
                [_factor("unknown_token_permissions", path, line)],
                severity="MEDIUM",
            ))

        steps = job.get("steps")
        if not isinstance(steps, list):
            _record_issue(issues, path, field_lines.get((str(job_name), "steps"), job_line),
                          "steps", "reusable-workflow jobs require separate analysis")
            finish_job(unsupported=True)
            continue

        untrusted_checkout_at: int | None = None
        untrusted_checkout_line = 1
        execution_line: int | None = None
        downloads_artifacts = False
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                _record_issue(issues, path, job_line, "step", "unsupported workflow step shape")
                continue
            uses = step.get("uses", "")
            run = step.get("run", "")
            if not isinstance(uses, str):
                _record_issue(issues, path, job_line, "step", "unsupported action or run value")
                uses = ""
            if not isinstance(run, str):
                _record_issue(issues, path, job_line, "step", "unsupported action or run value")
                run = ""
            if uses and not uses.startswith("./"):
                if uses.startswith("docker://"):
                    pinned = bool(re.search(r"@sha256:[0-9a-fA-F]{64}$", uses))
                else:
                    pinned = bool(re.fullmatch(
                        r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_./-]+)?@[0-9a-fA-F]{40}",
                        uses,
                    ))
                if not pinned:
                    line = uses_lines.get((str(job_name), index))
                    if line is None:
                        _record_issue(issues, path, job_line, "step", "workflow action source position unavailable")
                        line = job_line
                    findings.append(_finding(
                        "WT-GHA-003", path, line,
                        [_factor("mutable_action_ref", path, line)],
                        severity="MEDIUM",
                    ))
            if "actions/checkout@" in uses.lower():
                params = step.get("with", {})
                if not isinstance(params, dict):
                    _record_issue(issues, path, uses_lines.get((str(job_name), index), job_line),
                                  "step", "unsupported checkout input shape")
                    params = {}
                ref = params.get("ref", "")
                repo = params.get("repository", "")
                if not isinstance(ref, str) or not isinstance(repo, str):
                    _record_issue(issues, path, uses_lines.get((str(job_name), index), job_line),
                                  "step", "unsupported checkout input shape")
                    ref, repo = "", ""
                if _untrusted_checkout(ref) or _untrusted_checkout(repo):
                    untrusted_checkout_at = index
                    untrusted_checkout_line = _line(text, ref if _untrusted_checkout(ref) else repo)
            if "actions/download-artifact@" in uses.lower():
                downloads_artifacts = True
            if run:
                for matched in _immediate_remote_shell_lines(run):
                    line = _line(text, matched)
                    factors = [
                        _factor("remote_fetch", path, line),
                        _factor("immediate_shell_execution", path, line),
                    ]
                    if writable:
                        factors.append(_factor("write_capable_token", path, _line(text, "permissions:")))
                    findings.append(_finding(
                        "WT-GHA-008", path, line, factors,
                        severity="HIGH" if writable else "MEDIUM",
                    ))
                for expression in _risky_expressions(run, free_form):
                    line = _line(text, expression)
                    factors = [_factor("untrusted_expression_in_run_script", path, line)]
                    if writable:
                        factors.append(_factor("write_capable_token", path, _line(text, "permissions:")))
                    findings.append(_finding(
                        "WT-GHA-002", path, line, factors,
                        severity="HIGH" if writable else "MEDIUM",
                    ))
                if untrusted_checkout_at is not None and index > untrusted_checkout_at and _executes_source(run):
                    execution_line = _line(text, run.splitlines()[0].strip())

        if "pull_request_target" in triggers and untrusted_checkout_at is not None and execution_line is not None:
            factors = [
                _factor("privileged_pr_trigger", path, _line(text, "pull_request_target")),
                _factor("untrusted_head_checkout", path, untrusted_checkout_line),
                _factor("untrusted_code_execution", path, execution_line),
            ]
            if writable:
                factors.append(_factor("write_capable_token", path, _line(text, "permissions:")))
            findings.append(_finding(
                "WT-GHA-001", path, untrusted_checkout_line, factors,
                severity="HIGH" if writable else "MEDIUM",
            ))
        if "workflow_run" in triggers and downloads_artifacts and writable:
            factors = [
                _factor("cross_workflow_artifact_trigger", path, _line(text, "workflow_run")),
                _factor("artifact_download", path, _line(text, "actions/download-artifact@")),
                _factor("write_capable_token", path, _line(text, "permissions:")),
            ]
            findings.append(_finding(
                "WT-GHA-005", path, _line(text, "workflow_run"), factors,
                severity="MEDIUM",
            ))
        finish_job()
    if strict and issues:
        raise UnscannableInput(issues[0]["reason"])
    return findings


def _workflow_names(value: Any) -> tuple[str, ...]:
    """Extract exact workflow_run names, without guessing expression semantics."""
    if not isinstance(value, dict):
        raise UnscannableInput("workflow_run dependency names are unavailable")
    names = value.get("workflows")
    if isinstance(names, str):
        names = [names]
    if (
        not isinstance(names, list) or not names
        or any(not isinstance(name, str) or not name or "${{" in name for name in names)
    ):
        raise UnscannableInput("workflow_run dependency names are ambiguous")
    return tuple(names)


def _artifact_name(value: Any, *, default: str) -> str:
    if value is None:
        return default
    if not isinstance(value, str) or not value or "${{" in value:
        raise UnscannableInput("dynamic artifact name prevents deterministic path correlation")
    return value


def _pr_event_excluded(guard: Any) -> bool:
    """Only recognize two unambiguous whole-expression upstream event guards."""
    if not isinstance(guard, str):
        return False
    value = guard.strip()
    if value.startswith("${{") and value.endswith("}}"):
        value = value[3:-2].strip()
    return bool(re.fullmatch(
        r"github\.event\.workflow_run\.event\s*(?:!=\s*['\"]pull_request['\"]|==\s*['\"]push['\"])",
        value,
    ))


def _downloaded_code_executed(run: str, destination: str) -> bool:
    """Look for a direct script invocation *inside* a bounded downloaded directory.

    No shell is evaluated. An indirect execution or data-only consumer may be
    missed: a MEDIUM artifact-boundary signal is retained for such paths.
    """
    if not destination or destination in {".", "./"}:
        return False
    folder = destination.removeprefix("./").strip("/")
    if not folder or ".." in folder.split("/") or "${{" in folder:
        return False
    prefix = re.escape(folder) + r"/[A-Za-z0-9_./-]+"
    # Common interpreter flags and the `env` launcher should not hide a direct
    # invocation. Deliberately bounded: no shell expansion, pipelines or `-c`
    # evaluation. An unsupported invocation retains the MEDIUM review signal.
    interpreter = r"(?:bash|sh|python3?|node)"
    flags = r"(?:\s+(?:-[A-Za-z]{1,8}|--[a-z][a-z0-9-]{0,40})){0,3}"
    shell_invocation = rf"(?:env\s+)?{interpreter}{flags}\s+(?:\./)?{prefix}"
    source_invocation = rf"(?:source|\.)\s+(?:\./)?{prefix}"
    direct_invocation = rf"\./{prefix}"
    return bool(re.search(
        rf"(?m)(?:^|[;&|]\s*)(?:{shell_invocation}|{source_invocation}|{direct_invocation})(?=\s|$|[;&|])",
        run,
    ))


def _cross_workflow_artifact_paths(
    workflows: list[tuple[str, str]], *, issues: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Join exact named PR producers to write-capable artifact consumers.

    Correlation is deliberately finite: local workflows, explicit workflow
    names, GitHub's download-artifact run-id, and same-job use. Missing or
    unsupported linkage is never presented as an exploit or a complete audit.
    """
    strict = issues is None
    issues = [] if issues is None else issues
    parsed = []
    for path, text in workflows:
        try:
            document = _yaml_document(text)
            _triggers(document.get("on"))
            if not isinstance(document.get("jobs"), dict) or not document["jobs"]:
                raise UnscannableInput("missing or unsupported workflow jobs")
        except UnscannableInput as exc:
            _record_issue(issues, path, 1, "cross_workflow", str(exc))
            continue
        parsed.append((path, text, document))

    def known_jobs(path: str, text: str, document: dict[str, Any]) -> list[dict[str, Any]]:
        result = []
        for name, job in document["jobs"].items():
            if not isinstance(job, dict):
                _record_issue(issues, path, _line(text, str(name) + ":"),
                              "cross_workflow", "unsupported workflow job shape")
                continue
            result.append(job)
        return result

    def known_steps(path: str, text: str, job: dict[str, Any]) -> list[dict[str, Any]]:
        result = []
        if not isinstance(job.get("steps"), list):
            _record_issue(issues, path, 1, "cross_workflow", "reusable-workflow jobs require separate analysis")
            return result
        for step in job["steps"]:
            if not isinstance(step, dict):
                _record_issue(issues, path, 1, "cross_workflow", "unsupported workflow step shape")
                continue
            if not isinstance(step.get("uses", ""), str) or not isinstance(step.get("run", ""), str):
                _record_issue(issues, path, 1, "cross_workflow", "unsupported action or run value")
                # Keep independently supported fields of the same step.
                step = dict(step)
                for field in ("uses", "run"):
                    if not isinstance(step.get(field, ""), str):
                        step.pop(field, None)
            result.append(step)
        return result

    producers: dict[str, list[tuple[str, str, dict[str, Any]]]] = {}
    for path, text, document in parsed:
        name = document.get("name")
        if not isinstance(name, str) or not name or "${{" in name:
            continue
        if "pull_request" in _triggers(document.get("on")):
            producers.setdefault(name, []).append((path, text, document))

    findings: list[dict[str, Any]] = []
    for consumer_path, consumer_text, document in parsed:
        on = document.get("on")
        if "workflow_run" not in _triggers(on):
            continue
        for job in known_jobs(consumer_path, consumer_text, document):
            if _pr_event_excluded(job.get("if")):
                continue
            permissions = job.get("permissions", document.get("permissions"))
            try:
                writable = _writable(permissions) if permissions is not None else False
            except UnscannableInput as exc:
                _record_issue(issues, consumer_path, 1, "cross_workflow", str(exc))
                continue
            if not writable:
                continue  # existing WT-GHA-004 handles unknown permission defaults
            steps = known_steps(consumer_path, consumer_text, job)
            for index, step in enumerate(steps):
                uses = step.get("uses", "")
                if not uses.lower().startswith("actions/download-artifact@") or _pr_event_excluded(step.get("if")):
                    continue
                consumer_line = _line(consumer_text, uses)
                try:
                    options = step.get("with", {})
                    if not isinstance(options, dict):
                        raise UnscannableInput("artifact download inputs are unsupported")
                    run_id = options.get("run-id")
                    if not isinstance(run_id, str) or not re.fullmatch(
                        r"\$\{\{\s*github\.event\.workflow_run\.id\s*\}\}", run_id,
                    ):
                        continue  # default run-id is *this* run, not the producer
                    if not isinstance(options.get("github-token"), str) or not options["github-token"].strip():
                        continue
                    repository = options.get("repository")
                    if repository not in (None, "${{ github.repository }}"):
                        raise UnscannableInput("cross-repository artifact origin is outside scope")
                    wanted = _artifact_name(options.get("name"), default="*")
                    destination = options.get("path", ".")
                    if not isinstance(destination, str):
                        raise UnscannableInput("artifact download path is unsupported")
                    upstream_names = _workflow_names(on["workflow_run"])
                except UnscannableInput as exc:
                    _record_issue(issues, consumer_path, consumer_line, "cross_workflow", str(exc))
                    continue
                for upstream in upstream_names:
                    candidates = producers.get(upstream, [])
                    if len(candidates) > 1:
                        _record_issue(issues, consumer_path, consumer_line, "cross_workflow",
                                      "duplicate pull-request workflow names prevent unambiguous attribution")
                        continue
                    if not candidates:
                        continue
                    producer_path, producer_text, producer = candidates[0]
                    for source_job in known_jobs(producer_path, producer_text, producer):
                        for upload_step in known_steps(producer_path, producer_text, source_job):
                            upload_use = upload_step.get("uses", "")
                            if not upload_use.lower().startswith("actions/upload-artifact@"):
                                continue
                            producer_line = _line(producer_text, upload_use)
                            try:
                                upload_options = upload_step.get("with", {})
                                if not isinstance(upload_options, dict):
                                    raise UnscannableInput("artifact upload inputs are unsupported")
                                upload_name = _artifact_name(upload_options.get("name"), default="artifact")
                            except UnscannableInput as exc:
                                _record_issue(issues, producer_path, producer_line, "cross_workflow", str(exc))
                                continue
                            if wanted != "*" and wanted != upload_name:
                                continue
                            if not isinstance(upload_options.get("path"), str) or not upload_options["path"]:
                                continue  # no evidence that the upload would contain files

                            direct_run = next((
                                candidate["run"] for candidate in steps[index + 1:]
                                if isinstance(candidate.get("run"), str)
                                and _downloaded_code_executed(candidate["run"], destination)
                            ), None)
                            factors = [
                                _factor("pull_request_origin", producer_path, _line(producer_text, "pull_request")),
                                _factor("named_artifact_upload", producer_path, producer_line),
                                _factor("workflow_run_name_link", consumer_path, _line(consumer_text, "workflow_run")),
                                _factor("triggering_run_artifact_download", consumer_path, consumer_line),
                                _factor("write_capable_token", consumer_path, _line(consumer_text, "permissions:")),
                            ]
                            if direct_run is not None:
                                factors.append(_factor(
                                    "subsequent_downloaded_script_execution",
                                    consumer_path, _line(consumer_text, direct_run.splitlines()[0].strip()),
                                ))
                            trace = {
                                "producer_workflow": producer_path,
                                "consumer_workflow": consumer_path,
                                "artifact_name_sha256": _sha(upload_name.encode("utf-8")),
                                "direct_script_execution_detected": direct_run is not None,
                            }
                            findings.append(_finding(
                                "WT-GHA-006", consumer_path, consumer_line, factors,
                                severity="HIGH" if direct_run is not None else "MEDIUM",
                                trace=trace,
                            ))
    if strict and issues:
        raise UnscannableInput(issues[0]["reason"])
    return findings


def _scan_container(
    path: str, text: str, *, issues: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    strict = issues is None
    issues = [] if issues is None else issues
    findings: list[dict[str, Any]] = []
    instructions: list[tuple[int, str]] = []
    pending = ""
    start_line = 1
    for number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not pending:
            start_line = number
        pending += " " + line.rstrip("\\").strip()
        if line.endswith("\\"):
            continue
        instructions.append((start_line, pending.strip()))
        pending = ""
    if pending:
        instructions.append((start_line, pending.strip()))
    for number, instruction in instructions:
        upper = instruction.upper()
        if upper.startswith("FROM "):
            parts = instruction.split()
            base_index = 2 if len(parts) > 2 and parts[1].startswith("--platform=") else 1
            if len(parts) <= base_index:
                _record_issue(issues, path, number, "container", "incomplete container base instruction")
                continue
            image = parts[base_index]
            if image.lower() != "scratch" and not re.search(r"@sha256:[a-fA-F0-9]{64}$", image):
                findings.append(_finding(
                    "WT-DOCKER-001", path, number,
                    [_factor("tag_only_image", path, number)],
                    severity="LOW",
                ))
        elif upper.startswith("RUN ") and re.search(
            r"(?i)\b(?:curl|wget)\b[^|;\n]{0,400}\|\s*(?:sh|bash)\b",
            instruction,
        ):
            findings.append(_finding(
                "WT-DOCKER-002", path, number,
                [
                    _factor("remote_fetch", path, number),
                    _factor("immediate_shell_execution", path, number),
                ],
                severity="HIGH",
            ))
    if strict and issues:
        raise UnscannableInput(issues[0]["reason"])
    return findings


def _source_files(root: Path, *, issues: list[dict[str, Any]] | None = None) -> list[Path]:
    strict = issues is None
    issues = [] if issues is None else issues
    directory = root / ".github" / "workflows"
    sources: list[Path] = []
    try:
        for node in (root / ".github", directory):
            if node.is_symlink():
                raise UnscannableInput("workflow path includes a symlink")
        if directory.exists():
            if not directory.is_dir():
                raise UnscannableInput("workflow path is not a directory")
            entries: list[Path] = []
            for number, item in enumerate(directory.iterdir(), 1):
                if number > MAX_WORKFLOW_DIRECTORY_ENTRIES:
                    raise UnscannableInput("workflow directory contains too many entries")
                entries.append(item)
            candidates = []
            for item in sorted(entries):
                if item.is_dir():
                    _record_issue(issues, item.relative_to(root).as_posix(), 1, "discovery",
                                  "nested workflow directories are outside scope")
                    continue
                if item.suffix.lower() in (".yml", ".yaml"):
                    candidates.append(item)
            if len(candidates) > MAX_WORKFLOWS:
                raise UnscannableInput("too many workflows to inspect within bounded scope")
            sources.extend(candidates)
    except UnscannableInput as exc:
        _record_issue(issues, ".github/workflows", 1, "discovery", str(exc))
    except OSError:
        _record_issue(issues, ".github/workflows", 1, "discovery", "workflow directory could not be safely read")
    for name in ("Dockerfile", "Containerfile"):
        file = root / name
        if file.exists() or file.is_symlink():
            sources.append(file)
    if strict and issues:
        raise UnscannableInput(issues[0]["reason"])
    return sources


def _read_bounded_regular_file(path: Path, *, remaining_bytes: int = MAX_TOTAL_BYTES) -> bytes:
    """No symlink-following final component; never read beyond the file bound."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    limit = min(MAX_FILE_BYTES, remaining_bytes)
    if limit <= 0:
        raise UnscannableInput("the aggregate build input reached the size bound")
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise UnscannableInput("supported build input is not a regular file")
            if metadata.st_size > MAX_FILE_BYTES:
                raise UnscannableInput("a supported build file exceeded the per-file bound")
            if metadata.st_size > limit:
                raise UnscannableInput("the aggregate build input would exceed the size bound")
            raw = handle.read(limit + 1)
    except OSError as exc:
        raise UnscannableInput("supported build input could not be safely read") from exc
    if len(raw) > limit:
        raise UnscannableInput("a supported build file changed or exceeded its bound")
    return raw


def _markdown(report: dict[str, Any]) -> str:
    lines = [
        "# WolfTrap Stage 3: local build inspection",
        "",
        "> Read-only static triage. A finding is not a confirmed exploit; absence of",
        "> pattern matches is not evidence that a build is secure.",
        "",
        "Status: **" + report["qualification"]["status"] + "**",
        "Supported files read: " + str(report["summary"]["files_read"]),
        "Files with all supported file-local checks completed: " + str(report["summary"]["files_fully_analyzed"]),
        "Cross-workflow analysis: " + report["coverage"]["cross_workflow_analysis"]["status"],
        "Review-required findings: " + str(report["summary"]["findings"]),
        "Unknown inputs: " + str(report["summary"]["errors"]),
        "",
        "## Findings",
        "",
    ]
    for item in report["findings"]:
        lines.extend([
            "### " + item["rule_id"] + " — " + item["title"],
            "",
            "- Location: " + item["path"] + ":" + str(item["line"]),
            "- Severity: " + item["severity"] + " (conditional static)",
            "- Contributing factors: " + ", ".join(factor["condition"] for factor in item["factors"]),
            "- Recommendation: " + item["mitigation"],
            "",
        ])
    if not report["findings"]:
        lines.append("No supported static patterns matched. This is not a security certification.")
    if report["errors"]:
        lines.extend(["", "## Unknown or unsupported inputs", ""])
        for issue in report["coverage"]["issues"]:
            lines.append("- " + issue["path"] + ":" + str(issue["line"]) + " ("
                         + issue["stage"] + "): " + issue["reason"])
    lines.extend(["", "## Input coverage", "",
                  "A completed evidence manifest means files were written consistently; it does not make partial analysis complete.", ""])
    for item in report["coverage"]["input_outcomes"]:
        lines.append("- " + item["path"] + ": " + item["status"]
                     + " (read: " + str(item["read"]).lower() + ")")
    return "\n".join(lines) + "\n"


def _sarif(report: dict[str, Any]) -> dict[str, Any]:
    levels = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "WolfTrap",
                "version": "0.1.0",
                "informationUri": "https://github.com/GovernableIntelligence/WolfTrap",
                "rules": [
                    {
                        "id": rule_id,
                        "shortDescription": {"text": title},
                        "fullDescription": {"text": explanation},
                    }
                    for rule_id, (title, explanation, _) in sorted(RULES.items())
                ],
            }},
            "results": [
                {
                    "ruleId": finding["rule_id"],
                    "level": levels[finding["severity"]],
                    "message": {"text": finding["explanation"] + " Human review is required."},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["path"]},
                            "region": {"startLine": finding["line"]},
                        }
                    }],
                    "properties": {
                        "id": finding["id"],
                        "classification": finding["classification"],
                        "confidence": finding["confidence"],
                        "factors": [item["condition"] for item in finding["factors"]],
                    },
                }
                for finding in report["findings"]
            ],
        }],
    }


def scan_build(root: str | Path, output_dir: str | Path) -> BuildScanOutcome:
    """Read only supported local build definitions; write evidence *outside* root."""
    source_root = Path(root)
    output_root = Path(output_dir)
    if source_root.is_symlink() or not source_root.is_dir():
        raise ValueError("scan root must be an existing non-symlink directory")
    source_root = source_root.resolve(strict=True)
    if output_root.is_symlink():
        raise ValueError("scan evidence output cannot be a symlink")
    resolved_output = output_root.resolve(strict=False)
    if resolved_output == source_root or resolved_output.is_relative_to(source_root):
        raise ValueError("scan evidence output must remain outside the inspected source")
    if output_root.exists() and (not output_root.is_dir() or any(output_root.iterdir())):
        raise ValueError("scan evidence output must be empty")
    output_root.mkdir(parents=True, exist_ok=True)
    write_json_report({"state": "INCOMPLETE", "stage3_schema_version": "1.0"}, output_root / MANIFEST_NAME)

    input_files: list[dict[str, Any]] = []
    input_outcomes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    discovery_issues: list[dict[str, Any]] = []
    workflow_inputs: list[tuple[str, str]] = []
    total_bytes = 0
    sources = _source_files(source_root, issues=discovery_issues)
    issues.extend(discovery_issues)
    for file in sources:
        relative = file.relative_to(source_root).as_posix()
        is_workflow = file.suffix.lower() in (".yml", ".yaml")
        local_issues: list[dict[str, Any]] = []
        local_outcome: dict[str, Any] = {
            "path": relative, "kind": "workflow" if is_workflow else "container",
            "read": False, "status": "NOT_READ", "jobs": [], "issues": local_issues,
        }
        input_outcomes.append(local_outcome)
        try:
            if file.is_symlink() or not file.is_file():
                raise UnscannableInput("supported build input is not a regular file")
            raw = _read_bounded_regular_file(file, remaining_bytes=MAX_TOTAL_BYTES - total_bytes)
            total_bytes += len(raw)
            local_outcome["read"] = True
            input_files.append({"path": relative, "bytes": len(raw), "sha256": _sha(raw)})
            try:
                text = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise UnscannableInput("supported build input is not UTF-8") from exc
            if is_workflow:
                # Keep the whole original input for independent cross-workflow
                # checks; a runner unknown must not erase artifact evidence.
                workflow_inputs.append((relative, text))
                findings.extend(_scan_workflow(relative, text, issues=local_issues,
                                               job_outcomes=local_outcome["jobs"]))
            else:
                findings.extend(_scan_container(relative, text, issues=local_issues))
            local_outcome["status"] = "PARTIAL" if local_issues else "COMPLETE"
        except UnscannableInput as exc:
            _record_issue(local_issues, relative, 1, "file", str(exc))
            local_outcome["status"] = "UNSUPPORTED" if local_outcome["read"] else "NOT_READ"
        for issue in local_issues:
            _record_issue(issues, issue["path"], issue["line"], issue["stage"], issue["reason"])

    cross_issues: list[dict[str, Any]] = []
    if workflow_inputs:
        findings.extend(_cross_workflow_artifact_paths(workflow_inputs, issues=cross_issues))
    for issue in cross_issues:
        _record_issue(issues, issue["path"], issue["line"], issue["stage"], issue["reason"])
    workflow_outcomes = [item for item in input_outcomes if item["kind"] == "workflow"]
    cross_complete = (bool(workflow_inputs) and not discovery_issues and not cross_issues
                      and all(item["status"] == "COMPLETE" for item in workflow_outcomes))
    cross_status = ("COMPLETE" if cross_complete else "PARTIAL" if workflow_inputs
                    else "NOT_RUN" if workflow_outcomes or discovery_issues else "NOT_APPLICABLE")
    if not sources and not issues:
        _record_issue(issues, ".", 1, "discovery", "No supported CI workflows or container build definitions found.")
    errors = [issue["reason"] for issue in issues]

    unique = {item["id"]: item for item in findings}
    findings = sorted(unique.values(), key=lambda item: (item["path"], item["line"], item["rule_id"]))
    status, code = (
        ("INCONCLUSIVE", 2) if errors
        else ("REVIEW_REQUIRED", 1) if findings
        else ("NO_PATTERN_MATCH", 0)
    )
    source_digest = _sha(_json_bytes(input_files, pretty=False))
    report = {
        "stage3_schema_version": "1.0",
        "purpose": "bounded read-only build configuration triage",
        "target_label": source_root.name,
        "target_code_executed": False,
        "external_systems_contacted": False,
        "model_used": False,
        "qualification": {
            "status": status,
            "complete_input": not errors,
            "confirmed_vulnerabilities": 0,
            "limited_not_exhaustive": True,
        },
        "coverage": {
            "supported": ["GitHub Actions YAML", "root Dockerfile", "root Containerfile"],
            "input_files": input_files,
            "input_digest": source_digest,
            "discovery_complete": not discovery_issues,
            "input_outcomes": input_outcomes,
            "issues": issues,
            "file_analysis_scope": "supported file-local checks; cross-workflow completeness is reported separately",
            "cross_workflow_analysis": {
                "attempted": bool(workflow_inputs), "completed": cross_complete,
                "status": cross_status, "workflows_considered": len(workflow_inputs),
                "issues": cross_issues,
            },
            "literal_runner_matrix_limits": {
                "axes": MAX_MATRIX_AXES, "combinations": MAX_MATRIX_COMBINATIONS,
            },
        },
        "summary": {
            # Preserve the legacy count as an alias; it has always counted reads.
            "files_inspected": len(input_files), "files_read": len(input_files),
            "files_fully_analyzed": sum(item["status"] == "COMPLETE" for item in input_outcomes),
            "files_partial": sum(item["status"] == "PARTIAL" for item in input_outcomes),
            "files_unsupported": sum(item["status"] == "UNSUPPORTED" for item in input_outcomes),
            "files_not_read": sum(not item["read"] for item in input_outcomes),
            "findings": len(findings), "errors": len(errors),
        },
        "findings": findings,
        "errors": errors,
    }
    rendered = {
        REPORT_NAME: _json_bytes(report),
        SARIF_NAME: _json_bytes(_sarif(report)),
        MARKDOWN_NAME: _markdown(report).encode("utf-8"),
    }
    for name, content in rendered.items():
        _atomic_write(output_root / name, content.decode("utf-8"))
    write_json_report({
        "stage3_schema_version": "1.0",
        "state": "COMPLETE",
        "qualification_status": status,
        "input_digest": source_digest,
        "files": {
            name: {"bytes": len(data), "sha256": _sha(data)}
            for name, data in sorted(rendered.items())
        },
    }, output_root / MANIFEST_NAME)
    return BuildScanOutcome(report=report, exit_code=code)
