"""Source-bound offline qualification using only newly authored synthetic inputs."""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import socket
import sys
import tempfile
from pathlib import Path

from wolftrap.build_scan import scan_build
from wolftrap.effect_scan import scan_effects, verify_effect_evidence
from wolftrap.report import write_json_report
from wolftrap.revision import capture_source_revision, repository_root
from wolftrap.test_runner import run_tests


def qualify_controls(output: Path) -> dict:
    builder = "def command():\n    return ['agent', '--yolo']\n"
    cases = [
        ("sync", {"run.py": "import subprocess\nsubprocess.run(['agent', '--yolo'])\n"}, 1, {"WT-EFFECT-001"}),
        ("async", {"run.py": "import asyncio\nasync def run():\n    await asyncio.create_subprocess_exec('agent', '--yolo')\n"}, 1, {"WT-EFFECT-001"}),
        ("split_sync", {"args.py": builder, "run.py": "import subprocess\nfrom args import command\nsubprocess.run(command())\n"}, 1, {"WT-EFFECT-001"}),
        ("split_async", {"args.py": builder, "run.py": "import asyncio\nfrom args import command\nasync def run():\n    await asyncio.create_subprocess_exec(*command())\n"}, 1, {"WT-EFFECT-001"}),
        ("safe_sync", {"run.py": "import subprocess\nHELP = '--yolo'\nsubprocess.run(['agent', '--help'])\n"}, 0, set()),
        ("safe_async", {"run.py": "import asyncio\nHELP = '--yolo'\nasync def run():\n    await asyncio.create_subprocess_exec('agent', '--help')\n"}, 0, set()),
        ("optional_owner", {"run.py": "def accept(user_id, allowed_user_id):\n    if allowed_user_id and user_id != allowed_user_id:\n        return None\n    return True\n"}, 1, {"WT-EFFECT-014"}),
        ("required_owner", {"run.py": "def accept(user_id, allowed_user_id):\n    if not allowed_user_id:\n        return None\n    if allowed_user_id and user_id != allowed_user_id:\n        return None\n    return True\n"}, 0, set()),
        ("broad_defaults", {"run.py": "class Settings:\n    host = '0.0.0.0'\n    proxy_auth_enabled = False\n"}, 1, {"WT-EFFECT-015"}),
        ("safe_defaults", {"run.py": "class Settings:\n    host = '127.0.0.1'\n    proxy_auth_enabled = True\n"}, 0, set()),
        ("partial_python", {"a.py": "def invalid(:\n", "b.py": "import subprocess\nsubprocess.run(['agent', '--yolo'])\n"}, 2, {"WT-EFFECT-001"}),
        ("bounded_python", {"a.py": "payload=['value']\n" + "if unknown:\n    payload=payload\n" * 10,
                            "args.py": builder, "run.py": "import asyncio\nfrom args import command\nasync def run():\n    await asyncio.create_subprocess_exec(*command())\n"}, 2, {"WT-EFFECT-001"}),
    ]
    summaries = {}
    with tempfile.TemporaryDirectory(prefix="wolftrap-synthetic-controls-") as temporary:
        root = Path(temporary)
        for name, sources, code, rules in cases:
            source = root / name
            source.mkdir()
            for relative, text in sources.items():
                (source / relative).write_text(text, encoding="utf-8")
            outcome = scan_effects(source, output / "effects" / name, files=list(sources))
            actual = {item["rule_id"] for item in outcome.report["findings"]}
            if outcome.exit_code != code or actual != rules:
                raise ValueError("synthetic effect control did not match its authored label")
            if name == "bounded_python" and "COLLECTION_VALUE_LIMIT" not in {
                issue["code"] for issue in outcome.report["coverage"]["python_analysis"]["issues"]
            }:
                raise ValueError("the local value-limit recovery control was not exercised")
            if verify_effect_evidence(output / "effects" / name) != outcome.report:
                raise ValueError("synthetic effect evidence did not verify")
            summaries[name] = {"exit_code": code, "rules": sorted(actual),
                               "status": outcome.report["qualification"]["status"]}

        source = root / "partial_build"
        workflows = source / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "a.yml").write_text(
            "on: pull_request\npermissions: {contents: read}\njobs:\n  unknown:\n"
            "    runs-on: '${{ inputs.runner }}'\n    steps:\n      - uses: actions/checkout@v4\n")
        (workflows / "b.yml").write_text(
            "on: pull_request\npermissions: {contents: read}\njobs:\n  known:\n"
            "    runs-on: self-hosted\n    steps:\n      - run: echo inert\n")
        build = scan_build(source, output / "build" / "partial")
        if (build.exit_code != 2 or build.report["summary"]["files_read"] != 2
                or build.report["summary"]["files_fully_analyzed"] != 1
                or {item["rule_id"] for item in build.report["findings"]} != {"WT-GHA-003", "WT-GHA-007"}):
            raise ValueError("partial build coverage lost a supported finding or overstated completion")

        (workflows / "a.yml").unlink()
        (workflows / "b.yml").write_text(
            "on: pull_request\npermissions: {contents: read}\njobs:\n  matrix:\n"
            "    strategy:\n      matrix:\n        os: [ubuntu-latest, self-hosted]\n"
            "    runs-on: '${{ matrix.os }}'\n    steps:\n      - run: echo inert\n")
        matrix = scan_build(source, output / "build" / "matrix")
        if (matrix.exit_code != 1 or matrix.report["summary"]["files_fully_analyzed"] != 1
                or {item["rule_id"] for item in matrix.report["findings"]} != {"WT-GHA-007"}):
            raise ValueError("literal runner matrix did not qualify")
    verify_effect_evidence(repository_root() / "tests/fixtures/effect_evidence_v1")
    return {"effects": summaries, "build_partial": build.report["summary"],
            "build_matrix": matrix.report["summary"], "legacy_effect_v1_verified": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--parent-netns")
    arguments = parser.parse_args()
    repo = repository_root()
    os.chdir(repo)
    # Direct script invocation starts with scripts/ on sys.path. The existing
    # regression modules import tests.helpers from this exact checkout.
    sys.path.insert(0, str(repo))
    source = capture_source_revision(repo)
    if source.dirty or source.commit_sha != arguments.expected_head:
        raise ValueError("qualification requires the clean expected source commit")
    offline = False
    if arguments.parent_netns:
        if (os.readlink("/proc/self/ns/net") == arguments.parent_netns
                or {name for _, name in socket.if_nameindex()} != {"lo"}):
            raise ValueError("network namespace is not isolated")
        offline = True
    output = arguments.output_dir.resolve()
    if output.is_relative_to(repo):
        raise ValueError("qualification output must be outside the checkout")
    output.mkdir(mode=0o700)
    tests, successful = run_tests(verbosity=1)
    write_json_report(tests, output / "unit-tests.json")
    if (not successful or tests["tests_run"] < 507 or tests["skipped"]
            or tests["expected_failures"] or tests["source_revision"] != source.to_dict()):
        raise ValueError("full source-bound regression suite did not qualify")
    controls = qualify_controls(output)
    if capture_source_revision(repo) != source:
        raise ValueError("source changed during qualification")
    index = {}
    for path in sorted(output.rglob("*")):
        if path.is_symlink():
            raise ValueError("qualification evidence contains a symlink")
        if path.is_file():
            raw = path.read_bytes()
            index[path.relative_to(output).as_posix()] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    expected_files = {"unit-tests.json"}
    for name in controls["effects"]:
        expected_files.update("effects/" + name + "/" + filename for filename in (
            "effect-scan.json", "effect-scan.md", "effect-scan.sarif", "effect-scan.manifest.json"))
    for name in ("partial", "matrix"):
        expected_files.update("build/" + name + "/" + filename for filename in (
            "build-scan.json", "build-scan.md", "build-scan.sarif", "build-scan.manifest.json"))
    if set(index) != expected_files:
        raise ValueError("qualification evidence does not match the declared file set")
    write_json_report({
        "schema": "wolftrap.static-authority-qualification/v1", "state": "COMPLETE",
        "status": "SYNTHETICALLY VERIFIED", "source_revision": source.to_dict(),
        "environment": {"python": platform.python_version(), "os": platform.system(),
                        "network_namespace_verified": offline},
        "tests_run": tests["tests_run"], "controls": controls, "files": index,
        "limits": ["Finite, newly authored synthetic controls; no real-world detection rate established.",
                   "No inspected target code executed or live target contacted; static findings remain conditional.",
                   "Unsigned hashes establish consistency, not source authenticity or production qualification."],
    }, output / "qualification.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
