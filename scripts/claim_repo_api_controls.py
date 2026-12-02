#!/usr/bin/env python3
"""Create one permanent claim for the fixed authored-control API trial.

The shared claim validator is loaded from its explicit owned file into a private
module instance. Only the fixed trial identity, inputs and allowance change;
the v2 smoke module, its launch records and its permanent claims are untouched.
No environment variable or CLI option selects a different contract.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Mapping


REPOSITORY = "Bropdrop/WolfTrap"
SOURCE_REF = "refs/heads/research/repo-api-pilot-v1"
RUN_ID = "wolftrap-repo-api-controls-2026-12-01-v1"
CLAIM_REF = "refs/heads/research/api-controls-claim-2026-12-01-v1"
LAUNCH_PATH = "docs/repo-api-pilot/LAUNCH-controls-v1.json"
PREPARATION_PATH = "docs/repo-api-pilot/CONTROL-PREPARATION-v1.json"
SCHEMA_PATH = "docs/repo-api-pilot/response.schema.json"
MODEL = "gpt-6.1-terra"
# One readiness probe followed by sixteen paired authored-control reviews.
MAX_GENERATION_REQUESTS = 17
# $20.00 total less $1.5506300 held from the preceding smoke runs.
BUDGET_USD = "18.4493700"

_SPEC = importlib.util.spec_from_file_location(
    "_wolftrap_controls_claim_engine", Path(__file__).with_name("claim_repo_api_smoke.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("OWNED_CLAIM_ENGINE_UNAVAILABLE")
_engine = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_engine)
for _name in (
    "REPOSITORY", "SOURCE_REF", "RUN_ID", "CLAIM_REF", "LAUNCH_PATH",
    "PREPARATION_PATH", "SCHEMA_PATH", "MODEL", "MAX_GENERATION_REQUESTS",
    "BUDGET_USD",
):
    setattr(_engine, _name, globals()[_name])
del _name

ClaimError = _engine.ClaimError
LAUNCH_FIELDS = _engine.LAUNCH_FIELDS


def validate_launch(root: Path, launch_path: str = LAUNCH_PATH, *,
                    env: Mapping[str, str], event=None, git_read=None) -> str:
    # Pass the path explicitly: the shared function's definition-time default
    # belongs to v2 and is intentionally not used for the control trial.
    return _engine.validate_launch(root, launch_path, env=env, event=event,
                                   git_read=git_read)


def acquire_claim(head: str, token: str, *, connection_factory=None) -> None:
    return _engine.acquire_claim(head, token, connection_factory=connection_factory)


def main(argv=None, *, env=None, event=None, git_read=None,
         connection_factory=None, root=None) -> int:
    return _engine.main(argv, env=env, event=event, git_read=git_read,
                        connection_factory=connection_factory, root=root)


if __name__ == "__main__":
    raise SystemExit(main())
