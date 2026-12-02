#!/usr/bin/env python3
"""Validate one activation push and create its durable, create-only claim ref.

Run this in a dedicated contents:write job before paid work. The paid job must
independently reject run attempts other than 1: GitHub can reuse successful job
outputs when only failed jobs are rerun. No request is retried or resumed here.
--check-only validates local/event inputs without a token or network request.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
from typing import Callable, Mapping


REPOSITORY = "Bropdrop/WolfTrap"
SOURCE_REF = "refs/heads/research/repo-api-pilot-v1"
CLAIM_REF = "refs/heads/research/api-smoke-claim-2026-12-01-v2"
RUN_ID = "wolftrap-repo-api-smoke-2026-12-01-v2"
MODEL = "gpt-6.1-terra"
# One readiness probe, followed only on success by six paired source reviews.
MAX_GENERATION_REQUESTS = 7
# The owner raised the total ceiling to $20; retain v1's unresolved reservation.
BUDGET_USD = "19.7747375"  # $20.00 - $0.2252625; not provider-reported spending.
LAUNCH_PATH = "docs/repo-api-pilot/LAUNCH-v2.json"
PREPARATION_PATH = "docs/repo-api-pilot/PREPARATION.json"
SCHEMA_PATH = "docs/repo-api-pilot/response.schema.json"
LAUNCH_FIELDS = frozenset({
    "expected_parent_sha", "run_id", "model", "max_generation_requests",
    "budget_usd", "preparation_sha256", "schema_sha256",
})
API_HOST = "api.github.com"
API_PATH = "/repos/Bropdrop/WolfTrap/git/refs"
MAX_LAUNCH_BYTES = 16 * 1024
MAX_EVENT_BYTES = 2 * 1024 * 1024
MAX_FROZEN_FILE_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
HTTP_TIMEOUT_SECONDS = 15
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
GitRead = Callable[[tuple[str, ...]], bytes]


class ClaimError(Exception):
    """Only fixed reason codes reach the CLI; never exception or response text."""

    def __init__(self, code: str, *, attempted: bool = False, confirmed: bool = False):
        super().__init__(code)
        self.code = code
        self.attempted = attempted
        self.confirmed = confirmed


def _object(data: bytes, code: str) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ValueError

    try:
        result = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                            parse_constant=invalid_constant)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise ClaimError(code) from None


def _regular_bytes(path: Path, maximum: int, code: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
                raise ClaimError(code)
            data = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
            if (len(data) > maximum or len(data) != before.st_size
                    or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns)):
                raise ClaimError(code)
            return data
    except OSError:
        raise ClaimError(code) from None


def _repo_path(root: Path, relative: str) -> Path:
    current = root
    for part in Path(relative).parts:
        current = current / part
        if current.is_symlink():
            raise ClaimError("REPOSITORY_INPUT_SYMLINK")
    return current


def _git_reader(root: Path) -> GitRead:
    def read(args: tuple[str, ...]) -> bytes:
        environment = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
        try:
            result = subprocess.run(
                ["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
                 "-c", "core.pager=cat", "-C", str(root), *args],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
                timeout=10, env=environment,
            )
        except (OSError, subprocess.SubprocessError):
            raise ClaimError("GIT_READ_FAILED") from None
        # All calls are single-object or single-fixed-path reads. Blob size is
        # checked before cat-file; no diff bodies or external diff drivers run.
        if result.returncode != 0 or len(result.stdout) > MAX_FROZEN_FILE_BYTES:
            raise ClaimError("GIT_READ_FAILED")
        return result.stdout
    return read


def _commit(read: GitRead, revision: str) -> str:
    try:
        value = read(("rev-parse", "--verify", revision)).decode("ascii").strip()
    except (UnicodeError, OSError):
        raise ClaimError("GIT_COMMIT_INVALID") from None
    if not SHA1.fullmatch(value):
        raise ClaimError("GIT_COMMIT_INVALID")
    return value


def validate_launch(
    root: Path, launch_path: str = LAUNCH_PATH, *, env: Mapping[str, str],
    event: dict | None = None, git_read: GitRead | None = None,
) -> str:
    """Return validated HEAD; this function has no network or token dependency."""
    root = root.resolve()
    if launch_path != LAUNCH_PATH:
        raise ClaimError("LAUNCH_PATH_NOT_FIXED")
    if env.get("GITHUB_EVENT_NAME") != "push":
        raise ClaimError("PUSH_EVENT_REQUIRED")
    if env.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise ClaimError("REPOSITORY_MISMATCH")
    if env.get("GITHUB_REF") != SOURCE_REF:
        raise ClaimError("SOURCE_REF_MISMATCH")
    if env.get("GITHUB_RUN_ATTEMPT") != "1":
        raise ClaimError("FIRST_ATTEMPT_REQUIRED")
    if event is None:
        event_path = env.get("GITHUB_EVENT_PATH")
        if not isinstance(event_path, str) or not event_path:
            raise ClaimError("EVENT_FILE_UNAVAILABLE")
        event = _object(_regular_bytes(Path(event_path), MAX_EVENT_BYTES,
                                     "EVENT_FILE_UNAVAILABLE"), "EVENT_JSON_INVALID")
    if not isinstance(event, dict):
        raise ClaimError("EVENT_JSON_INVALID")
    event_repo = event.get("repository")
    if not isinstance(event_repo, dict) or event_repo.get("full_name") != REPOSITORY:
        raise ClaimError("EVENT_REPOSITORY_MISMATCH")
    if event.get("ref") != SOURCE_REF or event.get("deleted") is True:
        raise ClaimError("EVENT_REF_MISMATCH")

    read = git_read or _git_reader(root)
    head = _commit(read, "HEAD^{commit}")
    parent = _commit(read, "HEAD^")
    parents = read(("rev-list", "--parents", "-n", "1", head)).split()
    if parents != [head.encode("ascii"), parent.encode("ascii")]:
        raise ClaimError("SINGLE_PARENT_REQUIRED")
    if event.get("after") != head or env.get("GITHUB_SHA") != head:
        raise ClaimError("HEAD_MISMATCH")
    if event.get("before") != parent:
        raise ClaimError("PUSH_PARENT_MISMATCH")

    launch_bytes = _regular_bytes(_repo_path(root, LAUNCH_PATH), MAX_LAUNCH_BYTES,
                                  "LAUNCH_FILE_UNAVAILABLE")
    launch = _object(launch_bytes, "LAUNCH_JSON_INVALID")
    if set(launch) != LAUNCH_FIELDS:
        raise ClaimError("LAUNCH_FIELDS_MISMATCH")
    if launch["expected_parent_sha"] != parent:
        raise ClaimError("LAUNCH_PARENT_MISMATCH")
    if (launch["run_id"] != RUN_ID or launch["model"] != MODEL
            or type(launch["max_generation_requests"]) is not int
            or launch["max_generation_requests"] != MAX_GENERATION_REQUESTS
            or launch["budget_usd"] != BUDGET_USD):
        raise ClaimError("LAUNCH_LIMITS_MISMATCH")

    if read(("ls-tree", "-z", parent, "--", LAUNCH_PATH)):
        raise ClaimError("LAUNCH_ALREADY_IN_PARENT")
    entry = read(("ls-tree", "-z", head, "--", LAUNCH_PATH))
    match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\t" + re.escape(LAUNCH_PATH.encode()) + rb"\x00", entry)
    if not match:
        raise ClaimError("LAUNCH_NOT_REGULAR_HEAD_FILE")
    blob = match.group(1).decode("ascii")
    size = read(("cat-file", "-s", blob)).strip()
    if not re.fullmatch(rb"[0-9]{1,8}", size) or int(size) > MAX_LAUNCH_BYTES:
        raise ClaimError("LAUNCH_BLOB_INVALID")
    if read(("cat-file", "blob", blob)) != launch_bytes:
        raise ClaimError("LAUNCH_WORKTREE_MISMATCH")
    added = read(("diff", "--no-ext-diff", "--no-textconv", "--name-status",
                  "--no-renames", parent, head, "--"))
    if added != ("A\t" + LAUNCH_PATH + "\n").encode("ascii"):
        raise ClaimError("ACTIVATION_DIFF_NOT_LAUNCH_ONLY")

    for field, relative in (("preparation_sha256", PREPARATION_PATH),
                            ("schema_sha256", SCHEMA_PATH)):
        expected = launch[field]
        if not isinstance(expected, str) or not SHA256.fullmatch(expected):
            raise ClaimError("FROZEN_HASH_INVALID")
        actual = hashlib.sha256(_regular_bytes(
            _repo_path(root, relative), MAX_FROZEN_FILE_BYTES, "FROZEN_FILE_UNAVAILABLE"
        )).hexdigest()
        if actual != expected:
            raise ClaimError("FROZEN_HASH_MISMATCH")
    if _commit(read, "HEAD^{commit}") != head or _commit(read, "HEAD^") != parent:
        raise ClaimError("CHECKOUT_CHANGED")
    return head


def acquire_claim(head: str, token: str, *, connection_factory=None) -> None:
    """Make exactly one create-reference POST; ambiguous outcomes never resume.

    https://docs.github.com/en/rest/git/refs#create-a-reference
    A pre-existing ref rejects creation. No lookup, PATCH, DELETE, or force
    operation is available in this function, including after request failure.
    """
    if not isinstance(token, str) or not token:
        raise ClaimError("GITHUB_TOKEN_MISSING")
    if len(token) > 8192 or any(not 33 <= ord(char) <= 126 for char in token):
        raise ClaimError("GITHUB_TOKEN_INVALID")
    if not isinstance(head, str) or not SHA1.fullmatch(head):
        raise ClaimError("GIT_COMMIT_INVALID")
    factory = connection_factory or http.client.HTTPSConnection
    connection = None
    try:
        connection = factory(API_HOST, port=443, timeout=HTTP_TIMEOUT_SECONDS,
                             context=ssl.create_default_context())
        body = json.dumps({"ref": CLAIM_REF, "sha": head}, separators=(",", ":")).encode("ascii")
        connection.request("POST", API_PATH, body=body, headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "WolfTrap-repo-api-smoke-claim/2",
            "X-GitHub-Api-Version": "2026-03-10",
        })
        response = connection.getresponse()
        # http.client does not follow redirects. Read at most the fixed cap plus
        # one detection byte, never log a server response or exception detail.
        data = response.read(MAX_RESPONSE_BYTES + 1)
        if response.status != 201:
            raise ClaimError("CLAIM_HTTP_REJECTED", attempted=True)
        if not isinstance(data, bytes) or len(data) > MAX_RESPONSE_BYTES:
            raise ClaimError("CLAIM_RESPONSE_INVALID", attempted=True)
        try:
            document = _object(data, "CLAIM_RESPONSE_INVALID")
        except ClaimError:
            raise ClaimError("CLAIM_RESPONSE_INVALID", attempted=True) from None
        obj = document.get("object")
        if (document.get("ref") != CLAIM_REF or not isinstance(obj, dict)
                or obj.get("type") != "commit" or obj.get("sha") != head):
            raise ClaimError("CLAIM_RESPONSE_MISMATCH", attempted=True)
    except ClaimError:
        raise
    except Exception:
        # A timeout can happen after GitHub created the ref. Do not retry or
        # infer that the reservation is absent from the missing acknowledgement.
        raise ClaimError("CLAIM_REQUEST_UNCONFIRMED", attempted=True) from None
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass


def _output_fd(env: Mapping[str, str]) -> int:
    path = env.get("GITHUB_OUTPUT")
    if not isinstance(path, str) or not path:
        raise ClaimError("GITHUB_OUTPUT_UNAVAILABLE")
    fd = None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError
        return fd
    except OSError:
        if fd is not None:
            os.close(fd)
        raise ClaimError("GITHUB_OUTPUT_UNAVAILABLE") from None


class _Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise ClaimError("CLI_ARGUMENTS_INVALID")


def main(argv=None, *, env=None, event=None, git_read=None,
         connection_factory=None, root=None) -> int:
    fd = None
    try:
        parser = _Parser(description=__doc__)
        parser.add_argument("--launch", default=LAUNCH_PATH)
        parser.add_argument("--check-only", action="store_true")
        args = parser.parse_args(argv)
        environment = os.environ if env is None else env
        repository_root = Path(__file__).resolve().parents[1] if root is None else Path(root)
        head = validate_launch(repository_root, args.launch, env=environment,
                               event=event, git_read=git_read)
        if args.check_only:
            print(json.dumps({"status": "CHECKED_ONLY", "head_sha": head,
                              "run_id": RUN_ID, "claim_attempted": False,
                              "claim_confirmed": False}, sort_keys=True))
            return 0
        # A missing output channel must not consume the durable reservation.
        fd = _output_fd(environment)
        acquire_claim(head, environment.get("GITHUB_TOKEN"),
                      connection_factory=connection_factory)
        try:
            line = ("claim_sha=" + head + "\n").encode("ascii")
            if os.write(fd, line) != len(line):
                raise OSError
            os.fsync(fd)
        except OSError:
            raise ClaimError("CLAIM_OUTPUT_UNCONFIRMED", attempted=True, confirmed=True) from None
        print(json.dumps({"status": "CLAIMED", "claim_ref": CLAIM_REF,
                          "claim_sha": head, "run_id": RUN_ID,
                          "claim_attempted": True, "claim_confirmed": True}, sort_keys=True))
        return 0
    except ClaimError as error:
        print(json.dumps({"status": "BLOCKED", "reason": error.code,
                          "claim_attempted": error.attempted,
                          "claim_confirmed": error.confirmed}, sort_keys=True))
        return 2
    except Exception:
        print(json.dumps({"status": "BLOCKED", "reason": "INTERNAL_VALIDATION_ERROR"}, sort_keys=True))
        return 2
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
