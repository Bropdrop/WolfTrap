"""Prepare Ergo requests and normalize imported responses without network IO."""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict
from pathlib import Path

from .ergo_provider import (MAX_PROMPT_BYTES, MAX_RESPONSE_BYTES,
                            ErgoConfig, ErgoError, build_request, parse_response)


def _read_bounded(path: Path, maximum: int) -> bytes:
    with path.open("rb") as source:
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("LOCAL_INPUT_LIMIT")
    return data


def _write_new(path: Path, value: dict) -> None:
    # An existing file, including a symlink, is never replaced.
    encoded = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as target:
        target.write(encoded)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("prepare", "normalize"):
        sub = commands.add_parser(command)
        sub.add_argument("--prompt-file", required=True, type=Path)
        sub.add_argument("--output", required=True, type=Path, help="new local JSON file")
        sub.add_argument("--profile", choices=("us.amazon.ergo-1.0", "global.amazon.ergo-1.0"),
                         default="us.amazon.ergo-1.0")
        sub.add_argument("--max-output-tokens", type=int, default=8192)
        if command == "normalize":
            sub.add_argument("--response-file", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        prompt = _read_bounded(args.prompt_file, MAX_PROMPT_BYTES).decode("utf-8")
        config = ErgoConfig(profile=args.profile, max_output_tokens=args.max_output_tokens)
        request = build_request(config, prompt)
        if args.command == "prepare":
            document = {
                "schema": "wolf.ergo.prepared-file.v1",
                "status": "PREPARED_ONLY",
                "transport": "NOT_RUN",
                "current_authorization": False,
                "endpoint": request.endpoint,
                "profile": request.profile,
                "request_sha256": request.request_sha256,
                "body_sha256": request.body_sha256,
                "body": json.loads(request.body),
            }
        else:
            raw = _read_bounded(args.response_file, MAX_RESPONSE_BYTES)
            result = parse_response(request, raw)
            document = {
                "schema": "wolf.ergo.imported-result.v1",
                "transport": "NOT_OBSERVED",
                "source": "UNVERIFIED_FILE_IMPORT",
                "result": asdict(result),
            }
        _write_new(args.output, document)
    except ErgoError as error:
        print(json.dumps({"status": "REJECTED", "reason_code": error.code}))
        return 2
    except (OSError, UnicodeError, ValueError):
        print(json.dumps({"status": "REJECTED", "reason_code": "LOCAL_INPUT_OR_OUTPUT_INVALID"}))
        return 2
    print(json.dumps({"status": "PREPARED_ONLY" if args.command == "prepare" else "UNTRUSTED_MODEL_TEXT",
                      "output": str(args.output), "current_authorization": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
