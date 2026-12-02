#!/usr/bin/env python3
"""Reconstruct frozen review packets from local source bytes; never run target code.

This utility performs no network requests, repository checkout, imports of target
modules, or model calls. Source files must already be materialized from the
manifest's pinned Git blobs under CORPUS_ROOT/REPOSITORY_ID/SOURCE_PATH.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_lines(data: bytes) -> list[bytes]:
    """Split on LF only, retaining every original byte and line terminator."""
    chunks = data.split(b"\n")
    return [chunk + b"\n" for chunk in chunks[:-1]] + ([chunks[-1]] if chunks[-1] else [])


def render_section(section: dict, source: dict, data: bytes) -> tuple[bytes, bytes]:
    lines = source_lines(data)
    start, end = section["start_line"], section["end_line"]
    if type(start) is not int or type(end) is not int or not 1 <= start <= end <= len(lines):
        raise ValueError("Invalid original source line range")
    selected = lines[start - 1:end]
    rendered = (
        f"FILE {source['file_id']} PATH {source['path']} LINES {start}-{end}\n"
    ).encode("utf-8")
    for number, line in enumerate(selected, start):
        body = line[:-1] if line.endswith(b"\n") else line
        body.decode("utf-8", errors="strict")
        rendered += f"{number:06d} | ".encode("ascii") + body + b"\n"
    return b"".join(selected), rendered + b"\n"


def render_packet(packet: dict, repository: dict, sources: dict, data: dict) -> bytes:
    result = (
        f"PACKET {packet['packet_id']}\n"
        f"REPOSITORY {repository['repository_full_name']}\n"
        f"COMMIT {repository['commit']}\n"
        "SOURCE-ONLY EXCERPTS; omitted code is not implied absent.\n\n"
    ).encode("utf-8")
    for section in packet["sections"]:
        file_id = section["file_id"]
        selected, rendered = render_section(section, sources[file_id], data[file_id])
        if (len(selected), sha256(selected)) != (section["selected_bytes"], section["selected_sha256"]):
            raise ValueError("Selected source bytes do not match the frozen manifest")
        if (len(rendered), sha256(rendered)) != (section["numbered_section_bytes"], section["numbered_section_sha256"]):
            raise ValueError("Numbered section does not match the frozen manifest")
        result += rendered
    return result


def read_source(root: Path, repository_id: str, source: dict) -> bytes:
    relative = PurePosixPath(repository_id) / source["path"]
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Source path must remain inside the corpus directory")
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("Symbolic links are not source inputs")
    if not current.is_file() or current.stat().st_size > 1024 * 1024:
        raise ValueError("Source input is missing, not regular, or exceeds 1 MiB")
    data = current.read_bytes()
    data.decode("utf-8", errors="strict")
    if (len(data), sha256(data)) != (source["bytes"], source["sha256"]):
        raise ValueError("Full source file differs from the frozen Git blob")
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-root", required=True, type=Path)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).with_name("corpus.json"))
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    selection = {key: manifest[key] for key in (
        "schema", "format", "repositories", "source_files", "packets", "limits"
    )}
    encoded_selection = json.dumps(
        selection, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    if sha256(encoded_selection) != manifest["selection_sha256"]:
        raise ValueError("Manifest selection differs from its frozen digest")
    repositories = {item["repository_id"]: item for item in manifest["repositories"]}
    sources = {item["file_id"]: item for item in manifest["source_files"]}
    data = {key: read_source(args.corpus_root, item["repository_id"], item)
            for key, item in sources.items()}
    output = args.output_dir or args.corpus_root / "packets"
    if not args.verify_only:
        output.mkdir(parents=True, exist_ok=True)
    total = 0
    for packet in manifest["packets"]:
        raw = render_packet(packet, repositories[packet["repository_id"]], sources, data)
        if (len(raw), sha256(raw)) != (packet["numbered_bytes"], packet["numbered_sha256"]):
            raise ValueError("Packet differs from the frozen manifest")
        if len(raw) > manifest["limits"]["max_numbered_packet_bytes"]:
            raise ValueError("Packet exceeds the frozen byte limit")
        destination = output / (packet["packet_id"] + ".txt")
        if destination.parent != output or destination.is_symlink():
            raise ValueError("Invalid packet output path")
        if args.verify_only:
            if destination.read_bytes() != raw:
                raise ValueError("Saved packet differs from reconstructed bytes")
        else:
            destination.write_bytes(raw)
        total += len(raw)
    print(json.dumps({"packets": len(manifest["packets"]), "numbered_bytes": total,
                      "verified": True, "target_execution": False, "model_calls": 0}))


if __name__ == "__main__":
    main()
