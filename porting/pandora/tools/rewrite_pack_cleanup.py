#!/usr/bin/env python3
"""Make a firmware pack with only locally backed-up diagnostic cleanup actions."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

PACK_SIZE = 64 << 20
PAGE = 4096
TRACE = re.compile(r"/private/var/db/diagnostics/Persist/[a-fA-F0-9]{16}\.tracev3")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unpack(raw):
    if len(raw) != PACK_SIZE or raw[:8] != b"PANDFW01":
        raise ValueError("Unexpected pack format or size")
    count, reserved = struct.unpack_from("<II", raw, 8)
    if not 0 < count <= 63 or reserved:
        raise ValueError("Invalid pack header")
    entries = {}
    ranges = []
    for index in range(count):
        name_bytes, offset, size = struct.unpack_from("<48sQQ", raw, 16 + index * 64)
        name = name_bytes.split(b"\0", 1)[0].decode("ascii")
        if not name or name in entries or offset < PAGE or offset % PAGE or offset + size > PACK_SIZE:
            raise ValueError("Invalid pack entry")
        entries[name] = raw[offset:offset + size]
        ranges.append((offset, offset + size))
    ranges.sort()
    if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
        raise ValueError("Overlapping pack entries")
    return entries


def pack(entries):
    out = bytearray(PACK_SIZE)
    out[:16] = b"PANDFW01" + struct.pack("<II", len(entries), 0)
    offset = PAGE
    for index, (name, data) in enumerate(entries.items()):
        if len(name.encode("ascii")) >= 48 or offset + len(data) > PACK_SIZE:
            raise ValueError("Pack is full")
        struct.pack_into("<48sQQ", out, 16 + index * 64, name.encode("ascii"), offset, len(data))
        out[offset:offset + len(data)] = data
        offset += (len(data) + PAGE - 1) & ~(PAGE - 1)
    return bytes(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--input-sha256", required=True, help="known SHA256 of the full input pack")
    parser.add_argument("--archive", required=True, type=Path,
                        help="directory created by archive_old_traces.py")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    source = args.input.read_bytes()
    if sha256(source) != args.input_sha256.lower():
        raise SystemExit("Input pack SHA256 mismatch")
    entries = unpack(source)
    old_entries = dict(entries)
    if "files.txt" not in entries:
        raise SystemExit("Input pack has no files.txt")
    manifest = json.loads((args.archive / "manifest.json").read_text(encoding="utf-8"))
    targets = []
    allocated = 0
    for item in manifest["files"]:
        path = item["path"]
        if not TRACE.fullmatch(path) or path in targets or path.rsplit("/", 1)[-1] in manifest["retained_names"]:
            raise SystemExit("Unexpected cleanup target")
        data = (args.archive / path.rsplit("/", 1)[-1]).read_bytes()
        if sha256(data) != item["sha256"] or len(data) != item["bytes"]:
            raise SystemExit("Backup mismatch")
        targets.append(path)
        allocated += item["allocated_bytes"]
    if not targets or allocated != manifest["allocated_bytes"]:
        raise SystemExit("Invalid archive total")
    lines = entries["files.txt"].splitlines(keepends=True)
    entries["files.txt"] = ("".join(f"! - {path}\n" for path in targets).encode("ascii")
                            + b"".join(line for line in lines if not line.startswith(b"! - ")))
    if len(entries["files.txt"]) > 16384:
        raise SystemExit("Cleanup list exceeds firmware manifest limit")
    if {name for name in entries if entries[name] != old_entries[name]} != {"files.txt"}:
        raise SystemExit("Unexpected entry change")
    new = pack(entries)
    if unpack(new) != entries:
        raise SystemExit("Repacked entries do not match")
    with args.output.open("xb") as stream:
        stream.write(new)
    print(json.dumps(dict(output_sha256=sha256(new), cleanup_count=len(targets),
                          cleanup_mib=round(allocated / 2**20, 1), changed_entries=["files.txt"])))


if __name__ == "__main__":
    main()
