#!/usr/bin/env python3
"""Archive selected old iOS diagnostics through read-only Android access."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from hfs_space_report import load_hfs_tool, walk

TRACE = re.compile(r"private/var/db/diagnostics/Persist/[a-fA-F0-9]{16}\.tracev3")


def adb_read(adb, serial, command):
    args = [adb] + (["-s", serial] if serial else [])
    return subprocess.run(args + ["shell", command], capture_output=True,
                          check=True, timeout=30).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--archive", action="store_true", help="copy selected traces to the host")
    mode.add_argument("--verify", action="store_true", help="compare host copies and phone files")
    parser.add_argument("--out", required=True, type=Path, help="new archive directory or existing one for verification")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial")
    parser.add_argument("--image", default="/data/local/tmp/iosroot3.img")
    parser.add_argument("--retain", type=int, default=12, help="newest trace files to keep off the cleanup list")
    parser.add_argument("--max-mib", type=int, default=96, help="maximum allocation to archive")
    args = parser.parse_args()
    if args.retain < 1 or args.max_mib < 1:
        parser.error("--retain and --max-mib must be positive")
    if args.serial:
        os.environ["ANDROID_SERIAL"] = args.serial
    if adb_read(args.adb, args.serial, "getprop sys.boot_completed").strip() != b"1":
        raise SystemExit("Android is not ready")

    tool = load_hfs_tool()
    tool.ADB, tool.IMG = args.adb, args.image
    remote = tool.Remote()
    hfs = tool.HFS(remote)
    children = {}
    for (parent, name), value in hfs.walk().items():
        children.setdefault(parent, {})[name] = value
    traces = sorted((path, value) for path, value in walk(children) if TRACE.fullmatch(path))
    selected = []
    allocated = 0
    for path, value in traces[:-args.retain]:
        fork, flags = value[3]
        size = fork[1] * hfs.bs
        if flags & 0x20 or not fork[0] or not size:
            continue
        if allocated + size > args.max_mib << 20:
            break
        selected.append((path, value))
        allocated += size
    if not selected:
        raise SystemExit("No eligible old traces")
    archive = args.out
    manifest_path = archive / "manifest.json"
    if args.archive:
        archive.mkdir(parents=True, exist_ok=False)
        report = []
    else:
        saved = json.loads(manifest_path.read_text(encoding="utf-8"))
        report = saved["files"]
        if ([item["path"] for item in report] != ["/" + path for path, _ in selected]
                or saved["retained_names"] != [p.rsplit("/", 1)[-1] for p, _ in traces[-args.retain:]]):
            raise SystemExit("The trace selection changed")
    for index, (path, value) in enumerate(selected):
        _, catalog_id, modified_hfs, (fork, _) = value
        data = hfs.read_fork(fork, catalog_id)
        if len(data) != fork[0]:
            raise SystemExit(f"Short read: {path}")
        digest = hashlib.sha256(data).hexdigest()
        target = archive / path.rsplit("/", 1)[-1]
        item = dict(path="/" + path, catalog_id=catalog_id,
                    modified_hfs=modified_hfs, bytes=len(data),
                    allocated_bytes=fork[1] * hfs.bs, sha256=digest)
        if args.verify:
            if item != report[index] or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise SystemExit(f"Archive or device file changed: {path}")
        else:
            with target.open("xb") as stream:
                stream.write(data)
            report.append(item)
    if args.archive:
        with manifest_path.open("x", encoding="utf-8") as stream:
            json.dump(dict(files=report, allocated_bytes=allocated,
                           retained_names=[p.rsplit("/", 1)[-1] for p, _ in traces[-args.retain:]]),
                      stream, indent=2)
            stream.write("\n")
    print(f"{'Verified' if args.verify else 'Archived'} {len(selected)} traces, {allocated / 2**20:.1f} MiB allocated; newest {args.retain} retained")


if __name__ == "__main__":
    main()
