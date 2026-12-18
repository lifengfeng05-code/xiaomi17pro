#!/usr/bin/env python3
"""Read the pinned iOS HFS+ root from Android and report available space."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess

REPO = Path(__file__).resolve().parents[3]
OFFICIAL_TOOL = REPO / "tools" / "ioslog_fetch.py"


def load_hfs_tool():
    spec = importlib.util.spec_from_file_location("ioslog_fetch", OFFICIAL_TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def walk(children, parent=2, prefix=""):
    for name, value in children.get(parent, {}).items():
        path = prefix + name
        if value[0] == 1:
            yield from walk(children, value[1], path + "/")
        else:
            yield path, value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb", help="adb executable")
    parser.add_argument("--serial", help="ADB device serial when multiple devices are connected")
    parser.add_argument("--image", default="/data/local/tmp/iosroot3.img",
                        help="pinned iOS root path on Android")
    parser.add_argument("--catalog", action="store_true",
                        help="also count diagnostic traces and shader cache allocations")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args()
    if args.serial:
        os.environ["ANDROID_SERIAL"] = args.serial
    adb_args = [args.adb] + (["-s", args.serial] if args.serial else [])
    booted = subprocess.run(adb_args + ["shell", "getprop sys.boot_completed"],
                            capture_output=True, check=True, timeout=30).stdout.strip()
    if booted != b"1":
        raise SystemExit("Android is not ready")

    tool = load_hfs_tool()
    tool.ADB = args.adb
    tool.IMG = args.image
    remote = tool.Remote()
    header = remote.read(1024, 512)
    if header[:2] not in (b"H+", b"HX"):
        raise SystemExit("The pinned image has no HFS+ volume header")
    block_size, total_blocks, free_blocks = struct.unpack_from(">3I", header, 0x28)
    if not block_size or not total_blocks or free_blocks > total_blocks:
        raise SystemExit("Invalid HFS+ allocation fields")
    # sweet_hfs hfs_vfsops.c reserves 1% of a root volume, capped at 250 MiB.
    reserve_blocks = min(total_blocks // 100, (250 << 20) // block_size)
    report = {
        "image": args.image,
        "block_size": block_size,
        "total_mib": round(total_blocks * block_size / 2**20, 1),
        "header_free_mib": round(free_blocks * block_size / 2**20, 1),
        "root_reserve_mib": round(reserve_blocks * block_size / 2**20, 1),
        "estimated_non_root_available_mib": round(max(0, free_blocks - reserve_blocks) * block_size / 2**20, 1),
    }
    if args.catalog:
        hfs = tool.HFS(remote)
        children = {}
        for (parent, name), value in hfs.walk().items():
            children.setdefault(parent, {})[name] = value
        traces = 0
        trace_bytes = 0
        cache_bytes = 0
        cache_files = 0
        for path, value in walk(children):
            fork, _flags = value[3]
            allocated = fork[1] * hfs.bs
            if path.startswith("private/var/db/diagnostics/Persist/") and path.endswith(".tracev3"):
                traces += 1
                trace_bytes += allocated
            if "/m2v/" in path:
                cache_files += 1
                cache_bytes += allocated
        report.update(persist_traces=traces,
                      persist_allocated_mib=round(trace_bytes / 2**20, 1),
                      m2v_files=cache_files,
                      m2v_allocated_mib=round(cache_bytes / 2**20, 1))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"HFS+ root {report['total_mib']:.1f} MiB, header free {report['header_free_mib']:.1f} MiB")
        print(f"Root reserve {report['root_reserve_mib']:.1f} MiB, estimated ordinary-process space {report['estimated_non_root_available_mib']:.1f} MiB")
        if args.catalog:
            print(f"Persist traces {traces}, {report['persist_allocated_mib']:.1f} MiB allocated")
            print(f"Metal cache {cache_files} files, {report['m2v_allocated_mib']:.1f} MiB allocated")


if __name__ == "__main__":
    main()
