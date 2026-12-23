"""Count known network stages in a local serial capture without printing raw lines."""

import argparse
import collections
import json
import re
from pathlib import Path


PATTERNS = {
    "wifi_selected": re.compile(r"nw: pk: selected ", re.I),
    "wifi_no_candidate": re.compile(r"nw: pk: no usable candidate", re.I),
    "wifi_association": re.compile(r"nw: pk: association: (-?\d+)", re.I),
    "wifi_failed": re.compile(r"nw: pk: connection failed (-?\d+)", re.I),
    "wifi_link_up": re.compile(r"nw: pk: en0 link UP", re.I),
    "wifi_online": re.compile(r"nw: pk: join: 0 \(online 1\)", re.I),
    "modem_ready": re.compile(r"mpss: THE MODEM IS UP \(READY after", re.I),
    "modem_ready_timeout": re.compile(r"mpss: no READY from the modem", re.I),
    "cell_registered": re.compile(r"mpss: nas: registered(?:;| again)", re.I),
    "cell_data_session": re.compile(r"mpss: wds: THE DATA SESSION IS STARTED", re.I),
}


def summarize(stream):
    counts = collections.Counter()
    for raw in stream:
        line = raw.decode("utf-8", errors="replace")
        for name, pattern in PATTERNS.items():
            match = pattern.search(line)
            if match:
                label = name + ("/" + match.group(1) if match.lastindex else "")
                counts[label] += 1
    return dict(sorted(counts.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Local serial capture file")
    args = parser.parse_args()
    with args.capture.open("rb") as stream:
        print(json.dumps(summarize(stream), indent=2))


if __name__ == "__main__":
    main()
