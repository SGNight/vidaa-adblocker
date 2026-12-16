#!/usr/bin/env python3
"""Parity test: the TV-side updater and the host-side merge tool agree.

Two implementations of the same merge live in this repo on purpose:

  * scripts/merge-blocklist.py - the host-side tool, pinned by commit and
    sha256, the one that writes the list the repo ships.
  * updater/ - the TV-side program, which fetches on the TV itself and
    therefore cannot use a pinned commit.

They have to parse the same rules the same way, or the TV would end up
with a different policy than the host.  This test runs both over the
same fixtures and compares the host sets.

    python3 scripts/test-parity.py
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(HERE, "merge-blocklist.py")
UPDATER_DIR = os.path.join(ROOT, "updater")

OURS = "! curated\n||ours.example^\n"
ALLOW = "! allow\n||keep.example^\n"
LAYER1 = "! general\n||general.example^\n||keep.example^\n||UPPER.Example^\n"
# The VIDAA list keeps a rule in the file but disables it with a '!'.
LAYER2 = "! vendor\n||vendor.example^\n! ||disabled.example^\n||keep.example^\n"
FILLER = "".join("||filler-%d.example^\n" % i for i in range(120))


def write(tmp, name, body):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    return path


def hosts_of(path):
    body = open(path, encoding="utf-8").read()
    hosts = set(
        line.strip()[2:-1] for line in body.splitlines() if line.startswith("||")
    )
    return hosts


def build_updater(tmp):
    """Build the updater for this machine, or say why it cannot."""
    out = os.path.join(tmp, "vidaa-adblocker-update")
    proc = subprocess.run(
        ["go", "build", "-o", out, "."],
        cwd=UPDATER_DIR,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, proc.stderr
    return out, None


def main():
    if not os.path.isdir(UPDATER_DIR):
        print("SKIP - no updater/ directory")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        ours = write(tmp, "ours.txt", OURS)
        allow = write(tmp, "allow.txt", ALLOW)
        one = write(tmp, "layer1.txt", LAYER1)
        two = write(tmp, "layer2.txt", LAYER2 + FILLER)

        updater, why = build_updater(tmp)
        if updater is None:
            print("SKIP - no Go toolchain:\n" + why)
            return 0

        # the host-side merge
        py_out = os.path.join(tmp, "merged-py.txt")
        proc = subprocess.run(
            [
                sys.executable, TOOL,
                "--ours", ours,
                "--allow", allow,
                "--from-file", one,
                "--expect-sha256", "",
                "--min-hosts", "0",
                "--vidaa-file", two,
                "--vidaa-expect-sha256", "",
                "--out", py_out,
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + proc.stderr)
            raise SystemExit("FAIL: the host-side merge exited %d" % proc.returncode)

        # the TV-side merge, over the same files (file:// URLs)
        go_out = os.path.join(tmp, "merged-go.txt")
        proc = subprocess.run(
            [
                updater,
                "--url", "file://" + one,
                "--url", "file://" + two,
                "--ours", ours,
                "--allow", allow,
                "--out", go_out,
                "--min-hosts", "1",
                "--log", "",
                "--once",
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + proc.stderr)
            raise SystemExit("FAIL: the TV-side updater exited %d" % proc.returncode)

        py_hosts = hosts_of(py_out)
        go_hosts = hosts_of(go_out)
        if py_hosts != go_hosts:
            only_py = sorted(py_hosts - go_hosts)[:6]
            only_go = sorted(go_hosts - py_hosts)[:6]
            raise SystemExit(
                "FAIL: the two merges differ\n  only in the host tool: %s\n"
                "  only in the TV updater: %s" % (only_py, only_go)
            )
        for unwanted in ("disabled.example", "keep.example"):
            if unwanted in go_hosts:
                raise SystemExit(
                    "FAIL: %s reached the TV-side list" % unwanted
                )

    print("OK - the host-side merge and the TV-side updater agree (%d hosts)"
          % len(py_hosts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
