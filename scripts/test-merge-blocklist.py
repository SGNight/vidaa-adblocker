#!/usr/bin/env python3
"""One test for the two-layer merge in merge-blocklist.py.

Everything runs on local fixtures - no network, no TV - because what the
second layer could break is all about what the tool does with the bytes it
was given: the union of the layers, the allowlist subtraction, the rules
the VIDAA list keeps but disables, and the refusal to write a list whose
bytes do not match the pin.

    python3 scripts/test-merge-blocklist.py
"""

import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "merge-blocklist.py")

OURS = "! curated\n||ours.example^\n"
ALLOW = "! allow\n||keep.example^\n"
LAYER1 = "! general\n||general.example^\n||keep.example^\n"
# The VIDAA list keeps a rule in the file but disables it with a '!'.
LAYER2 = "! vendor\n||vendor.example^\n! ||disabled.example^\n||keep.example^\n"
# The vendor layer has a host-count floor, so the fixture needs the bulk.
FILLER = "".join("||filler-%d.example^\n" % i for i in range(120))


def write(tmp, name, body):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    return path


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def run(args, expect=0):
    proc = subprocess.run(
        [sys.executable, TOOL] + args, capture_output=True, text=True
    )
    if proc.returncode != expect:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(
            "FAIL: %s exited %d, expected %d"
            % (" ".join(args), proc.returncode, expect)
        )
    return proc.stdout


def hosts_of(path):
    body = open(path, encoding="utf-8").read()
    hosts = set(
        line.strip()[2:-1] for line in body.splitlines() if line.startswith("||")
    )
    return hosts, body


def main():
    with tempfile.TemporaryDirectory() as tmp:
        ours = write(tmp, "ours.txt", OURS)
        allow = write(tmp, "allow.txt", ALLOW)
        one = write(tmp, "layer1.txt", LAYER1)
        two = write(tmp, "layer2.txt", LAYER2 + FILLER)
        out = os.path.join(tmp, "merged.txt")

        base = [
            "--ours", ours,
            "--allow", allow,
            "--from-file", one,
            "--expect-sha256", "",
            "--min-hosts", "0",
            "--vidaa-file", two,
            "--vidaa-expect-sha256", digest(two),
            "--out", out,
        ]

        # 1. both layers land, the allowlist takes its host back, and the
        #    rule the vendor list keeps disabled stays out.
        run(base)
        hosts, body = hosts_of(out)
        want = {"ours.example", "general.example", "vendor.example"}
        want |= {"filler-%d.example" % i for i in range(120)}
        if hosts != want:
            raise SystemExit(
                "FAIL: merged hosts %s, expected %s"
                % (sorted(hosts)[:6], sorted(want)[:6])
            )
        if "disabled.example" in body:
            raise SystemExit("FAIL: a disabled (!) rule reached the merged list")
        if "keep.example" in body:
            raise SystemExit("FAIL: an allowlisted host reached the merged list")

        # 2. --no-vidaa drops the vendor layer and nothing else.
        out2 = os.path.join(tmp, "merged2.txt")
        args = list(base) + ["--no-vidaa"]
        args[args.index(out)] = out2
        run(args)
        hosts2, _ = hosts_of(out2)
        if "vendor.example" in hosts2 or hosts2 != {"ours.example", "general.example"}:
            raise SystemExit("FAIL: --no-vidaa left %s" % sorted(hosts2))

        # 3. bytes that do not match the pin stop the tool before it writes.
        out3 = os.path.join(tmp, "merged3.txt")
        args = list(base)
        args[args.index(out)] = out3
        args[args.index("--vidaa-expect-sha256") + 1] = "0" * 64
        run(args, expect=2)
        if os.path.exists(out3):
            raise SystemExit("FAIL: the tool wrote a list it had refused")

    print("OK - the two-layer merge behaves")
    return 0


if __name__ == "__main__":
    sys.exit(main())
