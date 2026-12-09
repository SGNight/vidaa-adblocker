#!/usr/bin/env python3
"""Merge the curated alvidaa policy with the upstream blocklists.

The TV's own policy is `policy/adguard-blocklist.txt`: the VIDAA telemetry
sinks, the vendor ad hosts and the Google/YouTube ad and measurement hosts,
curated from the firmware on this model. It is small (44 hosts) and it is
ours.

Two upstream lists sit on top of it:

* **hagezi/dns-blocklists** - a general ad/tracker list; the "pro" tier
  alone is ~230k hosts. It is not curated for this TV: it knows nothing
  about vidaahub.com, and it blocks a couple of the TV's own services and
  a few of the hosts the video path needs.
* **ipanalytics/Hisense-VIDAA-DNS-Clean-TV-Blocklist** - a vendor list for
  Hisense/VIDAA TVs (148 hosts). It is the only public list that knows the
  hismarttv.com family, which is where the EU/EM/NA VIDAA TVs keep their
  ad and telemetry endpoints. On the 55M650ME it is inert - the unit
  never asks for a single one of those hosts - but the repo carries more
  than one model.

The tier is chosen for the *cost* as much as for the coverage: the
lookup is a label walk, so a bigger list costs memory and a longer
parse, not a slower query (measured on the unit: 0.750 ms per query
with 230 791 hosts and with 88 469 - findings 07 and 22).

So the merged list is the union of the curated policy and both upstream
lists, minus an allowlist of hosts that must never be blocked
(allowlist.txt).

Both the on-TV daemon (src/main.rs) and the host-side resolver
(dnsfilter.py) parse the file this tool writes, and they parse it the
same way, so the merged file is a fixed point: parse(merge(x)) == merge(x).

    ./scripts/merge-blocklist.py --out /tmp/merged.txt
    ./scripts/merge-blocklist.py --check /var/local/vidaa-adblocker/blocklist.txt
    ./scripts/merge-blocklist.py --no-vidaa --out /tmp/merged-no-vidaa.txt

Every upstream file is pinned to a commit, so a re-run produces the same
list until the pin is bumped on purpose.
"""

import argparse
import hashlib
import os
import sys
import urllib.request

HAGEZI_SHA = "69abb8a7ca47674d1ca952a556d514eab21dcde3"
HAGEZI_URL = (
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/"
    + HAGEZI_SHA
    + "/adblock/pro.txt"
)
# The sha256 of that file's content. The URL already pins the commit, so
# this is a second lock on the same bytes: a truncated download, a proxy
# error page or a silently reshaped list all parse into the wrong hosts.
HAGEZI_SHA256 = "abb915c1b98b06f4b81204647c5ee6874cca422c4508d988555df2584e805ee8"
# The floor on the host count. The light tier is ~88k; anything under this
# is a broken fetch, not a smaller list.
MIN_UPSTREAM_HOSTS = 1000

# The VIDAA list, pinned the same way as the general one: the URL pins the
# commit, the sha256 pins the bytes at that commit. It is the AdGuard
# edition of the file - the plain edition comments with '//', which is not
# AdGuard syntax and would parse into garbage.
VIDAA_SHA = "a56cffeb4974b09733f79d00bcdad5541baaaf21"
VIDAA_URL = (
    "https://raw.githubusercontent.com/ipanalytics/"
    "Hisense-VIDAA-DNS-Clean-TV-Blocklist/"
    + VIDAA_SHA
    + "/Blocked_Domains_AdGuard.txt"
)
VIDAA_SHA256 = "b0baa8acc5050145ea9d239e3890aae9fa81b6903deef4c936fc2c57f4e15589"
# The list parses to 148 hosts. The floor catches a truncated or reshaped
# download long before it would silently stop matching.
MIN_VIDAA_HOSTS = 100

HERE = os.path.dirname(os.path.abspath(__file__))
# the project root: the curated policy and the allowlist live there, one
# level up from this script
ROOT = os.path.dirname(HERE)


def parse(text):
    """Read an AdGuard-style list into a set of lower-case domains.

    Same rules as the Rust daemon and dnsfilter.py: '||host^',
    '|host^' and bare hosts; comments, blank lines and '$' tags dropped.

    A rule the VIDAA list keeps but disables ('! ||host^') is a comment
    for our parser - which is the point: the maintainer disabled the
    rules that would break a TV, and the disabled ones never reach the
    merged policy.
    """
    hosts = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("!"):
            # AdGuard list metadata ('! title: ...'), not a host
            continue
        line = line.split("$", 1)[0].strip()
        if line.startswith("||"):
            line = line[2:]
        elif line.startswith("|"):
            line = line[1:]
        if line.endswith("^"):
            line = line[:-1]
        line = line.strip().strip(".").lower()
        if not line or " " in line or ":" in line:
            continue
        hosts.add(line)
    return hosts


def read(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def fetch(url):
    """Fetch an upstream list as bytes.

    The bytes matter: the sha256 is taken over what came off the wire, not
    over a decoded copy of it, so a decoding quirk cannot make a corrupt
    download look like the pinned one.
    """
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def sanity_check(raw, digest, expect_sha256, upstream, min_hosts, label):
    """Refuse an upstream list that is not the pinned list.

    A truncated download, an HTML error page from a proxy, or a list that
    quietly changed shape all parse cleanly - into the wrong hosts, and the
    merged policy would silently stop matching. So the content is pinned by
    hash, and floored by host count.
    """
    problems = []
    if expect_sha256 and digest != expect_sha256:
        problems.append("sha256 %s, expected %s" % (digest, expect_sha256))
    if len(upstream) < min_hosts:
        problems.append(
            "only %d hosts, expected at least %d" % (len(upstream), min_hosts)
        )
    if raw[:64].lstrip().lower().startswith(b"<"):
        problems.append("the body looks like HTML, not a blocklist")
    if problems:
        print("SANITY CHECK FAILED for %s:" % label)
        for problem in problems:
            print("    - %s" % problem)
        return False
    return True


def label_for(path):
    """A stable label for the generated header.

    The absolute path of the machine that generated the list would make the
    output differ byte for byte between the host and the TV, and the merged
    list is supposed to be a fixed point. A project-relative path is stable
    everywhere; a path outside the project is used as it is.
    """
    absolute = os.path.abspath(path)
    if absolute.startswith(ROOT + os.sep):
        return os.path.relpath(absolute, ROOT)
    return absolute


def write_atomic(path, body):
    """Write the list so a reader never sees a half-written file.

    The daemon reloads the policy when the file changes, and a torn write
    would be read as a smaller policy - a hole in the blocking, not a
    failure. Same directory, so the rename is atomic.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(directory, "." + os.path.basename(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def render(hosts, ours_path, ours_n, layers, allow_path, allow_n):
    out = [
        "# vidaa-adblocker - merged DNS policy.",
        "#",
        "# curated policy : %s (%d hosts)" % (ours_path, ours_n),
    ]
    for layer in layers:
        out.append(
            "# %-14s : %s (%d hosts)" % (layer["kind"], layer["label"], layer["n"])
        )
    out.append(
        "# allowlist      : %s (%d hosts never blocked)" % (allow_path, allow_n)
    )
    out.extend([
        "#",
        "# Generated by merge-blocklist.py - do not edit by hand.",
        "",
    ])
    out.extend("||%s^" % host for host in sorted(hosts))
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ours", default=os.path.join(ROOT, "policy", "adguard-blocklist.txt"))
    parser.add_argument("--allow", default=os.path.join(ROOT, "allowlist.txt"))
    parser.add_argument("--from-url", default=HAGEZI_URL)
    parser.add_argument("--from-file", help="use a local copy instead of downloading")
    parser.add_argument(
        "--label",
        default="hagezi/dns-blocklists adblock/pro @ " + HAGEZI_SHA,
        help="how the upstream list is named in the generated header",
    )
    parser.add_argument("--out", help="write the merged list here")
    parser.add_argument("--check", help="compare an existing merged file with a fresh merge")
    parser.add_argument(
        "--expect-sha256",
        default=HAGEZI_SHA256,
        help="the sha256 the upstream content must have (empty string to skip)",
    )
    parser.add_argument(
        "--min-hosts",
        type=int,
        default=MIN_UPSTREAM_HOSTS,
        help="the upstream must yield at least this many hosts (0 to skip)",
    )
    parser.add_argument(
        "--vidaa-file",
        help="use a local copy of the VIDAA list instead of downloading it",
    )
    parser.add_argument(
        "--vidaa-expect-sha256",
        default=VIDAA_SHA256,
        help="the sha256 the VIDAA content must have (empty string to skip)",
    )
    parser.add_argument(
        "--no-vidaa",
        action="store_true",
        help="leave the VIDAA vendor list out of the merge",
    )
    args = parser.parse_args()

    layers = [
        {
            "kind": "upstream",
            "label": args.label,
            "url": args.from_url,
            "file": args.from_file,
            "sha256": args.expect_sha256,
            "min_hosts": args.min_hosts,
        },
    ]
    if not args.no_vidaa:
        layers.append({
            "kind": "vendor list",
            "label": (
                "ipanalytics/Hisense-VIDAA-DNS-Clean-TV-Blocklist @ " + VIDAA_SHA
            ),
            "url": VIDAA_URL,
            "file": args.vidaa_file,
            "sha256": args.vidaa_expect_sha256,
            "min_hosts": MIN_VIDAA_HOSTS,
        })

    ours = parse(read(args.ours))
    allow = parse(read(args.allow))

    upstream = set()
    for layer in layers:
        raw_bytes = read_bytes(layer["file"]) if layer["file"] else fetch(layer["url"])
        raw = raw_bytes.decode("utf-8", "replace")
        hosts = parse(raw)
        if not sanity_check(
            raw_bytes,
            hashlib.sha256(raw_bytes).hexdigest(),
            layer["sha256"],
            hosts,
            layer["min_hosts"],
            layer["file"] or layer["url"],
        ):
            return 2
        layer["n"] = len(hosts)
        layer["digest"] = hashlib.sha256(raw_bytes).hexdigest()
        upstream |= hosts

    dropped = sorted((upstream | ours) & allow)
    merged = (upstream | ours) - allow

    print("curated policy : %d hosts (%s)" % (len(ours), args.ours))
    for layer in layers:
        print(
            "%-14s : %s (%d hosts, %s)"
            % (layer["kind"], layer["label"], layer["n"], layer["file"] or layer["url"])
        )
        print("%-14s   sha256: %s (pinned)" % ("", layer["digest"]))
    print("allowlist      : %d hosts never blocked (%s)" % (len(allow), args.allow))
    print("upstream hits already in ours : %d" % len(upstream & ours))
    print("dropped by the allowlist       : %d" % len(dropped))
    for host in dropped:
        print("    - %s" % host)
    print("merged list    : %d hosts" % len(merged))

    body = render(
        merged,
        label_for(args.ours), len(ours),
        layers,
        label_for(args.allow), len(allow),
    )

    if args.check:
        if not os.path.exists(args.check):
            print("CHECK: %s does not exist" % args.check)
            return 1
        current = parse(read(args.check))
        if current == merged:
            print("CHECK: %s is up to date (%d hosts)" % (args.check, len(current)))
            return 0
        print("CHECK: %s is DRIFTED" % args.check)
        print("  only in the file : %d" % len(current - merged))
        print("  only in the merge : %d" % len(merged - current))
        return 1

    if args.out:
        write_atomic(args.out, body)
        print("wrote %s (%d bytes)" % (args.out, len(body)))
    else:
        sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
