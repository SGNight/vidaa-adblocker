#!/usr/bin/env python3
"""dnsfilter — the LAN resolver lane for a VIDAA TV.

The *list* of hosts to block lives in policy/adguard-blocklist.txt (one
level up from this script)
and applied it on the owner's Pi, through AdGuard Home, per client (ADGUARD_APPLY.md).
A TV on a LAN without AdGuard Home needs the filter itself. This is it: a small
UDP/TCP resolver that answers 0.0.0.0 for every blocked host and forwards the rest
to an upstream resolver (AdGuard DNS by default - the default pair; family
protection answers YouTube with Google's restricted page).

Layering (findings 09): the resolver carries the policy, the TV's iptables rules are
the kernel backstop, and drift-check.cjs asks whether the pair still holds.

Usage:
  python3 scripts/dnsfilter.py --listen 0.0.0.0 --port 5353 \\
      --blocklist policy/adguard-blocklist.txt \\
      --upstream 94.140.14.14 94.140.15.15
  python3 scripts/dnsfilter.py --selftest

Deliberately small: no cache (the blocklist is the policy, the upstream is fast),
no TLS (the DoH escape is blocked at the TV's kernel layer instead), no config file
(the blocklist is the config).
"""
import argparse
import os
import socket
import socketserver
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# the project root: the policy and the parser fixture live one level up
ROOT = os.path.dirname(HERE)
DEFAULT_BLOCKLIST = os.path.join(ROOT, "policy", "adguard-blocklist.txt")
# AdGuard DNS, the DEFAULT pair. The family-protection pair (.15/.16)
# answers YouTube with a CNAME to restrictmoderate.youtube.com - Google's
# restricted page - which left the YouTube app with no feed and no history.
DEFAULT_UPSTREAM = ["94.140.14.14", "94.140.15.15"]

TYPE_A = 1
TYPE_AAAA = 28


def parse_blocklist(path):
    """Read an AdGuard-style list into a set of lower-case domains.

    Accepts |host^, ||host^, bare hosts and 'host^'; ignores comments, blank
    lines, the $client=/$modifier tags AdGuard rules carry and the '!' list
    metadata. A line that still carries a space or a colon after that is not
    a bare host either (a hosts: line with a port, say), so it is dropped
    too.

    These are the same rules as the on-TV daemon (src/main.rs) and as
    merge-blocklist.py, and they have to stay the same: the
    merge tool writes the file this reads, and a rule one of the three knows
    and the others do not makes the merged list drift.
    """
    hosts = set()
    with open(path, encoding="utf-8", errors="replace") as handle:
        for raw in handle:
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


def is_blocked(host, hosts):
    """AdGuard ||host^ semantics: the domain and every subdomain of it.

    The set is walked label by label, not linearly: "a.b.example.com" is
    looked up as itself, then "b.example.com", "example.com", "com". A
    linear scan is fine for the curated 44-host policy and ruinous for a
    merged upstream list of ~230k hosts.
    """
    host = host.rstrip(".").lower()
    candidate = host
    while True:
        if candidate in hosts:
            return True
        if "." not in candidate:
            return False
        candidate = candidate.split(".", 1)[1]


def parse_question(msg):
    """(qname, qtype, qclass, end) for a DNS query, or None if malformed."""
    if len(msg) < 12:
        return None
    labels = []
    index = 12
    while True:
        if index >= len(msg):
            return None
        length = msg[index]
        if length == 0:
            index += 1
            break
        if length & 0xC0:
            return None
        index += 1
        if index + length > len(msg):
            # A truncated label: without this the slice below would be
            # short and the query would be answered under a wrong name.
            return None
        labels.append(msg[index:index + length].decode("latin-1"))
        index += length
    if index + 4 > len(msg):
        return None
    qtype = int.from_bytes(msg[index:index + 2], "big")
    qclass = int.from_bytes(msg[index + 2:index + 4], "big")
    return ".".join(labels).lower(), qtype, qclass, index + 4


def blocked_response(msg, qtype, end):
    """A response that answers nothing usable: 0.0.0.0 for A, NODATA otherwise.

    NODATA for AAAA is deliberate: a client that gets :: would stop trying
    IPv4, and a client that gets no AAAA falls back to A, which is blocked.
    """
    txid = msg[0:2]
    flags = 0x8000 | (msg[2] & 0x0100) | 0x0080
    answer = b""
    count = 0
    if qtype == TYPE_A:
        answer = b"\xc0\x0c" + struct.pack(">HHIH", TYPE_A, 1, 60, 4) + b"\x00\x00\x00\x00"
        count = 1
    header = txid + struct.pack(">HHHHH", flags, 1, count, 0, 0)
    return header + msg[12:end] + answer


def servfail(msg):
    """RCODE 2 for an upstream that did not answer."""
    txid = msg[0:2]
    flags = 0x8000 | (msg[2] & 0x0100) | 0x0080
    return txid + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + msg[12:]


def forward_tcp(query, upstream, timeout):
    """One DNS query over TCP — used when the UDP answer was truncated."""
    with socket.create_connection((upstream, 53), timeout=timeout) as sock:
        sock.sendall(struct.pack(">H", len(query)) + query)
        head = sock.recv(2)
        if len(head) < 2:
            raise OSError("short TCP response header")
        length = struct.unpack(">H", head)[0]
        data = b""
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                raise OSError("short TCP response body")
            data += chunk
    return data


def forward(query, upstreams, timeout=4.0):
    """Relay the query upstream; retry over TCP when the answer is truncated."""
    last = None
    for upstream in upstreams:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query, (upstream, 53))
                data, _ = sock.recvfrom(65535)
            if len(data) >= 4 and data[2] & 0x02:
                data = forward_tcp(query, upstream, timeout)
            return data
        except OSError as error:
            last = error
    raise last if last else OSError("no upstream")


class Filter:
    """The policy: a blocklist and an upstream list."""

    def __init__(self, path, upstreams, log):
        self.path = path
        self.hosts = parse_blocklist(path)
        self.stamp = stamp_of(path)
        self.upstreams = upstreams
        self.log = log

    def reload(self):
        """Re-read the blocklist when the file changed, like the TV daemon.

        The host lane and the TV lane read the same file.  Without this
        the host would keep serving the policy the TV has already moved
        on from, and the two would drift apart.
        """
        stamp = stamp_of(self.path)
        if stamp is None or stamp == self.stamp:
            return
        try:
            hosts = parse_blocklist(self.path)
        except OSError:
            return
        self.hosts = hosts
        self.stamp = stamp
        self.log("reloaded %d blocked hosts" % len(hosts))

    def handle(self, query):
        parsed = parse_question(query)
        if parsed is None:
            return servfail(query)
        qname, qtype, _qclass, end = parsed
        if is_blocked(qname, self.hosts):
            self.log("BLOCK %s (type %d)" % (qname, qtype))
            return blocked_response(query, qtype, end)
        try:
            answer = forward(query, self.upstreams)
        except OSError as error:
            self.log("FAIL  %s (%s)" % (qname, error))
            return servfail(query)
        self.log("PASS  %s (type %d)" % (qname, qtype))
        return answer


def stamp_of(path):
    """The mtime of a file, or None when it is not there."""
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


class UdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        sock.sendto(self.server.filter.handle(query), self.client_address)


class TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        # TCP can split the two bytes: read until there are two.
        head = b""
        while len(head) < 2:
            chunk = self.request.recv(2 - len(head))
            if not chunk:
                return
            head += chunk
        length = struct.unpack(">H", head)[0]
        query = b""
        while len(query) < length:
            chunk = self.request.recv(length - len(query))
            if not chunk:
                return
            query += chunk
        answer = self.server.filter.handle(query)
        self.request.sendall(struct.pack(">H", len(answer)) + answer)


class UdpServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    max_packet_size = 65535


class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def selftest():
    """Pure checks — no sockets, no TV."""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
        handle.write("# comment\n|rsc-ads.vidaahub.com^\n||ads.youtube.com^\nplain.example.org^\n")
        path = handle.name
    try:
        hosts = parse_blocklist(path)
    finally:
        os.unlink(path)
    assert hosts == {"rsc-ads.vidaahub.com", "ads.youtube.com", "plain.example.org"}, hosts
    assert is_blocked("rsc-ads.vidaahub.com", hosts)
    assert is_blocked("a.b.rsc-ads.vidaahub.com", hosts)
    assert not is_blocked("rsc-ads.vidaahub.com.evil.test", hosts)
    assert not is_blocked("youtube.com", hosts)
    assert not is_blocked("notads.youtube.com", hosts)
    assert is_blocked("ADS.YOUTUBE.COM", hosts)
    assert is_blocked("ads.youtube.com.", hosts)
    big = {"host%d.example%d.net" % (i, i) for i in range(88000)}
    assert is_blocked("host87999.example87999.net", big)
    assert not is_blocked("host87998.example87999.net", big)
    query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07youtube\x03com\x00" + struct.pack(">HH", TYPE_A, 1)
    parsed = parse_question(query)
    assert parsed and parsed[0] == "youtube.com" and parsed[1] == TYPE_A, parsed
    answer = blocked_response(query, TYPE_A, parsed[3])
    txid, flags, qd, an = struct.unpack(">HHHH", answer[:8])
    assert txid == 0x1234 and an == 1 and qd == 1, (txid, flags, qd, an)
    assert answer[-4:] == b"\x00\x00\x00\x00", answer[-4:]
    v6 = blocked_response(query, TYPE_AAAA, parsed[3])
    assert struct.unpack(">H", v6[6:8])[0] == 0, "AAAA must be NODATA, not ::"
    # the same fixture the daemon and the merge tool read: the three
    # parsers have to agree, or a rule one of them knows is a hole in
    # the blocking.
    fixture = os.path.join(ROOT, "parser-fixture.txt")
    expected = {
        "ads.example.com",
        "tracker.example.org",
        "bare.example.net",
        "tagged.example.com",
        "spaced.example.com",
    }
    ours = parse_blocklist(fixture)
    assert ours == expected, ours
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "merge_blocklist", os.path.join(HERE, "merge-blocklist.py")
    )
    merge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(merge)
    assert merge.parse(open(fixture, encoding="utf-8").read()) == expected
    # a truncated label must not be answered under a wrong name
    truncated = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xffshort"
    assert parse_question(truncated) is None
    # the policy is re-read when the file changes
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
        handle.write("||one.example^\n")
        path = handle.name
    try:
        lines = []
        policy = Filter(path, [], lines.append)
        assert policy.hosts == {"one.example"}, policy.hosts
        stamp = time.time_ns() + 1_000_000_000
        with open(path, "w") as handle:
            handle.write("||two.example^\n")
        os.utime(path, ns=(stamp, stamp))
        policy.reload()
        assert policy.hosts == {"two.example"}, policy.hosts
    finally:
        os.unlink(path)
    print("dnsfilter selftest: OK")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5353)
    parser.add_argument("--blocklist", default=DEFAULT_BLOCKLIST)
    parser.add_argument("--upstream", nargs="+", default=DEFAULT_UPSTREAM)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    hosts = parse_blocklist(args.blocklist)
    if not hosts:
        print("dnsfilter: blocklist is empty — refusing to serve a wide-open resolver", file=sys.stderr)
        return 2

    def log(line):
        print(line, flush=True)

    policy = Filter(args.blocklist, args.upstream, log)
    udp = UdpServer((args.listen, args.port), UdpHandler)
    udp.filter = policy
    tcp = TcpServer((args.listen, args.port), TcpHandler)
    tcp.filter = policy
    log("dnsfilter: %d blocked hosts, upstream %s, on %s:%d" % (len(hosts), ",".join(args.upstream), args.listen, args.port))

    def reload_loop():
        while True:
            time.sleep(10)
            policy.reload()

    threading.Thread(target=reload_loop, daemon=True).start()
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    try:
        udp.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
