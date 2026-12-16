# vidaa-adblocker

A DNS filter that runs **on the VIDAA TV itself** - one static binary, no
second box on the LAN.

It answers `0.0.0.0` for blocked hosts, forwards everything else, and
re-reads its policy file when the file changes, so a new blocklist is a push
rather than a reinstall.

The measurements, the traps and the reasoning behind this filter are in the
[alvidaa](https://github.com/SGNight/alvidaa) project, under
`docs/models/55M650ME/V0000.09.09C.P0930/`. Its sibling project is
[vidaa-su](https://github.com/SGNight/vidaa-su), the root daemon that puts this
filter on the TV.

## Features

- **One static binary** - `std` only, cross-compiled to
  `armv7-unknown-linux-musleabihf`; 470 KB on the TV, nothing to install
  beside it.
- **A merged ad + telemetry policy** - the curated VIDAA list, the
  [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) `adblock/pro`
  tier pinned at `69abb8a7`, the pinned ipanalytics vendor list, minus an
  allowlist that keeps the TV's own services working. 230 833 hosts on a
  55M650ME - 230 768 of them from the hagezi tier.
- **Constant cost per query** - the lookup is a label walk over a hash set,
  so the size of the list does not enter the query cost.
- **Hot reload** - the policy is re-read when the file's mtime changes.
- **The TV keeps it fresh** - `vidaa-adblocker-update` fetches the upstream
  list **on the TV**: on the first boot (there is no list yet) and then
  whenever the list on disk is more than 24 h old. The TV has no HTTPS
  client of its own, so the updater is a separate static binary with TLS in
  it. It refuses to refresh without the allowlist, refuses a merge below
  100 000 hosts and refuses one that would shrink the policy by half.
- **Refuses to start on an empty policy** - a filter that blocks nothing is a
  silent failure, and the owner would never notice.
- **NODATA for blocked AAAA** - the answer AdGuard Home gives, so a client
  falls back to A, which is blocked.
- **A host-side lane too** - `scripts/dnsfilter.py` serves the same policy
  for a LAN with no TV-side install.
- **A capped log** - the TV's `/var/local` is 105 MB.

## Install

The filter is **one static file, one policy file and one boot entry**.  The
policy is plain text and the binary re-reads it when it changes, so the
policy can be pushed later without touching the binary.

### 1. Build it

```sh
./scripts/build.sh        # target/armv7-unknown-linux-musleabihf/release/vidaa-adblocker
```

### 2. Merge the policy

On a host with network access:

```sh
./scripts/merge-blocklist.py --out blocklist.txt
```

It writes the merged list (230 833 hosts on a 55M650ME), pins every
upstream by content, and refuses to write a list whose bytes do not match
the pin.

### 3. Put the binary and the policy on the TV

```
/var/local/vidaa-adblocker/vidaa-adblocker     the binary
/var/local/vidaa-adblocker/blocklist.txt       the policy
/var/local/vidaa-adblocker/vidaa-adblocker.log  its log
```

The TV has no SSH and no adb, so the file bridge in the stock TV Browser
(`HiUtils_createRequest("fileWrite", {path: "../var/local/...", mode: 6,
writedata: "<file>"})`) or a raw-byte push from an already-working lane
carries the files.  The binary has to be executable afterwards -
`chmod 755 /var/local/vidaa-adblocker/vidaa-adblocker`; the bridge does
not carry the exec bit.

### 4. Launch it at boot

**From `rc.local`** - copy `scripts/tv-service.sh` to the TV as
`/var/local/vidaa-adblocker-service.sh` and add one line:

```sh
# /etc/rc.d/rc.local, or any boot script that runs as root
if [ -x /var/local/vidaa-adblocker-service.sh ]; then
    /var/local/vidaa-adblocker-service.sh &
fi
```

The script is **idempotent**: the filter is started only when no live one
holds the pidfile, so the boot entry and a supervisor can both call it
without ever running two resolvers on port 53.

**When `/etc` is read-only** - and on this firmware it is: `/` is a
`squashfs` mounted `ro`, so `rc.local` cannot be edited - the only lever
the stock boot script offers is the hook it already runs:

```sh
# /etc/rc.d/rc.local, as shipped:
#   if [ -e /var/local/otaTest.sh ]; then
#       chmod +x /var/local/otaTest.sh
#       /var/local/otaTest.sh &
#   fi
```

so the same service script goes into `/var/local/otaTest.sh`, or into any
script that it calls.  The [alvidaa project](https://github.com/SGNight/alvidaa)
does exactly this; its measured version is under
`docs/models/55M650ME/V0000.09.09C.P0930/`.

### 5. Point the TV's resolver at it

```
/var/local/etc/resolv.conf
  nameserver 127.0.0.1
  nameserver 94.140.14.14
  nameserver 94.140.15.15
  options timeout:2 attempts:2
```

The two AdGuard **default** resolvers stay as **fallbacks**: if the filter dies,
the TV keeps working DNS.  They are the default pair, not the family-protection
pair: family protection answers `www.youtube.com` and `youtubei.googleapis.com`
with a CNAME to `restrictmoderate.youtube.com` - Google's restricted page - and the
YouTube app then loads no feed, no account and no history (measured on the TV,
2026-12-11).  The DHCP client rewrites this file at every
boot, so the pin has to be **re-applied** - which is what the boot entry
above should do, next to the launch.

### 6. Check it

On the TV:

```sh
host www.youtube.com 127.0.0.1     # the real address
host ads.youtube.com 127.0.0.1     # 0.0.0.0 - blocked
```

A playback host that answers `0.0.0.0` means the allowlist is wrong; an
ad host that answers a real address means the policy is not loaded.

## Build and test

```sh
./scripts/build.sh                   # the armv7 binary for the TV
./scripts/build-updater.sh            # the armv7 updater for the TV
cargo test                           # 19 tests
(cd updater && go test ./...)         # 8 tests for the updater
python3 scripts/test-merge-blocklist.py   # the two-layer merge
python3 scripts/test-parity.py            # the Go and the Python agree
python3 scripts/dnsfilter.py --selftest   # the host-side lane
```

## Use

```sh
vidaa-adblocker --blocklist /var/local/vidaa-adblocker/blocklist.txt
```

| Flag | Default | What it does |
| --- | --- | --- |
| `--listen ADDR` | `127.0.0.1` | address to serve DNS on |
| `--port PORT` | `53` | the port |
| `--blocklist PATH` | `/var/local/vidaa-adblocker/blocklist.txt` | the policy file |
| `--upstream IP:PORT` | AdGuard default | where everything else goes |
| `--pidfile PATH` | - | write the pid, remove it on exit |
| `--redirect HOST=IP` | - | answer one host with a fixed address |
| `--redirect-file PATH` | `/var/local/vidaa-adblocker/redirects.txt` | redirect table, re-read on change |
| `--log-all` | off | log every query, not only the blocked ones |
| `--log-max-bytes N` | `262144` | cap on the log file |

The two **redirect** flags are the ad lane's mechanism - the lane pointed
the YouTube app at a local server by answering a name with an address.  The
lane is retired on the TV (findings 25 of the alvidaa project), but its
tooling is kept and still starts a second filter with
`--redirect-file`, so the flags stay.

## The updater

```sh
./scripts/build-updater.sh   # target/armv7/vidaa-adblocker-update

# on the TV:
vidaa-adblocker-update --out /var/local/vidaa-adblocker/blocklist.txt \
    --ours /var/local/vidaa-adblocker/policy.txt \
    --allow /var/local/vidaa-adblocker/allowlist.txt
```

| Flag | Default | What it does |
| --- | --- | --- |
| `--out PATH` | - | the merged list it writes |
| `--ours PATH` | - | the curated policy it merges into the upstream |
| `--allow PATH` | - | the allowlist it subtracts - **required** |
| `--url URL` | the two pinned upstreams | where to fetch, repeatable |
| `--max-age SECONDS` | `86400` | how old the list on disk may be |
| `--interval SECONDS` | `3600` | how often it looks |
| `--min-hosts N` | `100000` | refuse a merge below this |
| `--ca-file PATH` | - | a CA bundle to trust - the TV has no root store |
| `--log PATH` | - | where it writes what it did |

The updater and the host-side merge tool have to agree - a policy that
differs between the two is a policy nobody can reason about - so
`scripts/test-parity.py` runs both over the same fixtures and compares
the result.

**The TV has no root store.** `/etc/ssl/certs` is not there, so Go's TLS
refuses every certificate with *signed by an unknown authority* and the
refresh cannot happen. The bundle is pointed at with `--ca-file` (Go
reads `SSL_CERT_FILE` when it first builds the root pool), and the boot
script passes it when the file is there:

```sh
[ -f $DIR/ca-bundle.crt ] && CAFLAG="--ca-file $DIR/ca-bundle.crt"
```

## The policy

One file in AdGuard syntax (`policy/adguard-blocklist.txt`):

```
|host^          # block the host and every subdomain
||host^         # the same, written the AdGuard way
# comment       # ignored
```

`allowlist.txt` subtracts the hosts that must never be blocked.

Every host in `policy/adguard-blocklist.txt` is **also** covered by the two
pinned upstream layers - measured on 2026-12-10, all 44 of them - so the
curated file adds no hosts to the merged list at the moment.  It is kept
because it is the **device-measured** seed (it came off this TV's own
domain map, not off a list of somebody else's) and because the kernel lane
in the alvidaa project reads the same file.

```sh
./scripts/merge-blocklist.py --out merged.txt
./scripts/merge-blocklist.py --check merged.txt
```

Every upstream is pinned by content - the URL pins the commit and the tool
pins the sha256 of the file that commit holds - so a truncated download or a
proxy error page cannot parse cleanly into the wrong hosts.

## Teardown

```sh
kill "$(cat /var/local/vidaa-adblocker/vidaa-adblocker.pid)"   # it removes its own pidfile
rm -f /var/local/vidaa-adblocker/vidaa-adblocker
```

and drop the boot entry, and rewrite `/var/local/etc/resolv.conf` to the
vendor's resolvers.

## Measured on a 55M650ME

Toshiba 55M650ME, `V0000.09.09C.P0930`, VIDAA `U09.09`, MTK9602 (armv7l),
1.15 GB of RAM with 540 MB free: 230 833 merged hosts, 0.400 ms of CPU per
query, 14 MB of RSS.

## Research

Built while working on a 55M650ME. The measurements, the traps and the
reasoning are in the
[alvidaa project](https://github.com/SGNight/alvidaa), under
`docs/models/55M650ME/V0000.09.09C.P0930/`.

## License

MIT - see [LICENSE](LICENSE).
