//! vidaa-adblocker - a DNS filter for VIDAA TVs.
//!
//! The repo carries the *policy* (firmware/adguard-blocklist.txt: vendor
//! telemetry sinks, vendor ads, YouTube/Google ad and measurement hosts).
//! The policy needs an enforcement point. On the owner's Pi that was AdGuard
//! Home; a TV on a LAN without it needs the filter itself, and the TV is the
//! right place for it: the policy then holds on the device, with no dependency
//! on the owner's workstation being awake.
//!
//! The daemon answers 0.0.0.0 (A) / :: (AAAA) for every blocked host and
//! forwards everything else to an upstream resolver. The TV's /etc/resolv.conf
//! points at 127.0.0.1 first and keeps the upstream resolvers as fallbacks,
//! so a dead filter degrades to plain DNS instead of to no DNS.
//!
//! usage:
//!   vidaa-adblocker [--listen ADDR] [--port PORT] [--blocklist PATH]
//!                [--upstream IP:PORT]... [--pidfile PATH]
//!
//! No dependencies: std only, so it cross-compiles to a static musl binary
//! with rustc and the rust-lld linker that ships with the toolchain.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime};

const DEFAULT_LISTEN: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 53;
/// The upstream resolvers: AdGuard DNS, the DEFAULT pair.
///
/// The family-protection pair (94.140.14.15 / 94.140.15.16) was here first
/// and it broke the YouTube app: family protection answers www.youtube.com
/// and youtubei.googleapis.com with a CNAME to restrictmoderate.youtube.com -
/// Google's restricted page - so the app could load no feed, no account and no
/// history, and it looked like the app started fresh every time (measured on
/// the TV, 2026-12-11). The default pair serves the real hosts and still
/// blocks ads; the family's adult-content filter is the part that is given up.
const DEFAULT_UPSTREAM: &[&str] = &["94.140.14.14:53", "94.140.15.15:53"];
/// The redirect targets live next to the blocklist, so the daemon picks them
/// up on every boot without the boot hook changing its command line.
const DEFAULT_REDIRECT_FILE: &str = "/var/local/vidaa-adblocker/redirects.txt";
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// The pidfile path, for the signal handler.
static PIDFILE: Mutex<Option<&'static str>> = Mutex::new(None);

/// The queries in flight at once.
///
/// Every UDP query gets a thread, and a thread that waits for a stalled
/// upstream holds its 64 KB buffer for four seconds: a burst of queries
/// piles up threads and buffers.  Past the cap the resolver answers
/// SERVFAIL, and the client falls back to the next resolver in its
/// resolv.conf.
static INFLIGHT: AtomicUsize = AtomicUsize::new(0);
const MAX_INFLIGHT: usize = 256;

/// Counts one query and gives the slot back when it is done, even if
/// the thread panics.
struct Inflight;

impl Drop for Inflight {
    fn drop(&mut self) {
        INFLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The log file behind stderr, when stderr is one, and the cap for it.
static LOG_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
static LOG_MAX: Mutex<u64> = Mutex::new(0);

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;

extern "C" fn on_terminate(_signal: i32) {
    if let Ok(guard) = PIDFILE.lock() {
        if let Some(path) = *guard {
            let _ = fs::remove_file(path);
        }
    }
    unsafe { _exit(0) }
}

extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    fn _exit(code: i32) -> !;
}
const USAGE: &str = "vidaa-adblocker [--listen ADDR] [--port PORT] [--blocklist PATH] [--upstream IP:PORT]... [--pidfile PATH] [--redirect HOST=IP]... [--redirect-file PATH] [--log-all] [--log-max-bytes N]";

/// A redirect: answer with a fixed address instead of forwarding the query.
///
/// The YouTube app on this TV is a Cobalt (Starboard) hosted app.  Its
/// runtime parses a --proxy_server switch but never applies it, so the only
/// interception point that works is the name resolution itself: point the
/// InnerTube host at the local ad-stripping server, which the app trusts
/// because its CA sits in the app's own cert store.
struct Redirects {
    map: HashMap<String, [u8; 4]>,
    /// The command line entries, kept so that re-reading the file does
    /// not drop them.
    entries: Vec<String>,
    path: Option<PathBuf>,
    stamp: Option<SystemTime>,
}

/// Add `host=ip` entries to a map.
///
/// The command line and the redirect file use the same rule, so a
/// malformed line is reported the same way in both.
fn apply_redirects(map: &mut HashMap<String, [u8; 4]>, entries: &[String]) {
    for entry in entries {
        if let Some((host, ip)) = entry.split_once('=') {
            let octets: Vec<u8> = ip
                .split('.')
                .filter_map(|part| part.trim().parse::<u8>().ok())
                .collect();
            if octets.len() == 4 {
                map.insert(
                    host.trim().trim_end_matches('.').to_ascii_lowercase(),
                    [octets[0], octets[1], octets[2], octets[3]],
                );
            } else {
                eprintln!("vidaa-adblocker: bad redirect address {}", ip);
            }
        } else {
            eprintln!("vidaa-adblocker: bad redirect {}", entry);
        }
    }
}

/// The redirect table in a file: one `host=ip` per line, comments out.
fn file_entries(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

impl Redirects {
    fn empty() -> Redirects {
        Redirects { map: HashMap::new(), entries: Vec::new(), path: None, stamp: None }
    }

    /// The command line entries, plus the file, if it exists.
    ///
    /// The file lives next to the blocklist so the redirect survives a
    /// reboot: the boot hook starts the daemon with the same command line
    /// every time, and the daemon reads the targets from the file.
    fn load(path: &PathBuf, entries: &[String]) -> Redirects {
        let mut redirects = Redirects::empty();
        redirects.entries = entries.to_vec();
        apply_redirects(&mut redirects.map, entries);
        // The file is watched even when it is not there yet: a daemon
        // that starts before the lane writes the table would otherwise
        // never see it, and the redirect would silently not apply.
        redirects.path = Some(path.clone());
        redirects.stamp = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        match fs::read_to_string(path) {
            Ok(text) => apply_redirects(&mut redirects.map, &file_entries(&text)),
            Err(_) => eprintln!(
                "vidaa-adblocker: no redirect file at {} yet, watching for it",
                path.display()
            ),
        }
        redirects
    }

    /// Re-read the file when it changed, like the blocklist.
    fn refresh(&mut self) -> bool {
        let path = match &self.path {
            Some(path) => path.clone(),
            None => return false,
        };
        let stamp = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        if stamp == self.stamp {
            return false;
        }
        let mut map = HashMap::new();
        match fs::read_to_string(&path) {
            Ok(text) => {
                // The command line entries first, so the file wins.
                apply_redirects(&mut map, &self.entries);
                apply_redirects(&mut map, &file_entries(&text));
            }
            Err(error) => {
                eprintln!("vidaa-adblocker: redirect reload failed: {}", error);
                return false;
            }
        }
        eprintln!("vidaa-adblocker: redirects reloaded, {} targets", map.len());
        self.map = map;
        self.stamp = stamp;
        true
    }

    fn target(&self, host: &str) -> Option<[u8; 4]> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.map.get(&host).copied()
    }
}

/// The policy: a set of blocked domains, reloaded when the file changes.
struct Policy {
    path: PathBuf,
    hosts: HashSet<String>,
    stamp: Option<SystemTime>,
}

impl Policy {
    fn load(path: &PathBuf) -> std::io::Result<Policy> {
        let hosts = parse_blocklist(path)?;
        let stamp = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        Ok(Policy { path: path.clone(), hosts, stamp })
    }


    /// AdGuard ||host^ semantics: the domain and every subdomain of it.
    ///
    /// The set is walked label by label instead of linearly: "a.b.example.com"
    /// is looked up as itself, then "b.example.com", "example.com", "com".
    /// A linear scan costs one allocation per list entry per query, which is
    /// nothing for the curated 44-host policy and ruinous for a merged
    /// upstream list of ~230k hosts.
    fn blocked(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut candidate = host.as_str();
        loop {
            if self.hosts.contains(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(index) => candidate = &candidate[index + 1..],
                None => return false,
            }
        }
    }
}

/// Re-read the policy when the file changed.
///
/// The parse happens **without the lock held**: the merged policy is
/// 230 833 hosts, and parsing it costs about a second of CPU on this
/// SoC.  A DNS query that lands in that second must not wait for it, so
/// the set is built outside the lock and swapped in under it.
fn refresh_policy(policy: &RwLock<Policy>) {
    let (path, stamp) = match policy.read() {
        Ok(guard) => (guard.path.clone(), guard.stamp),
        Err(_) => return,
    };
    let new_stamp = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
    if new_stamp == stamp {
        return;
    }
    let hosts = match parse_blocklist(&path) {
        Ok(hosts) => hosts,
        Err(error) => {
            eprintln!("vidaa-adblocker: policy reload failed: {}", error);
            return;
        }
    };
    let mut guard = match policy.write() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    // An empty policy is not a smaller policy, it is no policy: the filter
    // would answer every host as if it were allowed.  The startup path
    // refuses to serve an empty list, and the reload has to refuse it the
    // same way - the hosts in force stay in force.
    if hosts.is_empty() {
        eprintln!(
            "vidaa-adblocker: policy reloaded empty - keeping the {} hosts in force",
            guard.hosts.len()
        );
        guard.stamp = new_stamp;
        return;
    }
    eprintln!("vidaa-adblocker: policy reloaded, {} hosts", hosts.len());
    guard.hosts = hosts;
    guard.stamp = new_stamp;
}

/// Read an AdGuard-style list from a file.
///
/// The rules live in `parse_blocklist_text` so the tests can exercise the
/// real parser instead of a copy of it.
fn parse_blocklist(path: &PathBuf) -> std::io::Result<HashSet<String>> {
    let text = fs::read_to_string(path)?;
    Ok(parse_blocklist_text(&text))
}

/// Parse an AdGuard-style list: `|host^`, `||host^`, bare hosts.
///
/// Comments, blank lines, `$client=` tags and `!` list metadata are
/// dropped. A line that still carries a space or a colon after that is not a
/// bare host either (a `hosts:` line with a port, say), so it is dropped
/// too - otherwise it would sit in the set forever and match nothing.
///
/// **These are the same rules as `dnsfilter.py` and
/// `merge-blocklist.py`**, and they have to stay the same:
/// the merge tool writes the file this reads, and a rule one of the three
/// knows and the others do not makes the merged list drift.
fn parse_blocklist_text(text: &str) -> HashSet<String> {
    let mut hosts = HashSet::new();
    for raw in text.lines() {
        let mut line = raw.split('#').next().unwrap_or("").trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('!') {
            // AdGuard list metadata ('! title: ...'), not a host
            continue;
        }
        line = line.split('$').next().unwrap_or("").trim().to_string();
        if let Some(rest) = line.strip_prefix("||") {
            line = rest.to_string();
        } else if let Some(rest) = line.strip_prefix('|') {
            line = rest.to_string();
        }
        if let Some(rest) = line.strip_suffix('^') {
            line = rest.to_string();
        }
        let line = line.trim().trim_matches('.').to_lowercase();
        if line.is_empty() || line.contains(' ') || line.contains(':') {
            continue;
        }
        hosts.insert(line);
    }
    hosts
}

/// (qname, qtype, end of the question section)
fn parse_question(msg: &[u8]) -> Option<(String, u16, usize)> {
    if msg.len() < 12 {
        return None;
    }
    let mut labels: Vec<String> = Vec::new();
    let mut index = 12;
    loop {
        if index >= msg.len() {
            return None;
        }
        let length = msg[index] as usize;
        if length == 0 {
            index += 1;
            break;
        }
        if length & 0xC0 != 0 {
            return None;
        }
        index += 1;
        if index + length > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[index..index + length]).to_ascii_lowercase());
        index += length;
    }
    if index + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[index], msg[index + 1]]);
    Some((labels.join("."), qtype, index + 4))
}

/// A blocked answer: 0.0.0.0 for A, nothing for AAAA.
///
/// A client that gets :: may still try to connect to it; NODATA makes
/// it fall back to A, which is blocked.  The redirect path below and the
/// host-side lane (dnsfilter.py) answer the same way, and so does
/// AdGuard Home, the lane this replaced.
fn blocked_response(msg: &[u8], qtype: u16, end: usize) -> Vec<u8> {
    let mut answer: Vec<u8> = Vec::new();
    let mut answers: u16 = 0;
    match qtype {
        TYPE_A => {
            answer.extend_from_slice(&[0xc0, 0x0c]);
            answer.extend_from_slice(&qtype.to_be_bytes());
            answer.extend_from_slice(&1u16.to_be_bytes());
            answer.extend_from_slice(&60u32.to_be_bytes());
            answer.extend_from_slice(&4u16.to_be_bytes());
            answer.extend_from_slice(&[0, 0, 0, 0]);
            answers = 1;
        }
        // AAAA gets no record on purpose: NODATA, so the client falls
        // back to A, which is blocked.
        TYPE_AAAA => {}
        _ => {}
    }
    let flags: u16 = 0x8000 | (u16::from_be_bytes([msg[2], msg[3]]) & 0x0100) | 0x0080;
    let mut out: Vec<u8> = Vec::with_capacity(msg.len() + 20);
    out.extend_from_slice(&msg[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&msg[12..end]);
    out.extend_from_slice(&answer);
    out
}

/// An answer with a fixed address: the redirect target (A) or :: (AAAA).
/// The answer for a redirected host.
///
/// The redirect target is an IPv4 address, so the AAAA answer is
/// NOERROR with no records (NODATA) rather than the unspecified
/// address: a client that gets an address it cannot use may still try
/// to connect to it, and an app that is being intercepted must not
/// reach the real host over IPv6.
fn address_response(msg: &[u8], qtype: u16, end: usize, ip: [u8; 4]) -> Vec<u8> {
    let mut answer: Vec<u8> = Vec::new();
    let mut answers: u16 = 0;
    match qtype {
        TYPE_A => {
            answer.extend_from_slice(&[0xc0, 0x0c]);
            answer.extend_from_slice(&qtype.to_be_bytes());
            answer.extend_from_slice(&1u16.to_be_bytes());
            answer.extend_from_slice(&60u32.to_be_bytes());
            answer.extend_from_slice(&4u16.to_be_bytes());
            answer.extend_from_slice(&ip);
            answers = 1;
        }
        // The target is an IPv4 address, so AAAA gets no record.
        TYPE_AAAA => {}
        _ => {}
    }
    let flags: u16 = 0x8000 | (u16::from_be_bytes([msg[2], msg[3]]) & 0x0100) | 0x0080;
    let mut out: Vec<u8> = Vec::with_capacity(msg.len() + 20);
    out.extend_from_slice(&msg[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&msg[12..end]);
    out.extend_from_slice(&answer);
    out
}

/// RCODE 2, for a query we cannot answer at all.
fn servfail(msg: &[u8]) -> Vec<u8> {
    let flags: u16 = 0x8000 | (u16::from_be_bytes([msg[2], msg[3]]) & 0x0100) | 0x0080;
    let mut out: Vec<u8> = Vec::with_capacity(msg.len());
    out.extend_from_slice(&msg[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&msg[12..]);
    out
}

fn split_upstream(entry: &str) -> (String, u16) {
    match entry.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse().unwrap_or(53)),
        None => (entry.to_string(), 53),
    }
}

fn forward_tcp(query: &[u8], host: &str, port: u16) -> Option<Vec<u8>> {
    let address: SocketAddr = format!("{}:{}", host, port).parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(4)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    stream.write_all(&(query.len() as u16).to_be_bytes()).ok()?;
    stream.write_all(query).ok()?;
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).ok()?;
    let mut body = vec![0u8; u16::from_be_bytes(head) as usize];
    stream.read_exact(&mut body).ok()?;
    Some(body)
}

/// Is this answer from the resolver we asked?
///
/// Without the check, a peer on the LAN could send the resolver its own
/// answer: the socket is bound to a random port, but a peer that sees
/// the query can try to guess it.
fn from_upstream(peer: &SocketAddr, host: &str, port: u16) -> bool {
    if peer.port() != port {
        return false;
    }
    match (host, port).to_socket_addrs() {
        Ok(addresses) => addresses.map(|address| address.ip()).any(|ip| ip == peer.ip()),
        Err(_) => false,
    }
}

fn forward(query: &[u8], upstreams: &[String]) -> Option<Vec<u8>> {
    for entry in upstreams {
        let (host, port) = split_upstream(entry);
        let socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        let _ = socket.set_read_timeout(Some(Duration::from_secs(4)));
        if socket.send_to(query, (host.as_str(), port)).is_err() {
            continue;
        }
        let mut buffer = vec![0u8; 65535];
        match socket.recv_from(&mut buffer) {
            Ok((size, peer)) => {
                if !from_upstream(&peer, &host, port) {
                    continue;
                }
                let mut data = buffer[..size].to_vec();
                if data.len() >= 4 && data[2] & 0x02 != 0 {
                    if let Some(full) = forward_tcp(query, &host, port) {
                        data = full;
                    }
                }
                return Some(data);
            }
            Err(_) => continue,
        }
    }
    None
}

fn respond(
    query: &[u8],
    policy: &RwLock<Policy>,
    upstreams: &[String],
    redirects: &RwLock<Redirects>,
    log_all: bool,
) -> Vec<u8> {
    let parsed = match parse_question(query) {
        Some(parsed) => parsed,
        None => return servfail(query),
    };
    let (qname, qtype, end) = parsed;
    if log_all {
        log(&format!(
            "vidaa-adblocker: QUERY {} (type {}) [{}]",
            qname,
            qtype,
            now_stamp()
        ));
    }
    let blocked = policy.read().map(|policy| policy.blocked(&qname)).unwrap_or(false);
    if blocked {
        log(&format!("vidaa-adblocker: BLOCK {} (type {})", qname, qtype));
        return blocked_response(query, qtype, end);
    }
    let redirect = redirects.read().ok().and_then(|map| map.target(&qname));
    if let Some(ip) = redirect {
        log(&format!(
            "vidaa-adblocker: REDIRECT {} -> {}",
            qname,
            format_ip(ip)
        ));
        return address_response(query, qtype, end, ip);
    }
    match forward(query, upstreams) {
        Some(answer) => answer,
        None => {
            log(&format!(
                "vidaa-adblocker: FAIL {} (no upstream answer)",
                qname
            ));
            servfail(query)
        }
    }
}

/// The file the daemon's output goes to, when stderr is one.
///
/// The lane redirects the daemon's output into a log file on a partition
/// that is not big - 106 MB free on this unit, measured - and a chatty
/// client fills it: the YouTube app asks for the same host again and
/// again, so the two resolvers' logs grew about 2 MB a day between them.
/// The daemon therefore caps the file it finds behind stderr.
fn discover_log_file() -> Option<PathBuf> {
    let link = fs::read_link("/proc/self/fd/2").ok()?;
    let text = link.to_str()?.to_string();
    if text.starts_with('/') && text.len() > 1 {
        Some(PathBuf::from(text))
    } else {
        None
    }
}

/// Cut the log file back to the cap.
///
/// The file is truncated, not renamed: the daemon's stderr holds an open
/// descriptor on it, and a rename would leave that descriptor writing
/// into the old file, where nothing would read it again.
fn cap_log(path: &PathBuf, max: u64) {
    let size = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(_) => return,
    };
    if size <= max {
        return;
    }
    if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
        let _ = file.set_len(0);
        let _ = writeln!(file, "vidaa-adblocker: log truncated at {} bytes", size);
    }
}

/// Write a line to the log, and keep the log within its cap.
fn log(message: &str) {
    {
        let guard = LOG_FILE.lock().unwrap();
        if let Some(path) = guard.as_ref() {
            let max = *LOG_MAX.lock().unwrap();
            if max > 0 {
                cap_log(path, max);
            }
        }
    }
    eprintln!("{}", message);
}

/// Seconds since the epoch, for the log lines.
fn now_stamp() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

fn format_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn serve_udp(
    policy: Arc<RwLock<Policy>>,
    upstreams: Arc<Vec<String>>,
    redirects: Arc<RwLock<Redirects>>,
    log_all: bool,
    socket: UdpSocket,
) {
    eprintln!(
        "vidaa-adblocker: udp on {}",
        socket
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "?".to_string())
    );
    let mut buffer = vec![0u8; 65535];
    loop {
        let (size, peer) = match socket.recv_from(&mut buffer) {
            Ok(value) => value,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let query = buffer[..size].to_vec();
        if INFLIGHT.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT {
            INFLIGHT.fetch_sub(1, Ordering::SeqCst);
            let _ = socket.send_to(&servfail(&query), peer);
            continue;
        }
        let policy = Arc::clone(&policy);
        let upstreams = Arc::clone(&upstreams);
        let redirects = Arc::clone(&redirects);
        let sender = match socket.try_clone() {
            Ok(sender) => sender,
            Err(_) => continue,
        };
        thread::spawn(move || {
            let _inflight = Inflight;
            let answer = respond(&query, &policy, &upstreams, &redirects, log_all);
            let _ = sender.send_to(&answer, peer);
        });
    }
}

fn serve_tcp(
    policy: Arc<RwLock<Policy>>,
    upstreams: Arc<Vec<String>>,
    redirects: Arc<RwLock<Redirects>>,
    log_all: bool,
    listener: TcpListener,
) {
    eprintln!(
        "vidaa-adblocker: tcp on {}",
        listener
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "?".to_string())
    );
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => {
                // A persistent accept error (out of file descriptors)
                // would otherwise spin this loop at full speed.
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let policy = Arc::clone(&policy);
        let upstreams = Arc::clone(&upstreams);
        let redirects = Arc::clone(&redirects);
        thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = [0u8; 2];
            if stream.read_exact(&mut head).is_err() {
                return;
            }
            let mut query = vec![0u8; u16::from_be_bytes(head) as usize];
            if stream.read_exact(&mut query).is_err() {
                return;
            }
            let answer = respond(&query, &policy, &upstreams, &redirects, log_all);
            let _ = stream.write_all(&(answer.len() as u16).to_be_bytes());
            let _ = stream.write_all(&answer);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });
    }
}

fn main() {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut port: u16 = DEFAULT_PORT;
    let mut blocklist = PathBuf::from("/var/local/vidaa-adblocker/blocklist.txt");
    let mut upstreams: Vec<String> = Vec::new();
    let mut pidfile: Option<PathBuf> = None;
    let mut redirect_entries: Vec<String> = Vec::new();
    let mut redirect_file = PathBuf::from(DEFAULT_REDIRECT_FILE);
    let mut log_all = false;
    // The cap on the log file the daemon writes to. 256 KB is two orders
    // of magnitude above what the filter needs and two below what the
    // partition can give away.
    let mut log_max_bytes: u64 = 262_144;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        let mut value = || -> Option<String> {
            index += 1;
            args.get(index).cloned()
        };
        match arg {
            "--listen" => {
                listen = value().unwrap_or_else(|| DEFAULT_LISTEN.to_string());
            }
            "--port" => {
                port = value().and_then(|raw| raw.parse().ok()).unwrap_or(DEFAULT_PORT);
            }
            "--blocklist" => {
                if let Some(raw) = value() {
                    blocklist = PathBuf::from(raw);
                }
            }
            "--upstream" => {
                if let Some(raw) = value() {
                    upstreams.push(raw);
                }
            }
            "--pidfile" => {
                pidfile = value().map(PathBuf::from);
            }
            "--redirect" => {
                if let Some(raw) = value() {
                    redirect_entries.push(raw);
                }
            }
            "--redirect-file" => {
                if let Some(raw) = value() {
                    redirect_file = PathBuf::from(raw);
                }
            }
            "--log-all" => {
                log_all = true;
            }
            "--log-max-bytes" => {
                if let Some(raw) = value() {
                    log_max_bytes = raw.parse().unwrap_or(log_max_bytes);
                }
            }
            "-h" | "--help" => {
                println!("{}", USAGE);
                return;
            }
            other => {
                eprintln!("vidaa-adblocker: unknown argument {}", other);
                eprintln!("{}", USAGE);
                std::process::exit(2);
            }
        }
        index += 1;
    }

    if upstreams.is_empty() {
        upstreams = DEFAULT_UPSTREAM.iter().map(|value| value.to_string()).collect();
    }

    // The log the daemon writes to: the file behind stderr when there is
    // one (or the one the caller names), and the cap that keeps it from
    // filling the partition.
    let log_file = discover_log_file();
    eprintln!(
        "vidaa-adblocker: log file {:?}, cap {} bytes",
        log_file, log_max_bytes
    );
    if let Ok(mut guard) = LOG_FILE.lock() {
        *guard = log_file;
    }
    if let Ok(mut guard) = LOG_MAX.lock() {
        *guard = log_max_bytes;
    }

    let redirects = Arc::new(RwLock::new(Redirects::load(&redirect_file, &redirect_entries)));
    if !redirect_entries.is_empty() {
        let count = redirects.read().map(|map| map.map.len()).unwrap_or(0);
        eprintln!("vidaa-adblocker: {} redirect targets", count);
    }

    let policy = match Policy::load(&blocklist) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("vidaa-adblocker: cannot read {}: {}", blocklist.display(), error);
            std::process::exit(2);
        }
    };
    if policy.hosts.is_empty() {
        eprintln!("vidaa-adblocker: blocklist is empty - refusing to serve a wide-open resolver");
        std::process::exit(2);
    }
    eprintln!("vidaa-adblocker: {} blocked hosts, upstream {:?}", policy.hosts.len(), upstreams);

    let address: SocketAddr = match format!("{}:{}", listen, port).parse() {
        Ok(address) => address,
        Err(_) => {
            eprintln!("vidaa-adblocker: bad listen address {}:{}", listen, port);
            std::process::exit(2);
        }
    };

    // Bind before the pidfile is written. The pidfile is the health
    // check: a daemon that failed to bind must not leave a pid behind,
    // or the supervisor believes in a resolver that is not there and
    // starts another one every cycle - a restart storm against a port
    // that is already taken.
    let udp_socket = match UdpSocket::bind(address) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("vidaa-adblocker: cannot bind {}: {}", address, error);
            std::process::exit(2);
        }
    };
    let tcp_listener = match TcpListener::bind(address) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("vidaa-adblocker: cannot bind tcp {}: {}", address, error);
            std::process::exit(2);
        }
    };

    if let Some(path) = &pidfile {
        if let Err(error) = fs::write(path, format!("{}\n", std::process::id())) {
            eprintln!("vidaa-adblocker: cannot write pidfile {}: {}", path.display(), error);
            std::process::exit(2);
        }
        let kept: &'static str = Box::leak(path.to_string_lossy().into_owned().into_boxed_str());
        if let Ok(mut guard) = PIDFILE.lock() {
            *guard = Some(kept);
        }
        unsafe {
            signal(SIGTERM, on_terminate);
            signal(SIGINT, on_terminate);
        }
    }

    let policy = Arc::new(RwLock::new(policy));
    let upstreams = Arc::new(upstreams);

    {
        let policy = Arc::clone(&policy);
        let redirects = Arc::clone(&redirects);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(10));
            refresh_policy(&policy);
            if let Ok(mut redirects) = redirects.write() {
                redirects.refresh();
            }
            // The log is capped when a line is written into it, but a
            // quiet resolver writes nothing: a file that is already over
            // the cap has to be cut back here too.
            {
                let guard = LOG_FILE.lock().unwrap();
                if let Some(path) = guard.as_ref() {
                    let max = *LOG_MAX.lock().unwrap();
                    if max > 0 {
                        cap_log(path, max);
                    }
                }
            }
        });
    }

    let tcp_policy = Arc::clone(&policy);
    let tcp_upstreams = Arc::clone(&upstreams);
    let tcp_redirects = Arc::clone(&redirects);
    thread::spawn(move || serve_tcp(tcp_policy, tcp_upstreams, tcp_redirects, log_all, tcp_listener));
    serve_udp(policy, upstreams, redirects, log_all, udp_socket);
}

#[cfg(test)]
mod tests {
    use super::*;

    // The real parser, not a copy of it: the rules below are the rules
    // the daemon runs with, so a test cannot pass against a parser that is
    // no longer the one in production.
    fn policy_of(text: &str) -> Policy {
        Policy {
            path: PathBuf::from("test"),
            hosts: parse_blocklist_text(text),
            stamp: None,
        }
    }

    #[test]
    fn the_parser_reads_every_list_shape() {
        // The fixture is shared with the host-side lane and the merge
        // tool: the three parsers have to agree, or a rule one of them
        // knows is a hole in the blocking.
        let hosts = parse_blocklist_text(include_str!("../parser-fixture.txt"));
        assert!(hosts.contains("ads.example.com"));
        assert!(hosts.contains("tracker.example.org"));
        assert!(hosts.contains("bare.example.net"));
        assert!(hosts.contains("tagged.example.com"));
        assert!(hosts.contains("spaced.example.com"));
        // metadata is not a host
        assert!(!hosts.iter().any(|host| host.contains("title")));
        // a hosts-style line and a line with a port are not bare hosts
        assert!(!hosts.contains("0.0.0.0 hosts.example.com"));
        assert!(!hosts.contains("hosts.example.com"));
        assert!(!hosts.contains("port.example.com:8080"));
        assert_eq!(hosts.len(), 5);
    }

    #[test]
    fn the_parser_lower_cases_and_trims_dots() {
        let hosts = parse_blocklist_text("||Ads.YouTube.com.^\n");
        assert!(hosts.contains("ads.youtube.com"));
    }

    #[test]
    fn blocks_the_domain_itself() {
        let policy = policy_of("||ads.youtube.com^");
        assert!(policy.blocked("ads.youtube.com"));
    }

    #[test]
    fn blocks_subdomains() {
        let policy = policy_of("||doubleclick.net^");
        assert!(policy.blocked("pubads.g.doubleclick.net"));
        assert!(policy.blocked("a.b.c.doubleclick.net"));
    }

    #[test]
    fn does_not_block_a_sibling_or_the_parent() {
        let policy = policy_of("||doubleclick.net^");
        assert!(!policy.blocked("notdoubleclick.net"));
        assert!(!policy.blocked("doubleclick.net.evil.org"));
        assert!(!policy.blocked("doubleclick.com"));
    }

    #[test]
    fn is_case_and_trailing_dot_insensitive() {
        let policy = policy_of("||Ads.YouTube.com^");
        assert!(policy.blocked("ADS.YOUTUBE.COM"));
        assert!(policy.blocked("ads.youtube.com."));
        assert!(policy.blocked("ads.youtube.com"));
    }

    #[test]
    fn a_bare_tld_entry_still_matches() {
        let policy = policy_of("||com^");
        assert!(policy.blocked("example.com"));
    }

    #[test]
    fn a_big_list_still_answers_correctly() {
        // The merged upstream list is ~230k hosts; the lookup must not walk it.
        let mut text = String::new();
        for index in 0..230_000 {
            text.push_str(&format!("||host{}.example{}.net^\n", index, index));
        }
        let policy = policy_of(&text);
        assert!(policy.blocked("host229999.example229999.net"));
        assert!(policy.blocked("sub.host42.example42.net"));
        assert!(!policy.blocked("host229998.example229999.net"));
        assert!(!policy.blocked("unrelated.example.org"));
    }

    #[test]
    fn a_redirect_answers_with_its_own_address() {
        let mut redirects = Redirects::empty();
        apply_redirects(
            &mut redirects.map,
            &[
                "youtubei.googleapis.com=192.0.2.109".to_string(),
                "YOUTUBE.COM=10.0.0.7".to_string(),
            ],
        );
        assert_eq!(
            redirects.target("youtubei.googleapis.com"),
            Some([192, 0, 2, 109])
        );
        assert_eq!(redirects.target("youtubei.googleapis.com."), Some([192, 0, 2, 109]));
        assert_eq!(redirects.target("youtube.com"), Some([10, 0, 0, 7]));
        assert_eq!(redirects.target("other.example.com"), None);
    }

    #[test]
    fn a_redirect_from_the_command_line_survives_a_file_reload() {
        // The file is the live table, but the command line entries must
        // not be dropped when the file is re-read.
        let path = std::env::temp_dir().join("vidaa-adblocker-redirect-reload-test");
        fs::write(&path, "www.example.com=10.0.0.1\n").unwrap();
        let mut redirects = Redirects::load(&path, &["api.example.com=10.0.0.2".to_string()]);
        assert_eq!(redirects.target("api.example.com"), Some([10, 0, 0, 2]));
        // The stamp is the mtime, and the mtime has to differ.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        fs::write(&path, "www.example.com=10.0.0.3\n").unwrap();
        assert!(redirects.refresh());
        assert_eq!(redirects.target("api.example.com"), Some([10, 0, 0, 2]));
        assert_eq!(redirects.target("www.example.com"), Some([10, 0, 0, 3]));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_redirect_file_that_appears_later_is_picked_up() {
        // The daemon can start before the lane writes the table; it must
        // still watch for it, or the redirect silently never applies.
        let path = std::env::temp_dir().join("vidaa-adblocker-redirect-late-test");
        let _ = fs::remove_file(&path);
        let mut redirects = Redirects::load(&path, &[]);
        assert_eq!(redirects.target("www.example.com"), None);
        fs::write(&path, "www.example.com=10.0.0.4\n").unwrap();
        assert!(redirects.refresh());
        assert_eq!(redirects.target("www.example.com"), Some([10, 0, 0, 4]));
        let _ = fs::remove_file(&path);
    }

    /// A DNS query message, built by hand: the tests only need the
    /// header and one question.
    fn dns_query_bytes(host: &str, qtype: u16) -> Vec<u8> {
        let mut out: Vec<u8> = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in host.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    #[test]
    fn a_blocked_host_gets_no_ipv6_answer() {
        // A client that gets :: may still try to connect to it; NODATA
        // makes it fall back to A, which is blocked.  The host-side lane
        // and AdGuard Home answer the same way.
        let query = dns_query_bytes("ads.example.com", TYPE_AAAA);
        let answer = blocked_response(&query, TYPE_AAAA, query.len());
        let count = u16::from_be_bytes([answer[6], answer[7]]);
        assert_eq!(count, 0, "AAAA must carry no answer records");
        assert_eq!(answer[3] & 0x0f, 0, "the answer must be NOERROR");
        let query = dns_query_bytes("ads.example.com", TYPE_A);
        let answer = blocked_response(&query, TYPE_A, query.len());
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1);
        assert_eq!(&answer[answer.len() - 4..], &[0u8, 0, 0, 0]);
    }

    #[test]
    fn a_redirected_host_has_no_ipv6_address() {
        // A client that gets an address it cannot use may still try to
        // connect to it; an intercepted app must not reach the real host
        // over IPv6.
        let query = dns_query_bytes("www.youtube.com", TYPE_AAAA);
        let answer = address_response(&query, TYPE_AAAA, query.len(), [192, 0, 2, 109]);
        let count = u16::from_be_bytes([answer[6], answer[7]]);
        assert_eq!(count, 0, "AAAA must carry no answer records");
        assert_eq!(answer[3] & 0x0f, 0, "the answer must be NOERROR");
    }

    #[test]
    fn the_policy_is_reloaded_when_the_file_changes() {
        let path = std::env::temp_dir().join("vidaa-adblocker-policy-reload-test");
        fs::write(&path, "||one.example^\n").unwrap();
        let policy = RwLock::new(Policy::load(&path).unwrap());
        assert!(policy.read().unwrap().blocked("one.example"));
        // The stamp is the mtime, and the mtime has to differ: sleep
        // past the second the first write landed in.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        fs::write(&path, "||two.example^\n").unwrap();
        refresh_policy(&policy);
        assert!(policy.read().unwrap().blocked("two.example"));
        assert!(
            !policy.read().unwrap().blocked("one.example"),
            "the old hosts must be gone"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn an_empty_policy_reload_keeps_the_hosts_in_force() {
        let path = std::env::temp_dir().join("vidaa-adblocker-empty-policy-test");
        fs::write(&path, "||one.example^\n").unwrap();
        let policy = RwLock::new(Policy::load(&path).unwrap());
        assert!(policy.read().unwrap().blocked("one.example"));
        // The stamp is the mtime, and the mtime has to differ: sleep
        // past the second the first write landed in.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        // A truncated or half-written policy file must not turn the
        // filter into a resolver that allows everything.
        fs::write(&path, "").unwrap();
        refresh_policy(&policy);
        assert!(
            policy.read().unwrap().blocked("one.example"),
            "the hosts in force must survive an empty reload"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_policy_file_that_cannot_be_read_keeps_the_old_set() {
        // A file that cannot be read must not leave the resolver wide
        // open: the old set stays until a good one is parsed.
        let path = std::env::temp_dir().join("vidaa-adblocker-policy-broken-test");
        fs::write(&path, "||one.example^\n").unwrap();
        let policy = RwLock::new(Policy::load(&path).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(1100));
        fs::remove_file(&path).unwrap();
        refresh_policy(&policy);
        assert!(
            policy.read().unwrap().blocked("one.example"),
            "the old set must survive a failed reload"
        );
    }

    #[test]
    fn the_log_cap_cuts_the_file_back() {
        // The log lives on a partition that is not big, and a chatty
        // client fills it: the cap has to cut it, and it has to cut it
        // in place (a rename would leave the daemon writing into the
        // old file).
        let path = std::env::temp_dir().join("vidaa-adblocker-log-cap-test");
        fs::write(&path, vec![b'x'; 4096]).unwrap();
        cap_log(&path, 1024);
        let left = fs::metadata(&path).unwrap().len();
        assert!(left < 4096, "the log must be cut back, not left at 4096");
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("truncated"),
            "the cut must leave a marker behind"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_log_under_the_cap_is_left_alone() {
        let path = std::env::temp_dir().join("vidaa-adblocker-log-cap-small");
        fs::write(&path, b"hello").unwrap();
        cap_log(&path, 1024);
        assert_eq!(fs::read_to_string(&path).unwrap(), "hello");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn parses_the_adguard_formats() {
        let policy = policy_of(
            "# comment\n||ads.youtube.com^\n|tracker.example.org^\nbare.example.net^\n$client=1.2.3.4\n",
        );
        assert!(policy.blocked("ads.youtube.com"));
        assert!(policy.blocked("tracker.example.org"));
        assert!(policy.blocked("bare.example.net"));
        assert_eq!(policy.hosts.len(), 3);
    }
}
