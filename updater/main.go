// Command vidaa-adblocker-update keeps the TV's DNS policy fresh.
//
// Why a separate binary: the TV has no HTTPS client.  Its toybox wget
// answers "unsupported protocol: https" and there is no openssl on the
// box, so nothing already on the TV can fetch an https:// URL.  The Go
// standard library has TLS, so this program does the fetching, the merge
// and the atomic write, and it is cross-compiled to one static armv7
// binary (see scripts/build-updater.sh).
//
// What it does, every --interval seconds:
//
//  1. Look at the merged policy file's mtime.  If it is missing, or older
//     than --max-age (24 h by default), the list is stale and gets
//     fetched again; otherwise nothing happens.  On a fresh install the
//     file is missing, so the first run fetches it - the "fetch on first
//     boot" case.
//  2. Fetch every --url, parse it with the same AdGuard rules the daemon
//     and the host-side merge tool use, union the layers with the curated
//     policy, and subtract the allowlist.  The allowlist is not optional:
//     without it the upstream list would block the TV's own services
//     (app store, OTA, DRM, streaming), so a missing allowlist refuses
//     the refresh and keeps the policy that is in force.
//  3. Write the result atomically (temp file + rename), so the daemon's
//     hot reload never reads a half-written policy.
//
// Every failure is a no-op: the policy in force stays in force and the
// next check tries again.  The program never deletes or truncates the
// policy it could not replace.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The upstream layers, in the order they are merged.  The first one is the
// big general list; the second is the VIDAA vendor list.  These are the
// moving refs (main), not the pinned commits the host-side merge tool
// uses: the point of this program is to pick up what upstream publishes
// now, not what was published when the pin was written.
var defaultURLs = []string{
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
	"https://raw.githubusercontent.com/ipanalytics/Hisense-VIDAA-DNS-Clean-TV-Blocklist/main/Blocked_Domains_AdGuard.txt",
}

// logMaxBytes is the cap on the updater's log file: the TV's /var/local
// is about 105 MB.
const logMaxBytes = 64 << 10

// A layer of the merge: where it came from and what it yielded.
type layer struct {
	url   string
	hosts map[string]bool
}

type config struct {
	urls     []string
	out      string
	ours     string
	allow    string
	maxAge   time.Duration
	interval time.Duration
	minHosts int
	timeout  time.Duration
	logPath  string
	once     bool
}

func main() {
	var urls urlList
	flag.Var(&urls, "url", "upstream list URL (repeatable; default: the two lists in the README)")
	out := flag.String("out", "/var/local/vidaa-adblocker/blocklist.txt", "the merged policy file")
	ours := flag.String("ours", "/var/local/vidaa-adblocker/policy.txt", "the curated policy file")
	allow := flag.String("allow", "/var/local/vidaa-adblocker/allowlist.txt", "the allowlist - required, the upstream list blocks the TV's own services without it")
	maxAge := flag.Int64("max-age", 86400, "refresh when the policy file is older than this many seconds")
	interval := flag.Int64("interval", 3600, "seconds between checks")
	minHosts := flag.Int("min-hosts", 100000, "the merged list must have at least this many hosts, or the fetch is refused")
	timeout := flag.Int64("timeout", 120, "per-request timeout in seconds")
	caFile := flag.String("ca-file", "", "a CA bundle to trust - the TV has no system root store, so Go needs to be told where the roots are")
	logPath := flag.String("log", "/var/local/vidaa-adblocker/update.log", "log file")
	once := flag.Bool("once", false, "do one check and exit (the default is to keep checking)")
	flag.Parse()

	if len(urls) == 0 {
		urls = urlList(defaultURLs)
	}
	cfg := config{
		urls:     urls,
		out:      *out,
		ours:     *ours,
		allow:    *allow,
		maxAge:   time.Duration(*maxAge) * time.Second,
		interval: time.Duration(*interval) * time.Second,
		minHosts: *minHosts,
		timeout:  time.Duration(*timeout) * time.Second,
		logPath:  *logPath,
		once:     *once,
	}

	logger, closeLog := setupLog(cfg.logPath)
	defer closeLog()

	// The TV has no root store: /etc/ssl/certs is not there, so Go's
	// TLS refuses every certificate ("signed by unknown authority").
	// The bundle is pointed at with SSL_CERT_FILE, which Go reads when
	// it first builds the root pool - so it has to be set before the
	// first request, not after.
	if *caFile != "" {
		if _, err := os.Stat(*caFile); err != nil {
			logger.Printf("the CA bundle %s cannot be read: %v - the refresh will fail", *caFile, err)
		} else {
			os.Setenv("SSL_CERT_FILE", *caFile)
			logger.Printf("trusting the roots in %s", *caFile)
		}
	}

	if err := run(cfg, logger); err != nil {
		logger.Printf("refresh failed, the policy in force stays in force: %v", err)
		if cfg.once {
			os.Exit(1)
		}
	}
}

// run does the check-then-refresh loop.  The first check happens at once,
// so a fresh install fetches the list without waiting an hour.
func run(cfg config, logger *log.Logger) error {
	var err error
	for {
		stale, reason := staleReason(cfg)
		if stale {
			logger.Printf("policy is %s - refreshing", reason)
			if err = refresh(cfg, logger); err != nil {
				logger.Printf("refresh failed, the policy in force stays in force: %v", err)
			} else {
				err = nil
			}
		} else {
			logger.Printf("policy is fresh - nothing to do")
		}
		if cfg.once {
			return err
		}
		time.Sleep(cfg.interval)
	}
}

// staleReason says whether the policy file has to be fetched again, and
// why.  A missing file is the first-boot case.
//
// A negative age means the file's mtime is in the future: the TV's clock
// is set by NTP after boot and it jumps, so a file written before the jump
// can look younger (or older) than it is.  A file that looks like it is
// from the future is treated as stale - the safe direction, because the
// worst case is one extra fetch.
func staleReason(cfg config) (bool, string) {
	info, err := os.Stat(cfg.out)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, "missing"
		}
		return true, "unreadable"
	}
	age := time.Since(info.ModTime())
	if age < 0 {
		return true, "dated in the future (the clock jumped)"
	}
	if age > cfg.maxAge {
		return true, fmt.Sprintf("%d s old (max %d s)", int(age.Seconds()), int(cfg.maxAge.Seconds()))
	}
	return false, ""
}

// refresh fetches every layer, merges them and writes the policy.
func refresh(cfg config, logger *log.Logger) error {
	allow, err := readHosts(cfg.allow)
	if err != nil {
		return fmt.Errorf("allowlist %s: %w - the upstream list blocks the TV's own services without it, so the refresh is refused", cfg.allow, err)
	}

	ours := map[string]bool{}
	if cfg.ours != "" {
		text, err := os.ReadFile(cfg.ours)
		if err != nil {
			logger.Printf("no curated policy at %s (%v) - the upstream layers alone will do", cfg.ours, err)
		} else {
			ours = parseHosts(string(text))
			logger.Printf("curated policy : %d hosts (%s)", len(ours), cfg.ours)
		}
	}

	layers := make([]layer, 0, len(cfg.urls))
	merged := map[string]bool{}
	for _, u := range cfg.urls {
		body, err := fetch(u, cfg.timeout)
		if err != nil {
			return fmt.Errorf("fetch %s: %w", u, err)
		}
		if looksLikeHTML(body) {
			return fmt.Errorf("%s: the body looks like HTML, not a blocklist", u)
		}
		hosts := parseHosts(string(body))
		if len(hosts) == 0 {
			return fmt.Errorf("%s: no hosts in the body - not a blocklist", u)
		}
		layers = append(layers, layer{url: u, hosts: hosts})
		for host := range hosts {
			merged[host] = true
		}
		logger.Printf("upstream       : %d hosts (%s)", len(hosts), u)
	}

	for host := range ours {
		merged[host] = true
	}
	for host := range allow {
		delete(merged, host)
	}
	logger.Printf("allowlist      : %d hosts never blocked (%s)", len(allow), cfg.allow)

	if len(merged) < cfg.minHosts {
		return fmt.Errorf("the merged list has only %d hosts, expected at least %d - a truncated fetch, not a smaller list", len(merged), cfg.minHosts)
	}

	// A policy that suddenly loses half its hosts is a broken fetch, not a
	// smaller list.  The policy in force stays in force.
	if current, err := readHosts(cfg.out); err == nil && len(current) > 0 {
		if len(merged) < len(current)/2 {
			return fmt.Errorf("refusing to replace %d hosts with %d - that is a broken fetch, not a policy change", len(current), len(merged))
		}
	}

	body := render(merged, cfg, layers, len(ours), len(allow))
	if err := writeAtomic(cfg.out, body); err != nil {
		return fmt.Errorf("write %s: %w", cfg.out, err)
	}
	logger.Printf("policy written : %d hosts (%s)", len(merged), cfg.out)
	return nil
}

// render writes the policy in the same shape the host-side merge tool
// writes it, so the file stays a fixed point: parse(merge(x)) == merge(x).
func render(merged map[string]bool, cfg config, layers []layer, oursN, allowN int) string {
	var b strings.Builder
	b.WriteString("# vidaa-adblocker - merged DNS policy.\n")
	b.WriteString("#\n")
	fmt.Fprintf(&b, "# curated policy : %s (%d hosts)\n", cfg.ours, oursN)
	for _, l := range layers {
		fmt.Fprintf(&b, "# upstream       : %s (%d hosts)\n", l.url, len(l.hosts))
	}
	fmt.Fprintf(&b, "# allowlist      : %s (%d hosts never blocked)\n", cfg.allow, allowN)
	b.WriteString("#\n")
	b.WriteString("# Generated by vidaa-adblocker-update - do not edit by hand.\n")
	b.WriteString("\n")
	hosts := make([]string, 0, len(merged))
	for host := range merged {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		b.WriteString("||")
		b.WriteString(host)
		b.WriteString("^\n")
	}
	return b.String()
}

// parseHosts reads an AdGuard-style list into a set of lower-case
// domains.  Same rules as the daemon (src/main.rs) and the host-side
// merge tool (scripts/merge-blocklist.py):
//
//	||host^   |host^   host        the three spellings of a rule
//	# comment               dropped
//	! title: ...            list metadata, dropped
//	||host^$client=...      the $ tags are dropped
//
// A rule the VIDAA list keeps but disables ('! ||host^') is a comment for
// this parser, which is the point: the maintainer disabled the rules that
// would break a TV, and the disabled ones never reach the policy.
func parseHosts(text string) map[string]bool {
	hosts := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		line := raw
		if index := strings.Index(line, "#"); index >= 0 {
			line = line[:index]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "!") {
			continue
		}
		if index := strings.Index(line, "$"); index >= 0 {
			line = line[:index]
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "||") {
			line = line[2:]
		} else if strings.HasPrefix(line, "|") {
			line = line[1:]
		}
		line = strings.TrimSpace(line)
		if strings.HasSuffix(line, "^") {
			line = line[:len(line)-1]
		}
		line = strings.TrimSpace(line)
		line = strings.TrimSuffix(line, ".")
		line = strings.ToLower(line)
		if line == "" || strings.Contains(line, " ") || strings.Contains(line, ":") {
			continue
		}
		hosts[line] = true
	}
	return hosts
}

// readHosts reads a list file and parses it.
func readHosts(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseHosts(string(data)), nil
}

// looksLikeHTML catches a proxy error page: it parses into no hosts
// anyway, but the message says what actually happened.
func looksLikeHTML(body []byte) bool {
	trimmed := strings.TrimLeft(string(body), " \t\r\n")
	return strings.HasPrefix(strings.ToLower(trimmed), "<")
}

// fetch reads a URL.  file:// is supported too, so the host-side test can
// drive the merge from local copies of the upstreams.
func fetch(target string, timeout time.Duration) ([]byte, error) {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	transport.RegisterProtocol("file", fileTransport{})
	client := &http.Client{Timeout: timeout, Transport: transport}

	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", response.StatusCode)
	}
	// A blocklist is a few MB; 128 MB is a ceiling that catches a wrong
	// URL without truncating a real list.
	body, err := io.ReadAll(io.LimitReader(response.Body, 128<<20))
	if err != nil {
		return nil, err
	}
	return body, nil
}

// fileTransport serves file:// URLs from the local disk.
type fileTransport struct{}

func (fileTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "file" {
		return nil, fmt.Errorf("unsupported scheme %q", request.URL.Scheme)
	}
	path := request.URL.Path
	if path == "" {
		return nil, errors.New("no path in the file:// URL")
	}
	handle, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := handle.Stat()
	if err != nil {
		handle.Close()
		return nil, err
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Proto:         "HTTP/1.1",
		Body:          handle,
		ContentLength: info.Size(),
		Header:        make(http.Header),
		Request:       request,
	}, nil
}

// writeAtomic writes the policy so a reader never sees a half-written
// file: the daemon reloads the policy when the mtime changes, and a torn
// write would be read as a smaller policy - a hole in the blocking, not a
// failure.  The temp file is in the same directory, so the rename is
// atomic.
func writeAtomic(path, body string) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// setupLog logs to the file and to stderr, and keeps the file small: the
// TV's /var/local is about 105 MB.
func setupLog(path string) (*log.Logger, func()) {
	logger := log.New(os.Stderr, "vidaa-adblocker-update: ", log.LstdFlags)
	if path == "" {
		return logger, func() {}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		logger.Printf("no log file (%v) - logging to stderr only", err)
		return logger, func() {}
	}
	// Trim the log before it is opened, so the file never grows past the cap.
	if info, err := os.Stat(path); err == nil && info.Size() > logMaxBytes {
		if err := os.Truncate(path, 0); err != nil {
			logger.Printf("could not trim the log (%v)", err)
		}
	}
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		logger.Printf("no log file (%v) - logging to stderr only", err)
		return logger, func() {}
	}
	writer := io.MultiWriter(os.Stderr, handle)
	return log.New(writer, "vidaa-adblocker-update: ", log.LstdFlags), func() { handle.Close() }
}

// urlList is a repeatable flag.
type urlList []string

func (u urlList) String() string { return strings.Join(u, ",") }

func (u *urlList) Set(value string) error {
	parsed, err := url.Parse(value)
	if err != nil {
		return err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "file" {
		return fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}
	*u = append(*u, value)
	return nil
}
