package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func discardLogger() *log.Logger {
	return log.New(os.Stderr, "test: ", 0)
}

func TestParseHosts(t *testing.T) {
	text := strings.Join([]string{
		"# a comment",
		"||ads.example.com^",
		"|tracker.example.com^",
		"plain.example.com",
		"! title: metadata",
		"||tagged.example.com^$client=android",
		"||upper.EXAMPLE.com^",
		"||dotted.example.com.^",
		"||host:port^",
		"",
		"   ",
	}, "\n")
	hosts := parseHosts(text)
	for _, want := range []string{
		"ads.example.com",
		"tracker.example.com",
		"plain.example.com",
		"tagged.example.com",
		"upper.example.com",
		"dotted.example.com",
	} {
		if !hosts[want] {
			t.Errorf("missing %q in %v", want, hosts)
		}
	}
	for _, unwanted := range []string{"host:port", "! title: metadata", ""} {
		if hosts[unwanted] {
			t.Errorf("%q should not be in the set", unwanted)
		}
	}
	if len(hosts) != 6 {
		t.Errorf("got %d hosts, want 6: %v", len(hosts), hosts)
	}
}

// The merged file has to be a fixed point: parsing it again gives the
// same set, or the daemon would reload a policy that differs from the
// one that was written.
func TestRenderIsAFixedPoint(t *testing.T) {
	merged := map[string]bool{"b.example.com": true, "a.example.com": true}
	cfg := config{ours: "policy.txt", allow: "allowlist.txt"}
	body := render(merged, cfg, nil, 0, 0)
	again := parseHosts(body)
	if len(again) != len(merged) {
		t.Fatalf("parse(render(x)) has %d hosts, want %d", len(again), len(merged))
	}
	for host := range merged {
		if !again[host] {
			t.Errorf("%q lost in the round trip", host)
		}
	}
}

func testConfig(t *testing.T, dir string) config {
	t.Helper()
	return config{
		out:      filepath.Join(dir, "blocklist.txt"),
		ours:     filepath.Join(dir, "policy.txt"),
		allow:    filepath.Join(dir, "allowlist.txt"),
		maxAge:   24 * time.Hour,
		interval: time.Hour,
		minHosts: 1,
		timeout:  30 * time.Second,
	}
}

func TestFirstBootFetchesTheList(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "upstream.txt")
	writeFile(t, upstream, "||ads.example.com^\n||tracker.example.com^\n")
	writeFile(t, filepath.Join(dir, "allowlist.txt"), "# never block\n")
	cfg := testConfig(t, dir)
	cfg.urls = []string{"file://" + upstream}

	if err := refresh(cfg, discardLogger()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	hosts, err := readHosts(cfg.out)
	if err != nil {
		t.Fatalf("the policy was not written: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts, want 2: %v", len(hosts), hosts)
	}
}

func TestRefreshRefusesWithoutTheAllowlist(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "upstream.txt")
	writeFile(t, upstream, "||ads.example.com^\n||tracker.example.com^\n")
	cfg := testConfig(t, dir)
	cfg.urls = []string{"file://" + upstream}

	err := refresh(cfg, discardLogger())
	if err == nil {
		t.Fatal("the refresh should refuse without an allowlist")
	}
	if !strings.Contains(err.Error(), "allowlist") {
		t.Errorf("the error should name the allowlist: %v", err)
	}
	if _, statErr := os.Stat(cfg.out); statErr == nil {
		t.Error("no policy should be written when the allowlist is missing")
	}
}

func TestAllowlistSubtracts(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "upstream.txt")
	writeFile(t, upstream, "||ads.example.com^\n||safe.example.com^\n")
	writeFile(t, filepath.Join(dir, "allowlist.txt"), "safe.example.com\n")
	cfg := testConfig(t, dir)
	cfg.urls = []string{"file://" + upstream}

	if err := refresh(cfg, discardLogger()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	hosts, err := readHosts(cfg.out)
	if err != nil {
		t.Fatalf("the policy was not written: %v", err)
	}
	if hosts["safe.example.com"] {
		t.Error("the allowlisted host is in the policy")
	}
	if !hosts["ads.example.com"] {
		t.Error("the blocked host is missing from the policy")
	}
}

func TestFreshPolicyIsNotRefetched(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	writeFile(t, cfg.out, "||ads.example.com^\n")

	stale, reason := staleReason(cfg)
	if stale {
		t.Errorf("a fresh policy should not be stale: %s", reason)
	}
}

func TestOldPolicyIsStale(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	writeFile(t, cfg.out, "||ads.example.com^\n")
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(cfg.out, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	stale, reason := staleReason(cfg)
	if !stale {
		t.Error("a 25 h old policy should be stale")
	}
	if !strings.Contains(reason, "old") {
		t.Errorf("the reason should say how old it is: %s", reason)
	}
}

func TestMissingPolicyIsStale(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	stale, reason := staleReason(cfg)
	if !stale {
		t.Error("a missing policy should be stale")
	}
	if reason != "missing" {
		t.Errorf("the reason should be 'missing', got %q", reason)
	}
}

// The TV's clock jumps at boot, so a file can look like it is from the
// future.  That has to read as stale, not as fresh.
func TestPolicyDatedInTheFutureIsStale(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	writeFile(t, cfg.out, "||ads.example.com^\n")
	future := time.Now().Add(2 * time.Hour)
	if err := os.Chtimes(cfg.out, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	if stale, _ := staleReason(cfg); !stale {
		t.Error("a policy dated in the future should be stale")
	}
}

// A fetch that loses most of the hosts is a broken fetch, not a smaller
// policy: the policy in force has to stay in force.
func TestRefreshRefusesToShrinkThePolicy(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "upstream.txt")
	writeFile(t, upstream, "||ads.example.com^\n")
	writeFile(t, filepath.Join(dir, "allowlist.txt"), "# never block\n")
	cfg := testConfig(t, dir)
	cfg.urls = []string{"file://" + upstream}

	var many []string
	for i := 0; i < 100; i++ {
		many = append(many, "||host"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example.com^")
	}
	writeFile(t, cfg.out, strings.Join(many, "\n")+"\n")

	err := refresh(cfg, discardLogger())
	if err == nil {
		t.Fatal("the refresh should refuse to shrink the policy")
	}
	if !strings.Contains(err.Error(), "refusing to replace") {
		t.Errorf("the error should say what was refused: %v", err)
	}
	hosts, readErr := readHosts(cfg.out)
	if readErr != nil {
		t.Fatalf("the policy in force should still be there: %v", readErr)
	}
	if len(hosts) != 100 {
		t.Errorf("the policy in force changed: %d hosts, want 100", len(hosts))
	}
}

func TestRefreshRefusesAnHTMLBody(t *testing.T) {
	dir := t.TempDir()
	upstream := filepath.Join(dir, "upstream.html")
	writeFile(t, upstream, "<html><body>404: not found</body></html>")
	writeFile(t, filepath.Join(dir, "allowlist.txt"), "# never block\n")
	cfg := testConfig(t, dir)
	cfg.urls = []string{"file://" + upstream}

	err := refresh(cfg, discardLogger())
	if err == nil {
		t.Fatal("the refresh should refuse an HTML body")
	}
	if !strings.Contains(err.Error(), "HTML") {
		t.Errorf("the error should say the body is HTML: %v", err)
	}
}
