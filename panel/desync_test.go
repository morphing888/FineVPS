package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassifyCustomTargets(t *testing.T) {
	doms, nets, norm, err := classifyCustomTargets([]string{
		"https://YouTube.com/watch?v=123",
		"*.rutracker.org.",
		"site.xn--p1ai",
		"https://1.2.3.40/path",
		"1.2.3.4",
		"104.26.0.0/16",
		"# comment",
		"",
		"youtube.com",
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Join(doms, ",") != "rutracker.org,site.xn--p1ai,youtube.com" {
		t.Fatalf("domains = %v", doms)
	}
	if strings.Join(nets, ",") != "1.2.3.4/32,1.2.3.40/32,104.26.0.0/16" {
		t.Fatalf("nets = %v", nets)
	}
	if len(norm) != 6 {
		t.Fatalf("norm = %v", norm)
	}

	// Private / loopback / link-local / CGNAT / URL-wrapped private IPs / overly long domains must be rejected.
	longDomain := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 20) + ".com"
	bad := [][]string{
		{"not a domain!"},
		{"2001:db8::1"},
		{"foo;rm -rf /"},
		{"-youtube.com"},
		{"127.0.0.1"},
		{"https://169.254.169.254/latest/meta-data"},
		{"http://127.0.0.10/x"},
		{"192.168.1.10."},
		{"10.0.0.1"},
		{"192.168.1.0/24"},
		{"169.254.169.254"},
		{"100.64.0.1"},
		{"8.0.0.0/5"},
		{"128.0.0.0/1"},
		{longDomain},
	}
	for _, tc := range bad {
		if _, _, _, err := classifyCustomTargets(tc); err == nil {
			t.Fatalf("expected error for %v", tc)
		}
	}

	// Max targets guard.
	tooMany := make([]string, desyncMaxTargets+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("d%d.example.org", i)
	}
	if _, _, _, err := classifyCustomTargets(tooMany); err == nil {
		t.Fatal("expected error when exceeding desyncMaxTargets")
	}
}

func TestNormalizeDesyncConfig(t *testing.T) {
	cfg, err := normalizeDesyncConfig(DesyncConfig{
		Enabled:               true,
		Preset:                "AUTO",
		FallbackInterface:     "awgup2",
		FallbackWhileLearning: true,
		Services:              []string{"youtube", "discord", "youtube"},
		CustomTargets:         []string{"example.com", "8.8.8.8"},
		AdaptiveTTL:           "12h",
		AdaptiveMaxAttempts:   8,
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if cfg.Preset != "auto" || cfg.FallbackInterface != "awgup2" || cfg.ListenPort != desyncDefaultPort {
		t.Fatalf("unexpected normalized cfg: %+v", cfg)
	}
	if strings.Join(cfg.Services, ",") != "discord,youtube" {
		t.Fatalf("services = %v", cfg.Services)
	}

	if _, err := normalizeDesyncConfig(DesyncConfig{Preset: "bogus"}); err == nil {
		t.Fatal("expected error for invalid preset")
	}
	if _, err := normalizeDesyncConfig(DesyncConfig{Preset: "auto", FallbackInterface: "eth0;id"}); err == nil {
		t.Fatal("expected error for invalid fallback iface")
	}
	if _, err := normalizeDesyncConfig(DesyncConfig{Preset: "auto", Services: []string{"unknownsvc"}}); err == nil {
		t.Fatal("expected error for invalid service")
	}
}

func TestBuildSingboxDesyncConfig(t *testing.T) {
	// 1. Auto preset + active exit fallback (routing_mark 0x100000) + fallback_while_learning=true.
	raw, err := buildSingboxDesyncConfig(DesyncConfig{
		Enabled:               true,
		Preset:                "auto",
		FallbackInterface:     "active",
		FallbackWhileLearning: true,
		AdaptiveTTL:           "24h",
		AdaptiveMaxAttempts:   6,
		ListenPort:            8704,
	}, "/etc/awg-cascade/desync/cache.db")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	s := string(raw)
	for _, needle := range []string{
		`"type": "redirect"`,
		`"listen": "10.87.1.1"`,
		`"listen_port": 8704`,
		`"type": "desync2"`,
		`"preset": "auto"`,
		`"relearn": true`,
		`"type": "fallback"`,
		`"tag": "auto-fb"`,
		`"final": "auto-fb"`,
		`"routing_mark": 1048576`,
		`"action": "sniff"`,
		`"ip_is_private": true`,
	} {
		if !strings.Contains(s, needle) {
			t.Fatalf("singbox config missing %s:\n%s", needle, s)
		}
	}
	if strings.Contains(s, "fallback_while_learning") || strings.Contains(s, "desync_fallback") {
		t.Fatalf("singbox config must not emit unsupported awgm-box v51 keys:\n%s", s)
	}

	// 2. Specific exit interface uses disjoint routing_mark 0x400000 (4194304) so Table=off WG interfaces work
	// without colliding with active-exit (0x100000) or WARP (0x200000).
	if (desyncCustomFallbackMark&desyncActiveExitMark) != 0 || (desyncCustomFallbackMark&0x200000) != 0 {
		t.Fatalf("desyncCustomFallbackMark 0x%x must be disjoint from 0x100000 and 0x200000", desyncCustomFallbackMark)
	}
	raw2, err := buildSingboxDesyncConfig(DesyncConfig{
		Enabled:           true,
		Preset:            "split",
		FallbackInterface: "awgup2",
		ListenPort:        8704,
	}, "/etc/awg-cascade/desync/cache.db")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	s2 := string(raw2)
	if !strings.Contains(s2, `"routing_mark": 4194304`) || strings.Contains(s2, `"bind_interface"`) {
		t.Fatalf("expected dedicated routing_mark 4194304 without bind_interface:\n%s", s2)
	}
}

func TestBuildDnsmasqIPSetLines(t *testing.T) {
	doms := make([]string, 30)
	for i := range doms {
		doms[i] = fmt.Sprintf("sub%02d-long-domain-name-example.org", i)
	}
	lines := buildDnsmasqIPSetLines(doms, "awgc_desync_d")
	if len(lines) < 2 {
		t.Fatalf("expected multiple bounded lines, got %d", len(lines))
	}
	for _, l := range lines {
		if len(l) > 500 {
			t.Fatalf("dnsmasq ipset line exceeds 500 bytes (%d): %s", len(l), l)
		}
		if !strings.HasPrefix(l, "ipset=/") || !strings.HasSuffix(l, "/awgc_desync_d") {
			t.Fatalf("malformed dnsmasq line: %s", l)
		}
	}
}

func TestBuildDesyncFirewallScript(t *testing.T) {
	cfg := DesyncConfig{
		Enabled:           true,
		FallbackInterface: "awgup2",
		Services:          []string{"youtube", "discord"},
		ListenPort:        8704,
	}
	script := buildDesyncFirewallScript("/etc/awg-cascade", "awgclients", cfg, []string{"rutracker.org"}, []string{"1.2.3.4/32"})
	for _, needle := range []string{
		"AWGC_DESYNC_MANGLE",
		"AWGC_DESYNC_NAT",
		"AWGC_DESYNC_IN",
		"AWGC_DESYNC_FWD",
		`ip route replace unreachable default metric 4096 table 8703`,
		`ip route replace default dev "awgup2" table 8703`,
		`ip rule add fwmark 0x400000/0x400000 table 8703 priority 8703`,
		"ipset add awgc_desync_n 1.2.3.4/32 -exist",
		"discord.nets",
		"discord.domains",
		"discord.com",
		"ipset=/rutracker.org/awgc_desync_d",
		"conf-file=/etc/awg-cascade/desync/dnsmasq.conf",
		"-m addrtype --dst-type LOCAL -j RETURN",
		"-d 169.254.0.0/16 -j RETURN",
		"ipset flush awgc_desync_d",
		"-m conntrack --ctstate DNAT -j ACCEPT",
		"-p tcp --dport 8704 -j DROP",
		"--match-set awgc_yt dst -j REDIRECT --to-ports 8704",
		"--match-set awgc_desync_n dst -j REDIRECT --to-ports 8704",
		"--match-set awgc_desync_d dst -j REDIRECT --to-ports 8704",
		"-p udp --dport 443 -m set --match-set awgc_yt dst -j REJECT",
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("firewall script missing %q", needle)
		}
	}
	if strings.Contains(script, "getent ") {
		t.Fatalf("firewall script must not run blocking getent under pipefail")
	}

	disabled := buildDesyncFirewallScript("/etc/awg-cascade", "awgclients", DesyncConfig{Enabled: false}, nil, nil)
	if strings.Contains(disabled, "-j REDIRECT") {
		t.Fatalf("disabled firewall script must not add REDIRECT rules")
	}
	if !strings.Contains(disabled, "ip route flush table 8703") {
		t.Fatalf("disabled firewall script must flush custom fallback table 8703")
	}
}

func TestDownloadAndInstallAwgmBoxSHA256(t *testing.T) {
	payload := []byte("#!/bin/sh\necho awgm-box-test\n")
	sum := sha256.Sum256(payload)
	goodHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "awgm-box")
	// Wrong SHA-256 must fail and leave no binary behind.
	if err := downloadAndInstallAwgmBox(context.Background(), srv.URL, strings.Repeat("0", 64), dest, false); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("dest should not exist after SHA-256 mismatch")
	}

	// Correct SHA-256 must succeed and write exact bytes.
	if err := downloadAndInstallAwgmBox(context.Background(), srv.URL, goodHash, dest, false); err != nil {
		t.Fatalf("expected success with matching SHA-256, got %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("installed payload mismatch: %v", err)
	}
}

func TestDiscoverDesyncTunnels(t *testing.T) {
	dir := t.TempDir()
	exitsDir := filepath.Join(dir, "exits")
	if err := os.MkdirAll(exitsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(exitsDir, "1.env"), []byte("EXIT_IP=77.91.78.196\n"), 0o600)
	_ = os.WriteFile(filepath.Join(exitsDir, "1.label"), []byte("NL-Main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(exitsDir, "2.env"), []byte("EXIT_IP=185.10.20.30\n"), 0o600)
	_ = os.WriteFile(filepath.Join(exitsDir, "2.label"), []byte("DE-Backup\n"), 0o600)
	_ = os.WriteFile(filepath.Join(exitsDir, "active"), []byte("awguplink\n"), 0o600)

	app := &App{cfg: Config{State: dir, ClientsIf: "awgclients"}}
	tunnels := app.discoverDesyncTunnels()
	if len(tunnels) < 3 {
		t.Fatalf("expected at least 3 tunnel options, got %+v", tunnels)
	}
	if tunnels[0].ID != "active" || tunnels[1].ID != "awguplink" || tunnels[2].ID != "awgup2" {
		t.Fatalf("unexpected tunnel order/IDs: %+v", tunnels)
	}
	if !strings.Contains(tunnels[1].Label, "NL-Main") || !strings.Contains(tunnels[2].Label, "DE-Backup") {
		t.Fatalf("unexpected tunnel labels: %+v", tunnels)
	}
}

func TestDesyncHandlersAndBodyLimit(t *testing.T) {
	dir := t.TempDir()
	tok := "test-session-token"
	app := &App{
		cfg:      Config{State: dir, Base: "/secret", Port: 28362},
		sessions: map[string]time.Time{tokenHash(tok): time.Now().Add(time.Hour)},
		fails:    map[string]*failInfo{},
	}
	handler := app.Handler()

	// GET /api/desync returns valid JSON status.
	req := httptest.NewRequest(http.MethodGet, "/secret/api/desync", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/desync status = %d: %s", rec.Code, rec.Body.String())
	}

	// POST /api/desync/reset-cache removes cache.db.
	_ = os.MkdirAll(app.desyncDir(), 0o700)
	_ = os.WriteFile(app.desyncCachePath(), []byte("cache"), 0o600)
	req = httptest.NewRequest(http.MethodPost, "/secret/api/desync/reset-cache", bytes.NewBufferString(`{}`))
	req.Header.Set("X-AWGC", "1")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/desync/reset-cache status = %d", rec.Code)
	}
	if _, err := os.Stat(app.desyncCachePath()); !os.IsNotExist(err) {
		t.Fatal("expected cache.db to be removed")
	}

	// POST /api/desync/apply allows >4 KiB body (up to 64 KiB) without MaxBytesReader 400.
	many := make([]string, 300)
	for i := range many {
		many[i] = fmt.Sprintf("domain-%03d.example.org", i)
	}
	bigPayload, _ := json.Marshal(DesyncConfig{
		Enabled:       true,
		Preset:        "invalid-preset", // triggers 400 from normalizeDesyncConfig (not body limit!)
		CustomTargets: many,
	})
	if len(bigPayload) <= 4096 {
		t.Fatalf("test payload must exceed 4096 bytes, got %d", len(bigPayload))
	}
	req = httptest.NewRequest(http.MethodPost, "/secret/api/desync/apply", bytes.NewReader(bigPayload))
	req.Header.Set("X-AWGC", "1")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "неизвестный пресет") {
		t.Fatalf("expected preset validation error after reading >4KiB body, got %d: %s", rec.Code, rec.Body.String())
	}

	// POST /api/desync/probe rejects flag-prefixed and private IP targets.
	for _, target := range []string{"-badflag", "127.0.0.1", "169.254.169.254"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/secret/api/desync/probe", bytes.NewBufferString(fmt.Sprintf(`{"target":%q,"preset":"auto"}`, target)))
		req.Header.Set("X-AWGC", "1")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for probe target %q, got %d", target, rec.Code)
		}
	}
}
