package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeDesyncConfig(t *testing.T) {
	cfg, err := normalizeDesyncConfig(DesyncConfig{
		Enabled:           true,
		FallbackInterface: "awgup2",
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if cfg.FallbackInterface != "awgup2" || cfg.ListenPort != desyncDefaultPort {
		t.Fatalf("unexpected normalized cfg: %+v", cfg)
	}
	if _, err := normalizeDesyncConfig(DesyncConfig{FallbackInterface: "eth0;id"}); err == nil {
		t.Fatal("expected error for invalid fallback iface")
	}
}

func TestBuildSingboxDesyncConfig(t *testing.T) {
	raw, err := buildSingboxDesyncConfig(DesyncConfig{
		Enabled:           true,
		FallbackInterface: "active",
		ListenPort:        8704,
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
		`"external_controller": "127.0.0.1:9095"`,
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

	if (desyncCustomFallbackMark&desyncActiveExitMark) != 0 || (desyncCustomFallbackMark&0x200000) != 0 {
		t.Fatalf("desyncCustomFallbackMark 0x%x must be disjoint from 0x100000 and 0x200000", desyncCustomFallbackMark)
	}
	raw2, err := buildSingboxDesyncConfig(DesyncConfig{
		Enabled:           true,
		FallbackInterface: "awgup2",
		ListenPort:        8704,
	}, "/etc/awg-cascade/desync/cache.db")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(string(raw2), `"routing_mark": 4194304`) {
		t.Fatalf("expected dedicated routing_mark 4194304:\n%s", string(raw2))
	}
}

func TestParseDesync2ClashCache(t *testing.T) {
	sample := `{
	  "outbounds": {
	    "desync": {
	      "entry_count": 2,
	      "candidates": {
	        "v2:aaa": {"profiles":[{"network":"tcp","stages":[{"kind":"tlsrec","pos":"midsld"}]}]},
	        "v2:bbb": {"profiles":[{"network":"tcp","stages":[{"kind":"fake"},{"kind":"multidisorder","pos":"1,midsld"}]}]}
	      },
	      "entries": {
	        "global|route:1": {"updated":"2026-12-17T08:13:00Z","strategies":{"v2:aaa":{"handshakes":10}}},
	        "host:youtube.com:443|route:1": {
	          "updated":"2026-12-17T08:14:00Z",
	          "strategies":{
	            "v2:aaa":{"success":0,"failure":2,"handshakes":1,"latency_ms":500,"diagnostics":{"outcome":"failure"}},
	            "v2:bbb":{"success":3,"failure":0,"handshakes":5,"latency_ms":120.4,"diagnostics":{"outcome":"verified"}}
	          }
	        },
	        "host:i.ytimg.com:443|route:1": {
	          "updated":"2026-12-17T08:12:00Z",
	          "strategies":{
	            "v2:aaa":{"success":0,"failure":0,"handshakes":4,"latency_ms":70.2,"diagnostics":{"outcome":"observed"}}
	          }
	        }
	      }
	    }
	  }
	}`
	total, entries := parseDesync2ClashCache([]byte(sample))
	if total != 2 {
		t.Fatalf("total = %d, want 2", total)
	}
	if len(entries) != 2 {
		t.Fatalf("entries len = %d, want 2 (global| skipped): %+v", len(entries), entries)
	}
	if entries[0].Host != "youtube.com" || entries[0].Strategy != "fake + multidisorder(1,midsld)" || entries[0].Outcome != "verified" || entries[0].LatencyMs != 120 {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if entries[1].Host != "i.ytimg.com" || entries[1].Strategy != "tlsrec(midsld)" || entries[1].Outcome != "observed" {
		t.Fatalf("unexpected second entry: %+v", entries[1])
	}
}

func TestBuildDesyncFirewallScript(t *testing.T) {
	cfg := DesyncConfig{
		Enabled:           true,
		FallbackInterface: "awgup2",
		ListenPort:        8704,
	}
	script := buildDesyncFirewallScript("awgclients", cfg)
	for _, needle := range []string{
		"AWGC_DESYNC_NAT",
		"AWGC_DESYNC_IN",
		"AWGC_DESYNC_FWD",
		`ip route replace unreachable default metric 4096 table 8703`,
		`ip route replace default dev "awgup2" table 8703`,
		`ip rule add fwmark 0x400000/0x400000 table 8703 priority 8703`,
		"-m addrtype --dst-type LOCAL -j RETURN",
		"-d 169.254.0.0/16 -j RETURN",
		"-i awgclients -p tcp -m multiport --dports 80,443 -m mark ! --mark 0x100000/0x100000 -j REDIRECT --to-ports 8704",
		"-m conntrack --ctstate DNAT -j ACCEPT",
		"-p tcp --dport 8704 -j DROP",
		"-m set --match-set awgc_yt dst -j REJECT",
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("firewall script missing %q", needle)
		}
	}

	disabled := buildDesyncFirewallScript("awgclients", DesyncConfig{Enabled: false})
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
	if err := downloadAndInstallAwgmBox(context.Background(), srv.URL, strings.Repeat("0", 64), dest, false); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("dest should not exist after SHA-256 mismatch")
	}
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
}

func TestDesyncHandlers(t *testing.T) {
	dir := t.TempDir()
	tok := "test-session-token"
	app := &App{
		cfg:      Config{State: dir, Base: "/secret", Port: 28362},
		sessions: map[string]time.Time{tokenHash(tok): time.Now().Add(time.Hour)},
		fails:    map[string]*failInfo{},
	}
	handler := app.Handler()

	req := httptest.NewRequest(http.MethodGet, "/secret/api/desync", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/desync status = %d: %s", rec.Code, rec.Body.String())
	}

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

	req = httptest.NewRequest(http.MethodPost, "/secret/api/desync/apply", bytes.NewBufferString(`{"enabled":true,"fallbackInterface":"bad;iface"}`))
	req.Header.Set("X-AWGC", "1")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad fallback iface, got %d", rec.Code)
	}
}
