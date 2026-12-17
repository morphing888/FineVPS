package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	desyncBinaryPath         = "/usr/local/sbin/awgm-box"
	desyncReleaseVersion     = "51"
	desyncBinaryURL          = "https://github.com/hoaxisr/awgm-box/releases/download/51/awgm-box-51-linux-amd64"
	desyncBinarySHA256       = "47fbb460d4deab295c29461f54a7ad9bb5ddb7349d6e7e38d3a599f184930420"
	desyncDefaultPort        = 8704
	desyncClashAddr          = "127.0.0.1:9095"
	desyncClientGW           = "10.87.1.1"
	desyncActiveExitMark     = 0x100000 // FineVPS ROUTE_TABLE 8701 fwmark (active exit server)
	desyncCustomFallbackMark = 0x400000 // Disjoint single-bit fwmark (separate from 0x100000, 0x200000, 0x40000000)
	desyncCustomFallbackTbl  = 8703     // Dedicated ip route table + ip rule priority
	desyncServiceUnit        = "awg-cascade-desync.service"
)

var desyncIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// DesyncConfig stores minimal settings for self-learning awgm-box desync2 on Server 1.
type DesyncConfig struct {
	Enabled           bool   `json:"enabled"`
	FallbackInterface string `json:"fallbackInterface"` // "active" or specific interface e.g. "awguplink", "awgup2"
	ListenPort        int    `json:"listenPort,omitempty"`
}

// DesyncTunnelOption describes a selectable foreign exit tunnel for fallback.
type DesyncTunnelOption struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Interface string `json:"interface"`
	Active    bool   `json:"active"`
}

// DesyncCacheEntry is one human-readable learned host/domain row from awgm-box Clash API /desync2.
type DesyncCacheEntry struct {
	Host       string `json:"host"`
	Strategy   string `json:"strategy"`
	Outcome    string `json:"outcome"` // "verified", "observed", "suspected", "failure"
	Handshakes int    `json:"handshakes"`
	Success    int    `json:"success"`
	Failure    int    `json:"failure"`
	LatencyMs  int    `json:"latencyMs"`
	Updated    string `json:"updated"`
}

// DesyncStatus is returned by GET /api/desync.
type DesyncStatus struct {
	Config             DesyncConfig         `json:"config"`
	Installed          bool                 `json:"installed"`
	BinaryVersion      string               `json:"binaryVersion"`
	TargetVersion      string               `json:"targetVersion"`
	Running            bool                 `json:"running"`
	InstallState       string               `json:"installState"` // "idle", "running", "done", "error"
	InstallError       string               `json:"installError,omitempty"`
	Tunnels            []DesyncTunnelOption `json:"tunnels"`
	CacheSizeBytes     int64                `json:"cacheSizeBytes"`
	CacheTotalEntries  int                  `json:"cacheTotalEntries"`
	CacheEntries       []DesyncCacheEntry   `json:"cacheEntries"`
	InterceptedPackets int64                `json:"interceptedPackets"`
	InterceptedBytes   int64                `json:"interceptedBytes"`
}

type desyncInstallJob struct {
	mu    sync.Mutex
	state string
	err   string
}

func defaultDesyncConfig() DesyncConfig {
	return DesyncConfig{
		Enabled:           false,
		FallbackInterface: "active",
		ListenPort:        desyncDefaultPort,
	}
}

func (a *App) desyncDir() string {
	return filepath.Join(a.cfg.State, "desync")
}

func (a *App) desyncSettingsPath() string {
	return filepath.Join(a.desyncDir(), "settings.json")
}

func (a *App) desyncSingboxConfigPath() string {
	return filepath.Join(a.desyncDir(), "singbox.json")
}

func (a *App) desyncCachePath() string {
	return filepath.Join(a.desyncDir(), "cache.db")
}

func (a *App) loadDesyncConfig() DesyncConfig {
	cfg := defaultDesyncConfig()
	b, err := os.ReadFile(a.desyncSettingsPath())
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(b, &cfg)
	norm, err := normalizeDesyncConfig(cfg)
	if err != nil {
		return defaultDesyncConfig()
	}
	return norm
}

func (a *App) saveDesyncConfig(cfg DesyncConfig) error {
	if err := os.MkdirAll(a.desyncDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.desyncSettingsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.desyncSettingsPath())
}

func normalizeDesyncConfig(in DesyncConfig) (DesyncConfig, error) {
	out := in
	out.FallbackInterface = strings.TrimSpace(out.FallbackInterface)
	if out.FallbackInterface == "" {
		out.FallbackInterface = "active"
	}
	if out.FallbackInterface != "active" && !desyncIfaceRe.MatchString(out.FallbackInterface) {
		return out, fmt.Errorf("некорректный интерфейс fallback: %q", out.FallbackInterface)
	}
	if out.ListenPort <= 0 || out.ListenPort > 65535 {
		out.ListenPort = desyncDefaultPort
	}
	return out, nil
}

// buildSingboxDesyncConfig generates the awgm-box v51 desync2 JSON configuration
// with loopback Clash API enabled for live cache inspection.
func buildSingboxDesyncConfig(cfg DesyncConfig, cachePath string) ([]byte, error) {
	port := cfg.ListenPort
	if port <= 0 {
		port = desyncDefaultPort
	}

	mark := desyncActiveExitMark
	if cfg.FallbackInterface != "" && cfg.FallbackInterface != "active" {
		mark = desyncCustomFallbackMark
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"experimental": map[string]any{
			"cache_file": map[string]any{
				"enabled": true,
				"path":    cachePath,
			},
			"clash_api": map[string]any{
				"external_controller": desyncClashAddr,
			},
		},
		"inbounds": []map[string]any{
			{
				"type":        "redirect",
				"tag":         "redirect-in",
				"listen":      desyncClientGW,
				"listen_port": port,
			},
		},
		"outbounds": []map[string]any{
			{
				"type":      "desync2",
				"tag":       "desync",
				"preset":    "auto",
				"auto_tune": true,
				"adaptive": map[string]any{
					"ttl":          "24h",
					"max_attempts": 6,
					"relearn":      true,
				},
			},
			{
				"type":         "direct",
				"tag":          "exit-fallback",
				"routing_mark": mark,
			},
			{
				"type":      "fallback",
				"tag":       "auto-fb",
				"outbounds": []string{"desync", "exit-fallback"},
				"interval":  "3m",
			},
		},
		"route": map[string]any{
			"rules": []map[string]any{
				{"action": "sniff"},
				{"ip_is_private": true, "action": "reject"},
			},
			"final": "auto-fb",
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// parseDesync2ClashCache parses GET /desync2 JSON into a sorted list of human-readable learned entries.
func parseDesync2ClashCache(raw []byte) (total int, entries []DesyncCacheEntry) {
	var doc struct {
		Outbounds map[string]struct {
			EntryCount int `json:"entry_count"`
			Candidates map[string]struct {
				Profiles []struct {
					Network string `json:"network"`
					Stages  []struct {
						Kind string `json:"kind"`
						Pos  string `json:"pos"`
					} `json:"stages"`
				} `json:"profiles"`
			} `json:"candidates"`
			Entries map[string]struct {
				Updated    string `json:"updated"`
				Strategies map[string]struct {
					Success     int     `json:"success"`
					Failure     int     `json:"failure"`
					Handshakes  int     `json:"handshakes"`
					Suspected   int     `json:"suspected"`
					LatencyMs   float64 `json:"latency_ms"`
					Diagnostics struct {
						Outcome string `json:"outcome"`
					} `json:"diagnostics"`
				} `json:"strategies"`
			} `json:"entries"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, nil
	}
	ob, ok := doc.Outbounds["desync"]
	if !ok {
		for _, v := range doc.Outbounds {
			ob = v
			ok = true
			break
		}
		if !ok {
			return 0, nil
		}
	}
	total = ob.EntryCount

	// Build concise human-readable strategy labels from candidate profiles.
	candLabel := map[string]string{}
	for id, c := range ob.Candidates {
		var parts []string
		for _, p := range c.Profiles {
			if p.Network != "" && p.Network != "tcp" {
				continue
			}
			for _, st := range p.Stages {
				if st.Kind == "" {
					continue
				}
				lbl := st.Kind
				if st.Pos != "" {
					lbl += "(" + st.Pos + ")"
				}
				parts = append(parts, lbl)
			}
			if len(parts) > 0 {
				break
			}
		}
		if len(parts) == 0 {
			candLabel[id] = id
		} else {
			candLabel[id] = strings.Join(parts, " + ")
		}
	}

	entries = make([]DesyncCacheEntry, 0, len(ob.Entries))
	for rawKey, e := range ob.Entries {
		if strings.HasPrefix(rawKey, "global|") {
			continue
		}
		host := rawKey
		host = strings.TrimPrefix(host, "host:")
		if idx := strings.IndexByte(host, '|'); idx >= 0 {
			host = host[:idx]
		}
		host = strings.TrimSuffix(host, ":443")

		bestID := ""
		bestScore := -1
		bestLat := 1e9
		bestOut := ""
		var bestSuc, bestFail, bestHS int

		for sid, st := range e.Strategies {
			score := st.Success*100 + st.Handshakes*10 - st.Failure*20 - st.Suspected*5
			if st.Diagnostics.Outcome == "verified" {
				score += 500
			}
			if bestID == "" || score > bestScore || (score == bestScore && st.LatencyMs > 0 && st.LatencyMs < bestLat) {
				bestID = sid
				bestScore = score
				if st.LatencyMs > 0 {
					bestLat = st.LatencyMs
				}
				bestOut = st.Diagnostics.Outcome
				bestSuc = st.Success
				bestFail = st.Failure
				bestHS = st.Handshakes
			}
		}
		if bestID == "" {
			continue
		}
		strat := candLabel[bestID]
		if strat == "" {
			strat = bestID
		}
		lat := 0
		if bestLat < 1e8 {
			lat = int(bestLat + 0.5)
		}
		entries = append(entries, DesyncCacheEntry{
			Host:       host,
			Strategy:   strat,
			Outcome:    bestOut,
			Handshakes: bestHS,
			Success:    bestSuc,
			Failure:    bestFail,
			LatencyMs:  lat,
			Updated:    e.Updated,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Updated != entries[j].Updated {
			return entries[i].Updated > entries[j].Updated
		}
		return entries[i].Host < entries[j].Host
	})
	return total, entries
}

func fetchDesync2Cache(ctx context.Context) (int, []DesyncCacheEntry) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "http://"+desyncClashAddr+"/desync2", nil)
	if err != nil {
		return 0, nil
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, nil
	}
	return parseDesync2ClashCache(body)
}

func (a *App) discoverDesyncTunnels() []DesyncTunnelOption {
	opts := []DesyncTunnelOption{
		{
			ID:        "active",
			Label:     "Активный Сервер 2 (автовыбор)",
			Interface: "awguplink",
			Active:    true,
		},
	}
	seenIface := map[string]bool{}

	exitsDir := filepath.Join(a.cfg.State, "exits")
	activeExit := ""
	if b, err := os.ReadFile(filepath.Join(exitsDir, "active")); err == nil {
		activeExit = strings.TrimSpace(string(b))
	}
	entries, _ := os.ReadDir(exitsDir)
	type exitEntry struct {
		num   int
		iface string
		label string
	}
	var exits []exitEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".env") {
			continue
		}
		numStr := strings.TrimSuffix(e.Name(), ".env")
		n, err := strconv.Atoi(numStr)
		if err != nil || n < 1 {
			continue
		}
		iface := "awguplink"
		if n > 1 {
			iface = fmt.Sprintf("awgup%d", n)
		}
		label := iface
		if lb, err := os.ReadFile(filepath.Join(exitsDir, fmt.Sprintf("%d.label", n))); err == nil {
			if s := strings.TrimSpace(strings.SplitN(string(lb), "\n", 2)[0]); s != "" {
				label = s
			}
		} else if eb, err := os.ReadFile(filepath.Join(exitsDir, e.Name())); err == nil {
			env := parseCascadeEnv(string(eb))
			if ip := env["EXIT_IP"]; ip != "" {
				label = ip
			}
		}
		exits = append(exits, exitEntry{num: n, iface: iface, label: label})
	}
	sort.Slice(exits, func(i, j int) bool { return exits[i].num < exits[j].num })
	for _, ex := range exits {
		seenIface[ex.iface] = true
		opts = append(opts, DesyncTunnelOption{
			ID:        ex.iface,
			Label:     fmt.Sprintf("Сервер 2 #%d — %s (%s)", ex.num, ex.label, ex.iface),
			Interface: ex.iface,
			Active:    ex.iface == activeExit,
		})
	}

	if len(exits) == 0 {
		env := a.readCascadeEnv()
		if ip := env["EXIT_IP"]; ip != "" {
			seenIface["awguplink"] = true
			opts = append(opts, DesyncTunnelOption{
				ID:        "awguplink",
				Label:     fmt.Sprintf("Сервер 2 — %s (awguplink)", ip),
				Interface: "awguplink",
				Active:    true,
			})
		}
	}

	if ifaces, err := net.Interfaces(); err == nil {
		var extra []string
		for _, iface := range ifaces {
			name := iface.Name
			if name == "" || name == "awgclients" || name == a.cfg.ClientsIf || seenIface[name] {
				continue
			}
			if strings.HasPrefix(name, "awg") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tun") {
				extra = append(extra, name)
			}
		}
		sort.Strings(extra)
		for _, name := range extra {
			opts = append(opts, DesyncTunnelOption{
				ID:        name,
				Label:     fmt.Sprintf("Туннель %s", name),
				Interface: name,
			})
		}
	}
	return opts
}

func desyncBinaryVersion(ctx context.Context) (installed bool, ver string) {
	if _, err := os.Stat(desyncBinaryPath); err != nil {
		return false, ""
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, desyncBinaryPath, "version").CombinedOutput()
	if err != nil {
		return true, "unknown"
	}
	first := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	return true, first
}

func desyncServiceRunning(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := exec.CommandContext(cctx, "systemctl", "is-active", "--quiet", desyncServiceUnit).Run()
	return err == nil
}

func desyncTrafficCounters(ctx context.Context) (pkts, bytesCount int64) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "iptables", "-w", "5", "-L", "AWGC_DESYNC_IN", "-nvx").Output()
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "ACCEPT") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			p, _ := strconv.ParseInt(fields[0], 10, 64)
			b, _ := strconv.ParseInt(fields[1], 10, 64)
			pkts += p
			bytesCount += b
		}
	}
	return pkts, bytesCount
}

func (a *App) desyncStatusSnapshot(ctx context.Context) DesyncStatus {
	cfg := a.loadDesyncConfig()
	installed, ver := desyncBinaryVersion(ctx)
	running := desyncServiceRunning(ctx)
	pkts, bts := desyncTrafficCounters(ctx)

	var cacheSize int64
	if st, err := os.Stat(a.desyncCachePath()); err == nil {
		cacheSize = st.Size()
	}

	var totalEntries int
	var cacheEntries []DesyncCacheEntry
	if running {
		totalEntries, cacheEntries = fetchDesync2Cache(ctx)
	}
	if cacheEntries == nil {
		cacheEntries = []DesyncCacheEntry{}
	}

	a.desyncInstall.mu.Lock()
	iState := a.desyncInstall.state
	iErr := a.desyncInstall.err
	a.desyncInstall.mu.Unlock()
	if iState == "" {
		iState = "idle"
	}

	return DesyncStatus{
		Config:             cfg,
		Installed:          installed,
		BinaryVersion:      ver,
		TargetVersion:      desyncReleaseVersion,
		Running:            running,
		InstallState:       iState,
		InstallError:       iErr,
		Tunnels:            a.discoverDesyncTunnels(),
		CacheSizeBytes:     cacheSize,
		CacheTotalEntries:  totalEntries,
		CacheEntries:       cacheEntries,
		InterceptedPackets: pkts,
		InterceptedBytes:   bts,
	}
}

func (a *App) desyncGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.desyncStatusSnapshot(r.Context()))
}

func (a *App) desyncInstallStart(w http.ResponseWriter, r *http.Request) {
	a.desyncInstall.mu.Lock()
	if a.desyncInstall.state == "running" {
		a.desyncInstall.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "state": "running"})
		return
	}
	a.desyncInstall.state = "running"
	a.desyncInstall.err = ""
	a.desyncInstall.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		err := downloadAndInstallAwgmBox(ctx, desyncBinaryURL, desyncBinarySHA256, desyncBinaryPath, true)
		if err == nil {
			a.desyncMu.Lock()
			if a.loadDesyncConfig().Enabled && desyncServiceRunning(ctx) {
				_ = exec.CommandContext(ctx, "systemctl", "restart", desyncServiceUnit).Run()
			}
			a.desyncMu.Unlock()
		}
		a.desyncInstall.mu.Lock()
		if err != nil {
			a.desyncInstall.state = "error"
			a.desyncInstall.err = err.Error()
		} else {
			a.desyncInstall.state = "done"
			a.desyncInstall.err = ""
		}
		a.desyncInstall.mu.Unlock()
	}()

	writeJSON(w, map[string]any{"ok": true, "state": "running"})
}

func downloadAndInstallAwgmBox(ctx context.Context, binURL, expectedSHA256, destPath string, verifyExec bool) error {
	wantHash := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(wantHash) != 64 {
		return errors.New("некорректная эталонная контрольная сумма SHA-256")
	}
	client := &http.Client{Timeout: 4 * time.Minute}
	reqBin, err := http.NewRequestWithContext(ctx, http.MethodGet, binURL, nil)
	if err != nil {
		return err
	}
	respBin, err := client.Do(reqBin)
	if err != nil {
		return fmt.Errorf("не удалось скачать awgm-box: %w", err)
	}
	defer respBin.Body.Close()
	if respBin.StatusCode != http.StatusOK {
		return fmt.Errorf("ошибка загрузки awgm-box (HTTP %d)", respBin.StatusCode)
	}

	tmpPath := destPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return fmt.Errorf("не удалось создать %s: %w", tmpPath, err)
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(respBin.Body, 150<<20))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("ошибка записи awgm-box: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	gotHash := hex.EncodeToString(h.Sum(nil))
	if gotHash != wantHash {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("контрольная сумма SHA-256 не совпала (получено %s, ожидалось %s)", gotHash[:12], wantHash[:12])
	}

	if verifyExec {
		testCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(testCtx, tmpPath, "version").CombinedOutput(); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("бинарник awgm-box не запускается: %s", strings.TrimSpace(string(out)))
		}
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// buildDesyncFirewallScript hooks all direct Server 1 (RU) TCP 80/443 traffic from clients
// (packets not marked 0x100000 for Server 2) into awgm-box desync2.
func buildDesyncFirewallScript(clientsIf string, cfg DesyncConfig) string {
	if clientsIf == "" {
		clientsIf = "awgclients"
	}
	port := cfg.ListenPort
	if port <= 0 {
		port = desyncDefaultPort
	}

	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString("export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}\"\n")

	// Clean up existing AWGC_DESYNC_* chains (including legacy AWGC_DESYNC_MANGLE if present) and table 8703.
	b.WriteString(`
for spec in \
  "mangle:PREROUTING:AWGC_DESYNC_MANGLE" \
  "nat:PREROUTING:AWGC_DESYNC_NAT" \
  "filter:INPUT:AWGC_DESYNC_IN" \
  "filter:FORWARD:AWGC_DESYNC_FWD"; do
  tbl="${spec%%:*}"; rest="${spec#*:}"; parent="${rest%%:*}"; chain="${rest#*:}"
  while iptables -w 10 -t "$tbl" -C "$parent" -j "$chain" 2>/dev/null; do
    iptables -w 10 -t "$tbl" -D "$parent" -j "$chain" 2>/dev/null || break
  done
  iptables -w 10 -t "$tbl" -F "$chain" 2>/dev/null || true
  iptables -w 10 -t "$tbl" -X "$chain" 2>/dev/null || true
done
`)
	fmt.Fprintf(&b, `
while ip rule del pref %d 2>/dev/null; do :; done
ip route flush table %d 2>/dev/null || true
`, desyncCustomFallbackTbl, desyncCustomFallbackTbl)

	if !cfg.Enabled {
		return b.String()
	}

	if cfg.FallbackInterface != "" && cfg.FallbackInterface != "active" && desyncIfaceRe.MatchString(cfg.FallbackInterface) {
		fmt.Fprintf(&b, `
if ip link show %q >/dev/null 2>&1; then
  ip route replace unreachable default metric 4096 table %d
  ip route replace default dev %q table %d
  ip rule add fwmark 0x%x/0x%x table %d priority %d
else
  echo "интерфейс fallback %s не найден" >&2
  exit 1
fi
`, cfg.FallbackInterface, desyncCustomFallbackTbl, cfg.FallbackInterface, desyncCustomFallbackTbl,
			desyncCustomFallbackMark, desyncCustomFallbackMark, desyncCustomFallbackTbl, desyncCustomFallbackTbl,
			cfg.FallbackInterface)
	}

	b.WriteString(`
iptables -w 10 -t nat -N AWGC_DESYNC_NAT
iptables -w 10 -t filter -N AWGC_DESYNC_IN
iptables -w 10 -t filter -N AWGC_DESYNC_FWD
`)
	// Never intercept local host or private/link-local/CGNAT destinations (prevents SSRF / self-loop).
	b.WriteString("iptables -w 10 -t nat -A AWGC_DESYNC_NAT -m addrtype --dst-type LOCAL -j RETURN\n")
	for _, priv := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"} {
		fmt.Fprintf(&b, "iptables -w 10 -t nat -A AWGC_DESYNC_NAT -d %s -j RETURN\n", priv)
	}
	// Intercept all direct Server 1 (unmarked 0x100000) client TCP 80/443 traffic into awgm-box desync2.
	fmt.Fprintf(&b, "iptables -w 10 -t nat -A AWGC_DESYNC_NAT -i %s -p tcp -m multiport --dports 80,443 -m mark ! --mark 0x%x/0x%x -j REDIRECT --to-ports %d\n",
		clientsIf, desyncActiveExitMark, desyncActiveExitMark, port)

	fmt.Fprintf(&b, "iptables -w 10 -t filter -A AWGC_DESYNC_IN -i %s -p tcp --dport %d -m conntrack --ctstate DNAT -j ACCEPT\n", clientsIf, port)
	fmt.Fprintf(&b, "iptables -w 10 -t filter -A AWGC_DESYNC_IN -i %s -p tcp --dport %d -j DROP\n", clientsIf, port)

	// Reject QUIC UDP/443 on YouTube set so browsers/apps use TCP/443 through desync2.
	fmt.Fprintf(&b, `
if ipset list -n awgc_yt >/dev/null 2>&1; then
  iptables -w 10 -t filter -A AWGC_DESYNC_FWD -i %s -p udp --dport 443 -m mark ! --mark 0x%x/0x%x -m set --match-set awgc_yt dst -j REJECT
fi
`, clientsIf, desyncActiveExitMark, desyncActiveExitMark)

	b.WriteString(`
iptables -w 10 -t nat -I PREROUTING 1 -j AWGC_DESYNC_NAT
iptables -w 10 -t filter -I INPUT 1 -j AWGC_DESYNC_IN
iptables -w 10 -t filter -I FORWARD 1 -j AWGC_DESYNC_FWD
`)
	return b.String()
}

func (a *App) writeDesyncSystemdUnit() error {
	unit := fmt.Sprintf(`[Unit]
Description=AWG cascade self-learning Desync (awgm-box)
After=network-online.target awg-quick@%s.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run -c %s
Restart=always
RestartSec=3
MemoryMax=160M
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`, a.clientsIfOrDefault(), desyncBinaryPath, a.desyncSingboxConfigPath())

	path := filepath.Join("/etc/systemd/system", desyncServiceUnit)
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	return nil
}

func (a *App) clientsIfOrDefault() string {
	if strings.TrimSpace(a.cfg.ClientsIf) != "" {
		return a.cfg.ClientsIf
	}
	return "awgclients"
}

func (a *App) applyDesyncLocked(ctx context.Context, cfg DesyncConfig) error {
	if cfg.Enabled {
		if _, err := os.Stat(desyncBinaryPath); err != nil {
			return errors.New("awgm-box не установлен — сначала нажми «Установить awgm-box»")
		}
		if cfg.FallbackInterface != "" && cfg.FallbackInterface != "active" {
			if _, err := net.InterfaceByName(cfg.FallbackInterface); err != nil {
				return fmt.Errorf("интерфейс fallback %q не найден", cfg.FallbackInterface)
			}
		}
		if err := os.MkdirAll(a.desyncDir(), 0o700); err != nil {
			return err
		}
		sbJSON, err := buildSingboxDesyncConfig(cfg, a.desyncCachePath())
		if err != nil {
			return err
		}
		tmpCfg := a.desyncSingboxConfigPath() + ".tmp"
		if err := os.WriteFile(tmpCfg, sbJSON, 0o600); err != nil {
			return err
		}
		chkCtx, chkCancel := context.WithTimeout(ctx, 8*time.Second)
		out, chkErr := exec.CommandContext(chkCtx, desyncBinaryPath, "check", "-c", tmpCfg).CombinedOutput()
		chkCancel()
		if chkErr != nil {
			_ = os.Remove(tmpCfg)
			cleanOut := strings.TrimSpace(ansiRe.ReplaceAllString(string(out), ""))
			return fmt.Errorf("ошибка конфигурации awgm-box: %s", cleanOut)
		}
		if err := os.Rename(tmpCfg, a.desyncSingboxConfigPath()); err != nil {
			_ = os.Remove(tmpCfg)
			return err
		}
		if err := a.writeDesyncSystemdUnit(); err != nil {
			return fmt.Errorf("не удалось записать systemd-юнит: %w", err)
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "enable", "--now", desyncServiceUnit).CombinedOutput(); err != nil {
			return fmt.Errorf("не удалось запустить %s: %s", desyncServiceUnit, strings.TrimSpace(string(out)))
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", desyncServiceUnit).CombinedOutput(); err != nil {
			return fmt.Errorf("не удалось перезапустить %s: %s", desyncServiceUnit, strings.TrimSpace(string(out)))
		}
	} else {
		_ = exec.CommandContext(ctx, "systemctl", "disable", "--now", desyncServiceUnit).Run()
	}

	fwScript := buildDesyncFirewallScript(a.clientsIfOrDefault(), cfg)
	cmd := exec.CommandContext(ctx, "bash", "-s")
	cmd.Stdin = strings.NewReader(fwScript)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if cfg.Enabled {
			_ = exec.CommandContext(context.Background(), "systemctl", "disable", "--now", desyncServiceUnit).Run()
		}
		return fmt.Errorf("ошибка применения правил iptables: %s", strings.TrimSpace(out.String()))
	}
	return nil
}

func (a *App) restoreDesyncOnStartup() {
	a.desyncMu.Lock()
	defer a.desyncMu.Unlock()
	cfg := a.loadDesyncConfig()
	if !cfg.Enabled {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := a.applyDesyncLocked(ctx, cfg); err != nil {
		log.Printf("desync startup restore error: %v", err)
	}
}

func (a *App) desyncApply(w http.ResponseWriter, r *http.Request) {
	var req DesyncConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "неверный запрос")
		return
	}
	norm, err := normalizeDesyncConfig(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	a.desyncMu.Lock()
	defer a.desyncMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	if err := a.applyDesyncLocked(ctx, norm); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err := a.saveDesyncConfig(norm); err != nil {
		writeErr(w, http.StatusInternalServerError, "не удалось сохранить настройки desync")
		return
	}
	writeJSON(w, map[string]any{
		"ok":     true,
		"status": a.desyncStatusSnapshot(ctx),
	})
}

func (a *App) desyncResetCache(w http.ResponseWriter, r *http.Request) {
	a.desyncMu.Lock()
	defer a.desyncMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	wasRunning := desyncServiceRunning(ctx)
	if wasRunning {
		// Clear live Clash API cache first, then cleanly remove cache.db with daemon stopped.
		req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, "http://"+desyncClashAddr+"/desync2", nil)
		if req != nil {
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}
		_ = exec.CommandContext(ctx, "systemctl", "stop", desyncServiceUnit).Run()
	}
	_ = os.Remove(a.desyncCachePath())
	if wasRunning {
		_ = exec.CommandContext(ctx, "systemctl", "start", desyncServiceUnit).Run()
	}
	writeJSON(w, map[string]any{
		"ok":     true,
		"status": a.desyncStatusSnapshot(ctx),
	})
}

func (a *App) desyncUninstall(w http.ResponseWriter, r *http.Request) {
	a.desyncMu.Lock()
	defer a.desyncMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	disabled := defaultDesyncConfig()
	_ = a.applyDesyncLocked(ctx, disabled)
	_ = os.Remove(filepath.Join("/etc/systemd/system", desyncServiceUnit))
	_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	_ = os.Remove(desyncBinaryPath)
	_ = os.Remove(desyncBinaryPath + ".tmp")
	_ = os.RemoveAll(a.desyncDir())

	a.desyncInstall.mu.Lock()
	a.desyncInstall.state = "idle"
	a.desyncInstall.err = ""
	a.desyncInstall.mu.Unlock()

	writeJSON(w, map[string]any{
		"ok":     true,
		"status": a.desyncStatusSnapshot(ctx),
	})
}
