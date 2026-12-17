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
	desyncClientGW           = "10.87.1.1"
	desyncActiveExitMark     = 0x100000 // FineVPS ROUTE_TABLE 8701 fwmark (active exit server)
	desyncCustomFallbackMark = 0x400000 // Disjoint single-bit fwmark (separate from 0x100000, 0x200000, 0x40000000)
	desyncCustomFallbackTbl  = 8703     // Dedicated ip route table + ip rule priority
	desyncServiceUnit        = "awg-cascade-desync.service"
	desyncMaxTargets         = 500
)

var (
	desyncValidPresets = map[string]bool{
		"auto":                   true,
		"flowseal-youtube":       true,
		"flowseal-general":       true,
		"flowseal-simple":        true,
		"flowseal-fake-tls-auto": true,
		"split":                  true,
		"tlsrec":                 true,
		"none":                   true,
	}
	desyncIfaceRe  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	desyncDomainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59}[a-z0-9])$`)
	desyncDurRe    = regexp.MustCompile(`^[1-9][0-9]{0,3}[smhd]$`)
	desyncServiceCatalog = []DesyncServiceOption{
		{ID: "youtube", Name: "YouTube"},
		{ID: "discord", Name: "Discord"},
		{ID: "twitch", Name: "Twitch"},
		{ID: "google", Name: "Google"},
		{ID: "telegram", Name: "Telegram"},
		{ID: "whatsapp", Name: "WhatsApp"},
		{ID: "steam", Name: "Steam"},
		{ID: "microsoft", Name: "Microsoft"},
		{ID: "epic", Name: "Epic Games"},
	}
	desyncServiceFallbackDomains = map[string][]string{
		"discord":   {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"},
		"twitch":    {"twitch.tv", "ttvnw.net", "jtvnw.net", "live-video.net"},
		"google":    {"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com"},
		"telegram":  {"telegram.org", "t.me", "telesco.pe", "tdesktop.com"},
		"whatsapp":  {"whatsapp.com", "whatsapp.net", "wa.me"},
		"steam":     {"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com"},
		"microsoft": {"microsoft.com", "live.com", "office.com", "xbox.com", "windowsupdate.com"},
		"epic":      {"epicgames.com", "unrealengine.com"},
	}
	desyncDisallowedCIDRs = func() []*net.IPNet {
		raw := []string{
			"0.0.0.0/8",
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"224.0.0.0/4",
			"240.0.0.0/4",
		}
		out := make([]*net.IPNet, 0, len(raw))
		for _, s := range raw {
			_, n, _ := net.ParseCIDR(s)
			out = append(out, n)
		}
		return out
	}()
)

// DesyncConfig stores user-managed settings for self-learning awgm-box desync.
type DesyncConfig struct {
	Enabled               bool     `json:"enabled"`
	Preset                string   `json:"preset"`
	FallbackInterface     string   `json:"fallbackInterface"`
	FallbackWhileLearning bool     `json:"fallbackWhileLearning"`
	Services              []string `json:"services"`
	CustomTargets         []string `json:"customTargets"`
	AdaptiveTTL           string   `json:"adaptiveTtl,omitempty"`
	AdaptiveMaxAttempts   int      `json:"adaptiveMaxAttempts,omitempty"`
	ListenPort            int      `json:"listenPort,omitempty"`
}

// DesyncTunnelOption describes a selectable foreign exit tunnel for fallback.
type DesyncTunnelOption struct {
	ID        string `json:"id"` // "active" or interface name e.g. "awguplink", "awgup2"
	Label     string `json:"label"`
	Interface string `json:"interface"`
	Active    bool   `json:"active"`
}

// DesyncServiceOption describes a known FineVPS ipset-backed service.
type DesyncServiceOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// DesyncStatus is returned by GET /api/desync.
type DesyncStatus struct {
	Config             DesyncConfig          `json:"config"`
	Installed          bool                  `json:"installed"`
	BinaryVersion      string                `json:"binaryVersion"`
	TargetVersion      string                `json:"targetVersion"`
	Running            bool                  `json:"running"`
	InstallState       string                `json:"installState"` // "idle", "running", "done", "error"
	InstallError       string                `json:"installError,omitempty"`
	Tunnels            []DesyncTunnelOption  `json:"tunnels"`
	AvailableServices  []DesyncServiceOption `json:"availableServices"`
	CacheSizeBytes     int64                 `json:"cacheSizeBytes"`
	CustomDomainsCount int                   `json:"customDomainsCount"`
	CustomNetsCount    int                   `json:"customNetsCount"`
	InterceptedPackets int64                 `json:"interceptedPackets"`
	InterceptedBytes   int64                 `json:"interceptedBytes"`
}

type desyncInstallJob struct {
	mu    sync.Mutex
	state string
	err   string
}

func defaultDesyncConfig() DesyncConfig {
	return DesyncConfig{
		Enabled:               false,
		Preset:                "auto",
		FallbackInterface:     "active",
		FallbackWhileLearning: true,
		Services:              []string{"youtube"},
		CustomTargets:         []string{},
		AdaptiveTTL:           "24h",
		AdaptiveMaxAttempts:   6,
		ListenPort:            desyncDefaultPort,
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

func isDisallowedDesyncIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	for _, n := range desyncDisallowedCIDRs {
		if n.Contains(v4) {
			return true
		}
	}
	return false
}

func isDisallowedDesyncCIDR(ipNet *net.IPNet) bool {
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 8 {
		return true
	}
	for _, reserved := range desyncDisallowedCIDRs {
		if reserved.Contains(ipNet.IP) || ipNet.Contains(reserved.IP) {
			return true
		}
	}
	return false
}

// classifyCustomTargets validates and splits user-supplied targets into public domains and public IPv4/CIDRs.
func classifyCustomTargets(raw []string) (domains []string, nets []string, normalized []string, err error) {
	seenDom := map[string]struct{}{}
	seenNet := map[string]struct{}{}
	for _, entry := range raw {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		// Check plain IPv4 or CIDR before stripping URL paths (so "/16" is not stripped!).
		if ip := net.ParseIP(entry); ip != nil {
			v4 := ip.To4()
			if v4 == nil {
				return nil, nil, nil, fmt.Errorf("поддерживаются только IPv4-адреса и домены (получен %q)", entry)
			}
			if isDisallowedDesyncIP(v4) {
				return nil, nil, nil, fmt.Errorf("локальные и приватные IP запрещены (%q)", entry)
			}
			cidr := v4.String() + "/32"
			if _, ok := seenNet[cidr]; !ok {
				seenNet[cidr] = struct{}{}
				nets = append(nets, cidr)
				normalized = append(normalized, v4.String())
			}
			continue
		}
		if _, ipNet, parseErr := net.ParseCIDR(entry); parseErr == nil {
			if ipNet.IP.To4() == nil {
				return nil, nil, nil, fmt.Errorf("поддерживаются только IPv4-подсети (получено %q)", entry)
			}
			if isDisallowedDesyncCIDR(ipNet) {
				return nil, nil, nil, fmt.Errorf("локальные, приватные или слишком широкие подсети запрещены (%q)", entry)
			}
			cidr := ipNet.String()
			if _, ok := seenNet[cidr]; !ok {
				seenNet[cidr] = struct{}{}
				nets = append(nets, cidr)
				normalized = append(normalized, cidr)
			}
			continue
		}
		// Strip scheme and path if user pasted a URL.
		entry = strings.TrimPrefix(entry, "https://")
		entry = strings.TrimPrefix(entry, "http://")
		if idx := strings.IndexAny(entry, "/?#"); idx >= 0 {
			entry = entry[:idx]
		}
		entry = strings.TrimPrefix(entry, "*.")
		entry = strings.TrimSuffix(entry, ".")
		if entry == "" {
			continue
		}
		// Re-check IPv4 after stripping URL scheme/path/trailing dot so http://169.254.169.254/ cannot bypass.
		if ip := net.ParseIP(entry); ip != nil {
			v4 := ip.To4()
			if v4 == nil {
				return nil, nil, nil, fmt.Errorf("поддерживаются только IPv4-адреса и домены (получен %q)", entry)
			}
			if isDisallowedDesyncIP(v4) {
				return nil, nil, nil, fmt.Errorf("локальные и приватные IP запрещены (%q)", entry)
			}
			cidr := v4.String() + "/32"
			if _, ok := seenNet[cidr]; !ok {
				seenNet[cidr] = struct{}{}
				nets = append(nets, cidr)
				normalized = append(normalized, v4.String())
			}
			continue
		}
		if len(entry) > 253 || !desyncDomainRe.MatchString(entry) {
			return nil, nil, nil, fmt.Errorf("некорректный домен или IP: %q", entry)
		}
		if _, ok := seenDom[entry]; !ok {
			seenDom[entry] = struct{}{}
			domains = append(domains, entry)
			normalized = append(normalized, entry)
		}
	}
	if len(domains)+len(nets) > desyncMaxTargets {
		return nil, nil, nil, fmt.Errorf("слишком много записей (максимум %d)", desyncMaxTargets)
	}
	sort.Strings(domains)
	sort.Strings(nets)
	sort.Strings(normalized)
	return domains, nets, normalized, nil
}

func normalizeDesyncConfig(in DesyncConfig) (DesyncConfig, error) {
	out := in
	out.Preset = strings.ToLower(strings.TrimSpace(out.Preset))
	if out.Preset == "" {
		out.Preset = "auto"
	}
	if !desyncValidPresets[out.Preset] {
		return out, fmt.Errorf("неизвестный пресет desync: %q", out.Preset)
	}

	out.FallbackInterface = strings.TrimSpace(out.FallbackInterface)
	if out.FallbackInterface == "" {
		out.FallbackInterface = "active"
	}
	if out.FallbackInterface != "active" && !desyncIfaceRe.MatchString(out.FallbackInterface) {
		return out, fmt.Errorf("некорректный интерфейс fallback: %q", out.FallbackInterface)
	}

	allowedSvc := map[string]bool{}
	for _, s := range desyncServiceCatalog {
		allowedSvc[s.ID] = true
	}
	seenSvc := map[string]bool{}
	svcs := make([]string, 0, len(out.Services))
	for _, s := range out.Services {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seenSvc[s] {
			continue
		}
		if !allowedSvc[s] {
			return out, fmt.Errorf("неизвестный сервис: %q", s)
		}
		seenSvc[s] = true
		svcs = append(svcs, s)
	}
	sort.Strings(svcs)
	out.Services = svcs

	_, _, normTargets, err := classifyCustomTargets(out.CustomTargets)
	if err != nil {
		return out, err
	}
	out.CustomTargets = normTargets

	out.AdaptiveTTL = strings.ToLower(strings.TrimSpace(out.AdaptiveTTL))
	if out.AdaptiveTTL == "" {
		out.AdaptiveTTL = "24h"
	}
	if !desyncDurRe.MatchString(out.AdaptiveTTL) {
		return out, fmt.Errorf("некорректный TTL кэша %q (пример: 24h, 7d, 30m)", out.AdaptiveTTL)
	}
	if out.AdaptiveMaxAttempts <= 0 {
		out.AdaptiveMaxAttempts = 6
	}
	if out.AdaptiveMaxAttempts > 20 {
		out.AdaptiveMaxAttempts = 20
	}
	if out.ListenPort <= 0 || out.ListenPort > 65535 {
		out.ListenPort = desyncDefaultPort
	}
	return out, nil
}

// buildSingboxDesyncConfig generates the awgm-box (sing-box fork) JSON configuration.
func buildSingboxDesyncConfig(cfg DesyncConfig, cachePath string) ([]byte, error) {
	port := cfg.ListenPort
	if port <= 0 {
		port = desyncDefaultPort
	}

	// Both "active" and specific exit interfaces use routing_mark so Linux FIB policy routing
	// works cleanly even on FineVPS WireGuard/AWG interfaces configured with Table = off.
	mark := desyncActiveExitMark
	if cfg.FallbackInterface != "" && cfg.FallbackInterface != "active" {
		mark = desyncCustomFallbackMark
	}
	fallbackOutbound := map[string]any{
		"type":         "direct",
		"tag":          "exit-fallback",
		"routing_mark": mark,
	}

	desyncOutbound := map[string]any{
		"type":   "desync2",
		"tag":    "desync",
		"preset": cfg.Preset,
	}
	if cfg.Preset == "auto" {
		desyncOutbound["auto_tune"] = true
		desyncOutbound["adaptive"] = map[string]any{
			"ttl":          cfg.AdaptiveTTL,
			"max_attempts": cfg.AdaptiveMaxAttempts,
			"relearn":      true,
		}
	}

	outbounds := []map[string]any{
		desyncOutbound,
		fallbackOutbound,
	}
	finalTag := "desync"
	if cfg.FallbackWhileLearning {
		outbounds = append(outbounds, map[string]any{
			"type":      "fallback",
			"tag":       "auto-fb",
			"outbounds": []string{"desync", "exit-fallback"},
			"interval":  "3m",
		})
		finalTag = "auto-fb"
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
		},
		"inbounds": []map[string]any{
			{
				"type":        "redirect",
				"tag":         "redirect-in",
				"listen":      desyncClientGW,
				"listen_port": port,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": []map[string]any{
				{"action": "sniff"},
				{"ip_is_private": true, "action": "reject"},
			},
			"final": finalTag,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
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
	domains, nets, _, _ := classifyCustomTargets(cfg.CustomTargets)
	pkts, bts := desyncTrafficCounters(ctx)

	var cacheSize int64
	if st, err := os.Stat(a.desyncCachePath()); err == nil {
		cacheSize = st.Size()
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
		AvailableServices:  desyncServiceCatalog,
		CacheSizeBytes:     cacheSize,
		CustomDomainsCount: len(domains),
		CustomNetsCount:    len(nets),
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

// buildDnsmasqIPSetLines groups domains into ipset=/d1/d2/.../<set> lines bounded to <= 500 bytes per line.
func buildDnsmasqIPSetLines(domains []string, setName string) []string {
	var lines []string
	var cur strings.Builder
	count := 0
	flush := func() {
		if count == 0 {
			return
		}
		cur.WriteByte('/')
		cur.WriteString(setName)
		lines = append(lines, cur.String())
		cur.Reset()
		count = 0
	}
	for _, d := range domains {
		if count == 0 {
			cur.WriteString("ipset=")
		}
		if count >= 20 || (count > 0 && cur.Len()+len(d)+len(setName)+3 > 500) {
			flush()
			cur.WriteString("ipset=")
		}
		cur.WriteByte('/')
		cur.WriteString(d)
		count++
	}
	flush()
	return lines
}

// desyncIPSetNames returns all kernel ipset names that should be redirected into awgm-box.
func desyncIPSetNames(cfg DesyncConfig, hasDomains, hasNets bool) []string {
	var sets []string
	for _, s := range cfg.Services {
		if s == "youtube" {
			sets = append(sets, "awgc_yt")
		} else {
			sets = append(sets, "awgc_s_"+s+"n", "awgc_s_"+s+"d")
		}
	}
	if hasNets {
		sets = append(sets, "awgc_desync_n")
	}
	if hasDomains {
		sets = append(sets, "awgc_desync_d")
	}
	return sets
}

// buildDesyncFirewallScript generates an idempotent script that manages AWGC_DESYNC_* iptables chains,
// dedicated policy routing for a custom fallback interface (Table = off safe), ipsets, and dnsmasq config.
func buildDesyncFirewallScript(stateDir, clientsIf string, cfg DesyncConfig, domains, nets []string) string {
	if clientsIf == "" {
		clientsIf = "awgclients"
	}
	port := cfg.ListenPort
	if port <= 0 {
		port = desyncDefaultPort
	}
	dnsConf := filepath.Join(stateDir, "youtube", "dnsmasq.conf")
	desyncDnsConf := filepath.Join(stateDir, "desync", "dnsmasq.conf")
	routesCache := filepath.Join(stateDir, "routes", "cache")
	lockFile := filepath.Join(stateDir, "routing.lock")

	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString("export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}\"\n")

	// 1. Clean up existing AWGC_DESYNC_* chains and custom fallback policy rule.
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
		fmt.Fprintf(&b, `
rm -f %q
if [ -f %q ]; then
  (
    flock -w 10 9 2>/dev/null || true
    sed -i '\|^conf-file=%s$|d' %q
  ) 9>>%q
  if systemctl is-active -q awg-cascade-dns.service 2>/dev/null; then
    systemctl restart awg-cascade-dns.service || true
  fi
fi
`, desyncDnsConf, dnsConf, desyncDnsConf, dnsConf, lockFile)
		return b.String()
	}

	// 2. If user selected a specific exit interface (not "active"), configure dedicated policy table 8703
	// so awgm-box's routing_mark=0x300000 works cleanly even on WireGuard interfaces with Table = off.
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

	// 3. Populate dedicated ipsets (custom nets + non-YouTube service nets from routes/cache).
	b.WriteString(`
ipset create awgc_desync_n hash:net -exist
ipset flush awgc_desync_n
ipset create awgc_desync_d hash:ip timeout 21600 -exist
ipset flush awgc_desync_d
`)
	for _, cidr := range nets {
		fmt.Fprintf(&b, "ipset add awgc_desync_n %s -exist\n", cidr)
	}
	hasServiceNetsOrDoms := false
	for _, svc := range cfg.Services {
		if svc == "youtube" {
			continue
		}
		hasServiceNetsOrDoms = true
		fmt.Fprintf(&b, `
if [ -s %q ]; then
  awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {print "add awgc_desync_n " $1 " -exist"}' %q | ipset restore 2>/dev/null || true
fi
`, filepath.Join(routesCache, svc+".nets"), filepath.Join(routesCache, svc+".nets"))
	}

	// 4. Build dedicated /etc/awg-cascade/desync/dnsmasq.conf (custom domains + selected non-YouTube service domains)
	// and link it from youtube/dnsmasq.conf under routing.lock.
	fmt.Fprintf(&b, "mkdir -p %q\n: > %q\n", filepath.Dir(desyncDnsConf), desyncDnsConf)
	for _, line := range buildDnsmasqIPSetLines(domains, "awgc_desync_d") {
		fmt.Fprintf(&b, "printf '%%s\\n' %q >> %q\n", line, desyncDnsConf)
	}
	for _, svc := range cfg.Services {
		if svc == "youtube" {
			continue
		}
		domFile := filepath.Join(routesCache, svc+".domains")
		fmt.Fprintf(&b, "if [ -s %q ]; then\n  awk '/^[a-zA-Z0-9.-]+$/ {print \"ipset=/\" $1 \"/awgc_desync_d\"}' %q >> %q\n", domFile, domFile, desyncDnsConf)
		if fb := desyncServiceFallbackDomains[svc]; len(fb) > 0 {
			b.WriteString("else\n")
			for _, line := range buildDnsmasqIPSetLines(fb, "awgc_desync_d") {
				fmt.Fprintf(&b, "  printf '%%s\\n' %q >> %q\n", line, desyncDnsConf)
			}
		}
		b.WriteString("fi\n")
	}
	fmt.Fprintf(&b, `
if [ -f %q ]; then
  (
    flock -w 10 9 2>/dev/null || true
    grep -qxF %q %q || printf '%%s\n' %q >> %q
  ) 9>>%q
  if systemctl is-active -q awg-cascade-dns.service 2>/dev/null; then
    systemctl restart awg-cascade-dns.service || true
  fi
fi
`, dnsConf, "conf-file="+desyncDnsConf, dnsConf, "conf-file="+desyncDnsConf, dnsConf, lockFile)

	// 5. Create chains with SSRF / local-network RETURN guards before any REDIRECT.
	sets := desyncIPSetNames(cfg, len(domains) > 0 || hasServiceNetsOrDoms, len(nets) > 0 || hasServiceNetsOrDoms)
	b.WriteString(`
iptables -w 10 -t mangle -N AWGC_DESYNC_MANGLE
iptables -w 10 -t nat -N AWGC_DESYNC_NAT
iptables -w 10 -t filter -N AWGC_DESYNC_IN
iptables -w 10 -t filter -N AWGC_DESYNC_FWD
`)
	// Never intercept local host or private/link-local/CGNAT destinations (prevents SSRF / DNS rebinding).
	for _, spec := range [][2]string{{"mangle", "AWGC_DESYNC_MANGLE"}, {"nat", "AWGC_DESYNC_NAT"}} {
		fmt.Fprintf(&b, "iptables -w 10 -t %s -A %s -m addrtype --dst-type LOCAL -j RETURN\n", spec[0], spec[1])
		for _, priv := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"} {
			fmt.Fprintf(&b, "iptables -w 10 -t %s -A %s -d %s -j RETURN\n", spec[0], spec[1], priv)
		}
	}

	fmt.Fprintf(&b, "iptables -w 10 -t filter -A AWGC_DESYNC_IN -i %s -p tcp --dport %d -m conntrack --ctstate DNAT -j ACCEPT\n", clientsIf, port)
	fmt.Fprintf(&b, "iptables -w 10 -t filter -A AWGC_DESYNC_IN -i %s -p tcp --dport %d -j DROP\n", clientsIf, port)
	for _, setName := range sets {
		fmt.Fprintf(&b, `
if ipset list -n %s >/dev/null 2>&1; then
  iptables -w 10 -t mangle -A AWGC_DESYNC_MANGLE -i %s -p tcp -m multiport --dports 80,443 -m set --match-set %s dst -j ACCEPT
  iptables -w 10 -t nat -A AWGC_DESYNC_NAT -i %s -p tcp -m multiport --dports 80,443 -m set --match-set %s dst -j REDIRECT --to-ports %d
  iptables -w 10 -t filter -A AWGC_DESYNC_FWD -i %s -p udp --dport 443 -m set --match-set %s dst -j REJECT
fi
`, setName, clientsIf, setName, clientsIf, setName, port, clientsIf, setName)
	}
	b.WriteString(`
iptables -w 10 -t mangle -I PREROUTING 1 -j AWGC_DESYNC_MANGLE
iptables -w 10 -t nat -I PREROUTING 1 -j AWGC_DESYNC_NAT
iptables -w 10 -t filter -I INPUT 1 -j AWGC_DESYNC_IN
iptables -w 10 -t filter -I FORWARD 1 -j AWGC_DESYNC_FWD
`)
	return b.String()
}

// preResolveDesyncDomainsAsync best-effort pre-populates awgc_desync_d in the background
// without ever blocking or failing desyncApply.
func preResolveDesyncDomainsAsync(parentCtx context.Context, domains []string) {
	if len(domains) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parentCtx, 20*time.Second)
	defer cancel()
	var lines strings.Builder
	for _, d := range domains {
		if ctx.Err() != nil {
			return
		}
		lctx, lcancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(lctx, d)
		lcancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil && !isDisallowedDesyncIP(v4) {
				fmt.Fprintf(&lines, "add awgc_desync_d %s timeout 21600 -exist\n", v4.String())
			}
		}
	}
	if lines.Len() == 0 || ctx.Err() != nil {
		return
	}
	cmd := exec.CommandContext(ctx, "ipset", "restore")
	cmd.Stdin = strings.NewReader(lines.String())
	_ = cmd.Run()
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
	if a.desyncResolveCancel != nil {
		a.desyncResolveCancel()
		a.desyncResolveCancel = nil
	}
	domains, nets, _, err := classifyCustomTargets(cfg.CustomTargets)
	if err != nil {
		return err
	}

	if cfg.Enabled {
		if _, err := os.Stat(desyncBinaryPath); err != nil {
			return errors.New("awgm-box не установлен — сначала нажми «Установить awgm-box»")
		}
		if len(cfg.Services) == 0 && len(domains) == 0 && len(nets) == 0 {
			return errors.New("выбери хотя бы один сервис или укажи домены/IP")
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

	fwScript := buildDesyncFirewallScript(a.cfg.State, a.clientsIfOrDefault(), cfg, domains, nets)
	cmd := exec.CommandContext(ctx, "bash", "-s")
	cmd.Stdin = strings.NewReader(fwScript)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		// Roll back daemon state if firewall setup failed so runtime doesn't diverge from settings.json.
		if cfg.Enabled {
			_ = exec.CommandContext(context.Background(), "systemctl", "disable", "--now", desyncServiceUnit).Run()
		}
		return fmt.Errorf("ошибка применения правил iptables/ipset: %s", strings.TrimSpace(out.String()))
	}
	if cfg.Enabled {
		preDom := append([]string{}, domains...)
		for _, svc := range cfg.Services {
			if svc != "youtube" {
				preDom = append(preDom, desyncServiceFallbackDomains[svc]...)
			}
		}
		if len(preDom) > 0 {
			rctx, rcancel := context.WithCancel(context.Background())
			a.desyncResolveCancel = rcancel
			go preResolveDesyncDomainsAsync(rctx, preDom)
		}
	}
	return nil
}

// restoreDesyncOnStartup re-applies iptables/ipset hooks if desync was enabled before panel restart.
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

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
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

func (a *App) desyncProbe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target string `json:"target"`
		Preset string `json:"preset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "неверный запрос")
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "http://")
	if idx := strings.IndexAny(target, "/?#"); idx >= 0 {
		target = target[:idx]
	}
	if target == "" || len(target) > 253 || strings.HasPrefix(target, "-") || (!desyncDomainRe.MatchString(target) && net.ParseIP(target) == nil) {
		writeErr(w, http.StatusBadRequest, "укажи корректный домен или IP, например youtube.com")
		return
	}
	if ip := net.ParseIP(target); ip != nil {
		if isDisallowedDesyncIP(ip) {
			writeErr(w, http.StatusBadRequest, "локальные и приватные IP запрещены")
			return
		}
	} else {
		lctx, lcancel := context.WithTimeout(r.Context(), 3*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(lctx, target)
		lcancel()
		if err == nil {
			for _, addr := range addrs {
				ip := addr.IP
				if v4 := ip.To4(); v4 != nil {
					if isDisallowedDesyncIP(v4) {
						writeErr(w, http.StatusBadRequest, "домен резолвится в локальный или приватный IP")
						return
					}
				} else if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
					writeErr(w, http.StatusBadRequest, "домен резолвится в локальный или приватный IPv6")
					return
				}
			}
		}
	}
	preset := strings.ToLower(strings.TrimSpace(req.Preset))
	if preset == "" {
		preset = "auto"
	}
	if !desyncValidPresets[preset] {
		writeErr(w, http.StatusBadRequest, "неверный пресет")
		return
	}
	if _, err := os.Stat(desyncBinaryPath); err != nil {
		writeErr(w, http.StatusConflict, "awgm-box не установлен")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	probeTarget := target + ":443"
	cmd := exec.CommandContext(ctx, desyncBinaryPath, "desync2", "probe",
		"--strategy", "preset="+preset,
		"--target", probeTarget,
		"--protocol", "tls",
		"--timeout", "8s",
		"--dns-server", "https://1.1.1.1/dns-query",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if len(stdout.Bytes()) > 0 {
		var parsed any
		if json.Unmarshal(stdout.Bytes(), &parsed) == nil {
			writeJSON(w, parsed)
			return
		}
	}
	if err != nil {
		msg := strings.TrimSpace(ansiRe.ReplaceAllString(stderr.String(), ""))
		if msg == "" {
			msg = err.Error()
		}
		writeErr(w, http.StatusConflict, "ошибка пробы: "+msg)
		return
	}
	writeJSON(w, map[string]any{"raw": strings.TrimSpace(stdout.String())})
}
