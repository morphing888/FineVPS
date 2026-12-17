package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"awgcascade/panel/tgproxy"
)

func TestParseCascadeEnv(t *testing.T) {
	raw := `
# comment
ENTRY_IP='87.228.113.192'
ENTRY_PORT=57130
EXIT_IP="77.91.78.196"
EXIT_SSH_PORT=2222
EXIT_PORT=28668
PANEL_PORT=28362
`
	env := parseCascadeEnv(raw)
	if env["ENTRY_IP"] != "87.228.113.192" {
		t.Fatalf("ENTRY_IP = %q", env["ENTRY_IP"])
	}
	if env["EXIT_IP"] != "77.91.78.196" {
		t.Fatalf("EXIT_IP = %q", env["EXIT_IP"])
	}
	if env["ENTRY_PORT"] != "57130" || env["EXIT_PORT"] != "28668" || env["PANEL_PORT"] != "28362" || env["EXIT_SSH_PORT"] != "2222" {
		t.Fatalf("unexpected ports: %+v", env)
	}
}

func TestNormalizePortRules(t *testing.T) {
	got, err := normalizePortRules([]string{" 443/TCP ", "80/tcp", "443/tcp", "", "51820/udp"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	want := []string{"443/tcp", "51820/udp", "80/tcp"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}

	badCases := [][]string{
		{"0/tcp"},
		{"65536/tcp"},
		{"443/icmp"},
		{"443/tcp; rm -rf /"},
		{"$(id)/tcp"},
		{"abc/udp"},
	}
	for _, tc := range badCases {
		if _, err := normalizePortRules(tc); err == nil {
			t.Fatalf("expected error for %v, got nil", tc)
		}
	}
}

func TestParseInspectAndSSPorts(t *testing.T) {
	sample := `===HOST===
ubuntu24-prc10
===SSH_PORTS===
22
2222
===SSH_CONF===
permitrootlogin=without-password
passwordauthentication=no
===SSH_KEYS===
1
===UFW===
installed=1
Status: active
===FAIL2BAN===
active
===EXIT_PORT===
28668
===PORTS===
tcp 0.0.0.0:22 users:(("sshd",pid=820,fd=3))
tcp [::]:22 users:(("sshd",pid=820,fd=4))
tcp 127.0.0.1:2398 users:(("awg-cascade-pan",pid=100,fd=7))
tcp 10.87.1.1:53 users:(("dnsmasq",pid=200,fd=6))
tcp *:28362 users:(("awg-cascade-pan",pid=100,fd=9))
tcp 0.0.0.0:443 users:(("haproxy",pid=300,fd=12))
tcp 0.0.0.0:8080 users:(("legacy-panel",pid=400,fd=4))
udp 0.0.0.0:57130
udp [::]:57130
`
	parsed := parseInspectOutput(sample)
	if parsed.Host != "ubuntu24-prc10" {
		t.Fatalf("Host = %q", parsed.Host)
	}
	if len(parsed.SSHPorts) != 2 || parsed.SSHPorts[0] != 22 || parsed.SSHPorts[1] != 2222 {
		t.Fatalf("SSHPorts = %v", parsed.SSHPorts)
	}
	if !parsed.SSHHasKeys || parsed.SSHPasswordAuth || parsed.SSHRootLogin != "without-password" {
		t.Fatalf("unexpected SSH posture: %+v", parsed)
	}
	if !parsed.UFWInstalled || !parsed.UFWActive || !parsed.Fail2banActive {
		t.Fatalf("unexpected UFW/F2B posture: %+v", parsed)
	}

	reqTCP := map[int]string{22: "SSH", 28362: "FineVPS веб-панель"}
	reqUDP := map[int]string{57130: "FineVPS AmneziaWG (клиенты)"}
	customTCP := map[int]string{443: "Свой порт (разрешён)"}
	ports := parseSSPorts(parsed.PortsRaw, reqTCP, reqUDP, customTCP, map[int]string{})

	if len(ports) != 5 {
		t.Fatalf("expected 5 exposed ports, got %d: %+v", len(ports), ports)
	}
	if ports[0].Port != 8080 || ports[0].Status != "extra" || ports[0].Process != "legacy-panel" {
		t.Fatalf("unexpected first port: %+v", ports[0])
	}
	if ports[1].Port != 443 || ports[1].Status != "custom" {
		t.Fatalf("unexpected custom port: %+v", ports[1])
	}
}

func TestParseInspectSSHPortsFallbackFromSS(t *testing.T) {
	// If sshd -T fails (empty SSH_PORTS), must extract sshd TCP ports from ss before defaulting to 22.
	sample := `===HOST===
exit-node
===SSH_PORTS===
===PORTS===
tcp 0.0.0.0:2222 users:(("sshd",pid=410,fd=3))
tcp [::]:2222 users:(("sshd",pid=410,fd=4))
`
	parsed := parseInspectOutput(sample)
	if len(parsed.SSHPorts) != 1 || parsed.SSHPorts[0] != 2222 {
		t.Fatalf("expected fallback SSH port [2222], got %v", parsed.SSHPorts)
	}

	// Ubuntu 24.04 ssh.socket with explicit IPv6 addresses must NOT parse IPv6 hextets as ports,
	// bare port numbers + public sshd -p ports from ss must merge, and loopback sshd (-R tunnel) must be excluded.
	socketSample := `===HOST===
ubuntu24
===SSH_PORTS===
22
===SSH_SOCKET===
Listen=[2001:4860:4860::8888]:2222 (Stream) [::1]:2222 (Stream) 2223 (Stream)
===PORTS===
tcp [::]:2222 users:(("systemd",pid=1,fd=42))
tcp 0.0.0.0:2224 users:(("sshd",pid=900,fd=3))
tcp 127.0.0.1:9000 users:(("sshd",pid=901,fd=7))
`
	parsedSock := parseInspectOutput(socketSample)
	wantPorts := []int{22, 2222, 2223, 2224}
	if len(parsedSock.SSHPorts) != len(wantPorts) {
		t.Fatalf("expected SSH ports %v, got %v", wantPorts, parsedSock.SSHPorts)
	}
	for i, w := range wantPorts {
		if parsedSock.SSHPorts[i] != w {
			t.Fatalf("expected SSH ports %v, got %v", wantPorts, parsedSock.SSHPorts)
		}
	}
}

func TestRequiredPortsForTarget(t *testing.T) {
	dir := t.TempDir()
	tgDir := filepath.Join(dir, "telegram")
	if err := os.MkdirAll(tgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// WebEnabled=true while Enabled (MTProto)=false must still expose WebPort as required.
	cfgJSON := `{"enabled":false,"port":8443,"web_enabled":true,"web_port":8085}`
	if err := os.WriteFile(filepath.Join(tgDir, "settings.json"), []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	app := &App{
		cfg: Config{State: dir, Port: 28362, Host: "87.228.113.192"},
		tg:  tgproxy.NewService(dir, "87.228.113.192"),
	}
	env := map[string]string{
		"ENTRY_PORT":    "57130",
		"EXIT_PORT":     "28668",
		"EXIT_SSH_PORT": "2222",
	}

	reqTCP1, reqUDP1 := app.requiredPortsForTarget("server1", env, []int{22}, 0)
	if reqTCP1[22] != "SSH" || reqTCP1[28362] == "" || reqTCP1[8085] == "" {
		t.Fatalf("server1 reqTCP missing expected ports: %+v", reqTCP1)
	}
	if _, hasDisabledMTProto := reqTCP1[8443]; hasDisabledMTProto {
		t.Fatalf("disabled MTProto port 8443 should not be required: %+v", reqTCP1)
	}
	if reqUDP1[57130] == "" {
		t.Fatalf("server1 reqUDP missing ENTRY_PORT: %+v", reqUDP1)
	}

	reqTCP2, reqUDP2 := app.requiredPortsForTarget("server2", env, []int{22}, 0)
	if reqTCP2[22] != "SSH" || reqTCP2[2222] != "SSH" {
		t.Fatalf("server2 reqTCP must include EXIT_SSH_PORT 2222: %+v", reqTCP2)
	}
	if reqUDP2[28668] == "" {
		t.Fatalf("server2 reqUDP missing EXIT_PORT: %+v", reqUDP2)
	}
}

func TestBuildHardeningScript(t *testing.T) {
	script := buildHardeningScript(
		true, true, true,
		"yes",
		[]int{2222, 22},
		[]int{22, 2222},
		[]int{28668},
		[]string{"443/tcp"},
		28668,
		true,
		"87.228.113.192",
	)
	mustContain := []string{
		`export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"`,
		`DEFAULT_FORWARD_POLICY="ACCEPT"`,
		`ufw default allow routed >/dev/null`,
		`ufw allow 22/tcp`,
		`ufw allow 2222/tcp`,
		`ufw allow from 87.228.113.192 to any port 28668 proto udp`,
		`ufw allow 443/tcp`,
		`/etc/ssh/sshd_config.d/00-hardening.conf`,
		`PermitRootLogin prohibit-password`,
		`ChallengeResponseAuthentication no`,
		`if sshd -t; then`,
		`if systemctl is-active -q ssh 2>/dev/null; then`,
		`ACTION:SSH_KEY_ONLY_SKIPPED_NO_KEYS`,
		`python3-systemd`,
		`/etc/fail2ban/jail.d/sshd.local`,
		`port = 22,2222`,
		`iptables -w 10 -D INPUT -p udp --dport 28668 -j ACCEPT`,
		`-s 87.228.113.192 \4`,
		`iptables -w 10 -I INPUT 1 -s 87.228.113.192 -p udp --dport 28668 -j ACCEPT`,
	}
	for _, needle := range mustContain {
		if !strings.Contains(script, needle) {
			t.Fatalf("script missing %q", needle)
		}
	}

	// Preserve stricter PermitRootLogin no instead of weakening to prohibit-password.
	noRootScript := buildHardeningScript(false, false, true, "no", []int{22}, nil, nil, nil, 0, false, "")
	if !strings.Contains(noRootScript, "PermitRootLogin no") || strings.Contains(noRootScript, "PermitRootLogin prohibit-password") {
		t.Fatalf("expected PermitRootLogin no to be preserved: %s", noRootScript)
	}

	// Toggling restrictExitToS1 back off must strip -s restriction from awgexit.conf and restore live rule.
	unrestricted := buildHardeningScript(true, false, false, "without-password", []int{22}, []int{22}, []int{28668}, nil, 28668, false, "87.228.113.192")
	if !strings.Contains(unrestricted, "ufw allow 28668/udp") {
		t.Fatalf("unrestricted script should open 28668/udp: %s", unrestricted)
	}
	if !strings.Contains(unrestricted, `(-p udp --dport 28668 -j ACCEPT)|\1\3|g`) {
		t.Fatalf("unrestricted script should unscope awgexit.conf: %s", unrestricted)
	}
	if !strings.Contains(unrestricted, `iptables -w 10 -I INPUT 1 -p udp --dport 28668 -j ACCEPT`) {
		t.Fatalf("unrestricted script should restore live unconditional INPUT rule: %s", unrestricted)
	}

	// IPv6 entryIP must NOT be passed to IPv4 iptables / awgexit.conf -s scoping.
	ipv6Script := buildHardeningScript(true, false, false, "without-password", []int{22}, []int{22}, []int{28668}, nil, 28668, true, "2001:db8::1")
	if strings.Contains(ipv6Script, "-s 2001:db8::1") {
		t.Fatalf("IPv6 entryIP must not be emitted into IPv4 iptables -s rule: %s", ipv6Script)
	}
	if !strings.Contains(ipv6Script, "ufw allow 28668/udp") {
		t.Fatalf("IPv6 entryIP should fall back to standard 28668/udp rule: %s", ipv6Script)
	}
}

func TestSecurityApplyValidationAndPrefsPreservation(t *testing.T) {
	dir := t.TempDir()
	app := &App{cfg: Config{State: dir, Port: 28362, Host: "87.228.113.192"}}

	// Pre-seed saved preferences for both servers.
	if err := app.saveSecurityPrefs(securityPrefs{
		Server1Extra:     []string{"80/tcp"},
		Server2Extra:     []string{"9443/tcp"},
		RestrictExitToS1: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Validation: no actions selected -> 400.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/security/apply", bytes.NewBufferString(`{"targets":["server1"]}`))
	app.securityApply(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for no actions, got %d", rec.Code)
	}

	// 2. Validation: invalid custom port -> 400 and prefs untouched.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/security/apply", bytes.NewBufferString(`{"targets":["server1"],"ufw":true,"extraPorts":{"server1":["bad;port"]}}`))
	app.securityApply(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad port, got %d", rec.Code)
	}

	// 2b. When ufw=false, extraPorts and restrictExitToS1 must NOT be persisted.
	rec = httptest.NewRecorder()
	bodyNoUFW, _ := json.Marshal(map[string]any{
		"targets":          []string{"server2"},
		"ufw":              false,
		"fail2ban":         true,
		"restrictExitToS1": false,
		"extraPorts": map[string][]string{
			"server2": {"8443/tcp"},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/security/apply", bytes.NewReader(bodyNoUFW))
	app.securityApply(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ufw=false, got %d", rec.Code)
	}
	prefsAfterNoUFW := app.loadSecurityPrefs()
	if strings.Join(prefsAfterNoUFW.Server2Extra, ",") != "9443/tcp" || !prefsAfterNoUFW.RestrictExitToS1 {
		t.Fatalf("ufw=false must not modify saved UFW prefs, got %+v", prefsAfterNoUFW)
	}

	// 3. Targeting server2 with ufw=true when server2 fails (no EXIT_IP) must NOT commit unapplied prefs.
	rec = httptest.NewRecorder()
	body, _ := json.Marshal(map[string]any{
		"targets":          []string{"server2"},
		"ufw":              true,
		"restrictExitToS1": false,
		"extraPorts": map[string][]string{
			"server1": {},
			"server2": {"443/tcp"},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/security/apply", bytes.NewReader(body))
	app.securityApply(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 JSON result, got %d: %s", rec.Code, rec.Body.String())
	}

	prefs := app.loadSecurityPrefs()
	if strings.Join(prefs.Server1Extra, ",") != "80/tcp" {
		t.Fatalf("server1 extra ports should have been preserved, got %v", prefs.Server1Extra)
	}
	if strings.Join(prefs.Server2Extra, ",") != "9443/tcp" || !prefs.RestrictExitToS1 {
		t.Fatalf("failed server2 apply must not commit unapplied prefs, got %+v", prefs)
	}
}

func TestParseApplyActions(t *testing.T) {
	out := "some noise\nACTION:SSH_KEY_ONLY_OK\nACTION:FAIL2BAN_OK\nACTION:UFW_OK\n"
	acts := parseApplyActions(out)
	if len(acts) != 3 {
		t.Fatalf("expected 3 actions, got %v", acts)
	}
}
