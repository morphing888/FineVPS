package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// PortExposure describes a single listening socket exposed to the Internet.
type PortExposure struct {
	Proto   string `json:"proto"`   // "tcp" or "udp"
	Port    int    `json:"port"`
	Process string `json:"process"`
	Status  string `json:"status"`  // "required", "custom", or "extra"
	Label   string `json:"label"`
}

// ServerSecurity summarizes the firewall/SSH posture of one cascade server.
type ServerSecurity struct {
	Target           string         `json:"target"` // "server1" or "server2"
	Available        bool           `json:"available"`
	Error            string         `json:"error,omitempty"`
	Host             string         `json:"host"`
	UFWInstalled     bool           `json:"ufwInstalled"`
	UFWActive        bool           `json:"ufwActive"`
	Fail2banActive   bool           `json:"fail2banActive"`
	SSHRootLogin     string         `json:"sshRootLogin"`
	SSHPasswordAuth  bool           `json:"sshPasswordAuth"`
	SSHHasKeys       bool           `json:"sshHasKeys"`
	SSHPorts         []int          `json:"sshPorts"`
	Ports            []PortExposure `json:"ports"`
	ExtraPortsCount  int            `json:"extraPortsCount"`
	RecommendedRules []string       `json:"recommendedRules"`
	ExtraAllowed     []string       `json:"extraAllowed"`
	RestrictExitToS1 bool           `json:"restrictExitToS1"`
	exitListenPort   int
}

// SecurityReport is returned by GET /api/security.
type SecurityReport struct {
	Server1 ServerSecurity `json:"server1"`
	Server2 ServerSecurity `json:"server2"`
}

type securityPrefs struct {
	Server1Extra     []string `json:"server1Extra,omitempty"`
	Server2Extra     []string `json:"server2Extra,omitempty"`
	RestrictExitToS1 bool     `json:"restrictExitToS1"`
}

type securityApplyRequest struct {
	Targets          []string            `json:"targets"` // ["server1"], ["server2"], or both
	UFW              bool                `json:"ufw"`
	Fail2ban         bool                `json:"fail2ban"`
	SSHKeyOnly       bool                `json:"sshKeyOnly"`
	RestrictExitToS1 *bool               `json:"restrictExitToS1,omitempty"`
	ExtraPorts       map[string][]string `json:"extraPorts,omitempty"`
}

type securityApplyTargetResult struct {
	Target  string   `json:"target"`
	OK      bool     `json:"ok"`
	Actions []string `json:"actions,omitempty"`
	Error   string   `json:"error,omitempty"`
}

type securityApplyResponse struct {
	OK      bool                        `json:"ok"`
	Results []securityApplyTargetResult `json:"results"`
	Report  SecurityReport              `json:"report"`
}

var portRuleRe = regexp.MustCompile(`^([1-9][0-9]{0,4})/(tcp|udp)$`)

const inspectScript = `
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
echo "===HOST==="
hostname 2>/dev/null || true
echo "===SSH_PORTS==="
(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || sshd -T 2>/dev/null || true) | awk '$1=="port"{print $2}' | sort -u
echo "===SSH_SOCKET==="
if systemctl is-active -q ssh.socket 2>/dev/null; then systemctl show -p Listen ssh.socket 2>/dev/null || true; fi
echo "===SSH_CONF==="
(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || sshd -T 2>/dev/null || true) | awk '$1=="permitrootlogin"||$1=="passwordauthentication"{print $1"="$2}'
echo "===SSH_KEYS==="
if [ -s /root/.ssh/authorized_keys ] && grep -qE '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys 2>/dev/null; then echo 1; else echo 0; fi
echo "===UFW==="
if command -v ufw >/dev/null 2>&1; then
  echo "installed=1"
  ufw status 2>/dev/null | head -n 1 || true
else
  echo "installed=0"
fi
echo "===FAIL2BAN==="
systemctl is-active fail2ban 2>/dev/null || echo inactive
echo "===EXIT_PORT==="
awk -F'=' '/^[[:space:]]*ListenPort[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' /etc/amnezia/amneziawg/awgexit.conf 2>/dev/null || true
echo "===PORTS==="
ss -tulnpH 2>/dev/null | awk '{print $1, $5, $7}'
`

func (a *App) securityPrefsPath() string {
	return filepath.Join(a.cfg.State, "panel", "security.json")
}

func (a *App) loadSecurityPrefs() securityPrefs {
	var p securityPrefs
	b, err := os.ReadFile(a.securityPrefsPath())
	if err != nil {
		return p
	}
	_ = json.Unmarshal(b, &p)
	p.Server1Extra, _ = normalizePortRules(p.Server1Extra)
	p.Server2Extra, _ = normalizePortRules(p.Server2Extra)
	return p
}

func (a *App) saveSecurityPrefs(p securityPrefs) error {
	dir := filepath.Dir(a.securityPrefsPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.securityPrefsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.securityPrefsPath())
}

// parseCascadeEnv parses KEY=VALUE lines from /etc/awg-cascade/cascade.env.
func parseCascadeEnv(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		// Handle bash printf '%q' or simple quoted values.
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func (a *App) readCascadeEnv() map[string]string {
	b, err := os.ReadFile(filepath.Join(a.cfg.State, "cascade.env"))
	if err != nil {
		return map[string]string{}
	}
	return parseCascadeEnv(string(b))
}

// normalizePortRules validates, deduplicates, and sorts port/proto strings like "443/tcp".
func normalizePortRules(in []string) ([]string, error) {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		m := portRuleRe.FindStringSubmatch(item)
		if m == nil {
			return nil, fmt.Errorf("неверный формат порта %q (нужно вида 443/tcp или 51820/udp)", item)
		}
		port, err := strconv.Atoi(m[1])
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("порт вне диапазона 1..65535: %q", item)
		}
		norm := fmt.Sprintf("%d/%s", port, m[2])
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) > 32 {
		return nil, errors.New("слишком много дополнительных портов (максимум 32)")
	}
	sort.Strings(out)
	return out, nil
}

func isPrivateOrLocalBind(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" || h == "*" || h == "0.0.0.0" || h == "::" || h == "[::]" {
		return false
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if idx := strings.IndexByte(h, '%'); idx >= 0 {
		h = h[:idx]
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func extractSSProcessName(procField string) string {
	start := strings.IndexByte(procField, '"')
	if start >= 0 {
		rest := procField[start+1:]
		if end := strings.IndexByte(rest, '"'); end > 0 {
			return rest[:end]
		}
	}
	return "(ядро / wg)"
}

// parseSSPorts parses `ss -tulnpH | awk '{print $1, $5, $7}'` output.
func parseSSPorts(raw string, reqTCP, reqUDP, customTCP, customUDP map[int]string) []PortExposure {
	seen := map[string]struct{}{}
	out := make([]PortExposure, 0)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		addr := fields[1]
		sep := strings.LastIndexByte(addr, ':')
		if sep < 0 {
			continue
		}
		host := addr[:sep]
		portStr := addr[sep+1:]
		if isPrivateOrLocalBind(host) {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		procField := ""
		if len(fields) >= 3 {
			procField = fields[2]
		}
		proc := extractSSProcessName(procField)
		key := fmt.Sprintf("%s:%d:%s", proto, port, proc)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		status := "extra"
		label := "Сторонний сервис"
		if proto == "tcp" {
			if l, ok := reqTCP[port]; ok {
				status = "required"
				label = l
			} else if l, ok := customTCP[port]; ok {
				status = "custom"
				label = l
			}
		} else {
			if l, ok := reqUDP[port]; ok {
				status = "required"
				label = l
			} else if l, ok := customUDP[port]; ok {
				status = "custom"
				label = l
			}
		}
		out = append(out, PortExposure{
			Proto:   proto,
			Port:    port,
			Process: proc,
			Status:  status,
			Label:   label,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			rank := map[string]int{"extra": 0, "custom": 1, "required": 2}
			return rank[out[i].Status] < rank[out[j].Status]
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

type parsedInspect struct {
	Host            string
	SSHPorts        []int
	SSHRootLogin    string
	SSHPasswordAuth bool
	SSHHasKeys      bool
	UFWInstalled    bool
	UFWActive       bool
	Fail2banActive  bool
	ExitListenPort  int
	PortsRaw        string
}

func parseInspectOutput(raw string) parsedInspect {
	var res parsedInspect
	var section string
	var portsBuf strings.Builder

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") {
			section = strings.Trim(trim, "=")
			continue
		}
		switch section {
		case "HOST":
			if trim != "" && res.Host == "" {
				res.Host = trim
			}
		case "SSH_PORTS":
			if p, err := strconv.Atoi(trim); err == nil && p >= 1 && p <= 65535 {
				res.SSHPorts = append(res.SSHPorts, p)
			}
		case "SSH_SOCKET":
			val := strings.TrimPrefix(trim, "Listen=")
			for _, tok := range strings.Fields(val) {
				if strings.HasPrefix(tok, "(") {
					continue
				}
				if _, portStr, err := net.SplitHostPort(tok); err == nil {
					if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
						res.SSHPorts = append(res.SSHPorts, p)
					}
				} else if p, err := strconv.Atoi(tok); err == nil && p >= 1 && p <= 65535 {
					res.SSHPorts = append(res.SSHPorts, p)
				}
			}
		case "SSH_CONF":
			k, v, ok := strings.Cut(trim, "=")
			if !ok {
				continue
			}
			switch k {
			case "permitrootlogin":
				res.SSHRootLogin = v
			case "passwordauthentication":
				res.SSHPasswordAuth = (v == "yes")
			}
		case "SSH_KEYS":
			if trim == "1" {
				res.SSHHasKeys = true
			}
		case "UFW":
			if trim == "installed=1" {
				res.UFWInstalled = true
			} else if strings.HasPrefix(strings.ToLower(trim), "status: active") {
				res.UFWActive = true
			}
		case "FAIL2BAN":
			if trim == "active" {
				res.Fail2banActive = true
			}
		case "EXIT_PORT":
			if p, err := strconv.Atoi(trim); err == nil && p >= 1 && p <= 65535 {
				res.ExitListenPort = p
			}
		case "PORTS":
			if trim != "" {
				portsBuf.WriteString(line)
				portsBuf.WriteByte('\n')
			}
		}
	}
	res.PortsRaw = portsBuf.String()
	// Always merge live TCP ports owned by sshd from ss output (handles `sshd -p` / `-f`).
	for _, line := range strings.Split(res.PortsRaw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.ToLower(fields[0]) != "tcp" {
			continue
		}
		if !strings.Contains(fields[2], `"sshd"`) {
			continue
		}
		sep := strings.LastIndexByte(fields[1], ':')
		if sep < 0 {
			continue
		}
		if isPrivateOrLocalBind(fields[1][:sep]) {
			continue
		}
		if p, err := strconv.Atoi(fields[1][sep+1:]); err == nil && p >= 1 && p <= 65535 {
			res.SSHPorts = append(res.SSHPorts, p)
		}
	}
	if len(res.SSHPorts) > 0 {
		seenSSH := map[int]bool{}
		uniq := make([]int, 0, len(res.SSHPorts))
		for _, p := range res.SSHPorts {
			if !seenSSH[p] {
				seenSSH[p] = true
				uniq = append(uniq, p)
			}
		}
		sort.Ints(uniq)
		res.SSHPorts = uniq
	}
	if len(res.SSHPorts) == 0 {
		res.SSHPorts = []int{22}
	}
	return res
}

func (a *App) runTargetShell(ctx context.Context, target, script string, env map[string]string) (string, error) {
	if target == "server1" {
		cmd := exec.CommandContext(ctx, "bash", "-s")
		cmd.Stdin = strings.NewReader(script)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		return out.String(), err
	}
	if target == "server2" {
		exitIP := strings.TrimSpace(env["EXIT_IP"])
		if exitIP == "" {
			return "", errors.New("сервер 2 не настроен (нет EXIT_IP в cascade.env)")
		}
		if net.ParseIP(exitIP) == nil {
			return "", fmt.Errorf("некорректный EXIT_IP: %s", exitIP)
		}
		exitSSHPort := strings.TrimSpace(env["EXIT_SSH_PORT"])
		if p, err := strconv.Atoi(exitSSHPort); err != nil || p < 1 || p > 65535 {
			exitSSHPort = "22"
		}
		keyPath := filepath.Join(a.cfg.State, "keys", "exit_ssh")
		if _, err := os.Stat(keyPath); err != nil {
			return "", errors.New("нет SSH-ключа сервера 2 (/etc/awg-cascade/keys/exit_ssh)")
		}
		args := []string{
			"-i", keyPath,
			"-p", exitSSHPort,
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=accept-new",
			"-o", "ConnectTimeout=8",
			"-o", "ServerAliveInterval=15",
			"root@" + exitIP,
			"bash", "-s",
		}
		cmd := exec.CommandContext(ctx, "ssh", args...)
		cmd.Stdin = strings.NewReader(script)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		return out.String(), err
	}
	return "", fmt.Errorf("неизвестная цель: %s", target)
}

func (a *App) requiredPortsForTarget(target string, env map[string]string, sshPorts []int, exitListenPort int) (reqTCP, reqUDP map[int]string) {
	reqTCP = map[int]string{}
	reqUDP = map[int]string{}
	for _, p := range sshPorts {
		reqTCP[p] = "SSH"
	}
	if target == "server1" {
		if p, err := strconv.Atoi(env["ENTRY_PORT"]); err == nil && p > 0 {
			reqUDP[p] = "FineVPS AmneziaWG (клиенты)"
		}
		panelPort := a.cfg.Port
		if panelPort <= 0 {
			panelPort, _ = strconv.Atoi(env["PANEL_PORT"])
		}
		if panelPort > 0 {
			reqTCP[panelPort] = "FineVPS веб-панель"
		}
		if a.tg != nil {
			st := a.tg.GetStatus(a.cfg.Host)
			if st.Enabled && st.Port > 0 {
				reqTCP[st.Port] = "Telegram MTProto"
			}
			if st.WebEnabled && st.WebPort > 0 {
				reqTCP[st.WebPort] = "Telegram Web Proxy"
			}
		}
	} else if target == "server2" {
		if p, err := strconv.Atoi(strings.TrimSpace(env["EXIT_SSH_PORT"])); err == nil && p >= 1 && p <= 65535 {
			reqTCP[p] = "SSH"
		}
		p := exitListenPort
		if p <= 0 {
			p, _ = strconv.Atoi(env["EXIT_PORT"])
		}
		if p > 0 {
			reqUDP[p] = "FineVPS AmneziaWG (туннель от Сервера 1)"
		}
	}
	return reqTCP, reqUDP
}

func buildRecommendedRules(reqTCP, reqUDP map[int]string, custom []string, target string, restrictExitToS1 bool, entryIP string, exitPort int) []string {
	rules := make([]string, 0)
	seen := map[string]struct{}{}
	add := func(r string) {
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		rules = append(rules, r)
	}

	tcpPorts := make([]int, 0, len(reqTCP))
	for p := range reqTCP {
		tcpPorts = append(tcpPorts, p)
	}
	sort.Ints(tcpPorts)
	for _, p := range tcpPorts {
		add(fmt.Sprintf("%d/tcp", p))
	}

	udpPorts := make([]int, 0, len(reqUDP))
	for p := range reqUDP {
		udpPorts = append(udpPorts, p)
	}
	sort.Ints(udpPorts)
	for _, p := range udpPorts {
		if target == "server2" && restrictExitToS1 && p == exitPort && isIPv4(entryIP) {
			add(fmt.Sprintf("%d/udp (только от %s)", p, net.ParseIP(entryIP).To4().String()))
		} else {
			add(fmt.Sprintf("%d/udp", p))
		}
	}

	for _, c := range custom {
		add(c)
	}
	return rules
}

func (a *App) inspectTarget(ctx context.Context, target string, env map[string]string, prefs securityPrefs) ServerSecurity {
	sec := ServerSecurity{
		Target:           target,
		RestrictExitToS1: prefs.RestrictExitToS1,
		Ports:            []PortExposure{},
		SSHPorts:         []int{},
		RecommendedRules: []string{},
		ExtraAllowed:     []string{},
	}
	if target == "server1" {
		sec.ExtraAllowed = append([]string{}, prefs.Server1Extra...)
	} else {
		sec.ExtraAllowed = append([]string{}, prefs.Server2Extra...)
	}

	raw, err := a.runTargetShell(ctx, target, inspectScript, env)
	if err != nil {
		sec.Error = strings.TrimSpace(raw)
		if sec.Error == "" {
			sec.Error = err.Error()
		}
		return sec
	}

	parsed := parseInspectOutput(raw)
	sec.Available = true
	sec.Host = parsed.Host
	sec.SSHPorts = parsed.SSHPorts
	sec.SSHRootLogin = parsed.SSHRootLogin
	sec.SSHPasswordAuth = parsed.SSHPasswordAuth
	sec.SSHHasKeys = parsed.SSHHasKeys
	sec.UFWInstalled = parsed.UFWInstalled
	sec.UFWActive = parsed.UFWActive
	sec.Fail2banActive = parsed.Fail2banActive
	sec.exitListenPort = parsed.ExitListenPort

	reqTCP, reqUDP := a.requiredPortsForTarget(target, env, parsed.SSHPorts, parsed.ExitListenPort)
	customTCP := map[int]string{}
	customUDP := map[int]string{}
	for _, rule := range sec.ExtraAllowed {
		m := portRuleRe.FindStringSubmatch(rule)
		if m == nil {
			continue
		}
		p, _ := strconv.Atoi(m[1])
		if m[2] == "tcp" {
			customTCP[p] = "Свой порт (разрешён)"
		} else {
			customUDP[p] = "Свой порт (разрешён)"
		}
	}

	sec.Ports = parseSSPorts(parsed.PortsRaw, reqTCP, reqUDP, customTCP, customUDP)
	for _, p := range sec.Ports {
		if p.Status == "extra" {
			sec.ExtraPortsCount++
		}
	}

	exitPort := parsed.ExitListenPort
	if exitPort <= 0 {
		exitPort, _ = strconv.Atoi(env["EXIT_PORT"])
	}
	entryIP := strings.TrimSpace(env["ENTRY_IP"])
	if entryIP == "" {
		entryIP = strings.TrimSpace(a.cfg.Host)
	}
	sec.RecommendedRules = buildRecommendedRules(reqTCP, reqUDP, sec.ExtraAllowed, target, prefs.RestrictExitToS1, entryIP, exitPort)
	return sec
}

// buildHardeningScript constructs a safe, strictly validated bash script for UFW / Fail2ban / SSH hardening.
func buildHardeningScript(doUFW, doFail2ban, doSSHKeyOnly bool, currentRootLogin string, sshPorts, tcpPorts, udpPorts []int, customRules []string, exitPort int, restrictExitToS1 bool, entryIP string) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString("export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}\"\n")

	if doSSHKeyOnly {
		rootDirective := "PermitRootLogin prohibit-password"
		if strings.EqualFold(strings.TrimSpace(currentRootLogin), "no") {
			rootDirective = "PermitRootLogin no"
		}
		b.WriteString(`
if [ -s /root/.ssh/authorized_keys ] && grep -qE '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys 2>/dev/null; then
  mkdir -p /etc/ssh/sshd_config.d
  cat >/etc/ssh/sshd_config.d/00-hardening.conf <<'SSHEOF'
` + rootDirective + `
PasswordAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
SSHEOF
  if sshd -t; then
    if systemctl is-active -q ssh 2>/dev/null; then
      systemctl reload ssh
    elif systemctl is-active -q sshd 2>/dev/null; then
      systemctl reload sshd
    fi
    echo "ACTION:SSH_KEY_ONLY_OK"
  else
    rm -f /etc/ssh/sshd_config.d/00-hardening.conf
    echo "SSH config validation failed" >&2
    exit 1
  fi
else
  echo "ACTION:SSH_KEY_ONLY_SKIPPED_NO_KEYS"
fi
`)
	}

	if doFail2ban {
		f2bPorts := formatPortCSV(sshPorts)
		b.WriteString(`
if ! command -v fail2ban-client >/dev/null 2>&1 || ! python3 -c "import systemd.journal" >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban python3-systemd
fi
mkdir -p /etc/fail2ban/jail.d
cat >/etc/fail2ban/jail.d/sshd.local <<'F2BEOF'
[sshd]
enabled = true
port = ` + f2bPorts + `
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 7d
F2BEOF
systemctl enable --now fail2ban
systemctl restart fail2ban
echo "ACTION:FAIL2BAN_OK"
`)
	}

	if doUFW {
		b.WriteString(`
if ! command -v ufw >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw
fi
if [ -f /etc/default/ufw ]; then
  sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw
fi
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw default allow routed >/dev/null
`)
		sort.Ints(tcpPorts)
		for _, p := range tcpPorts {
			if p >= 1 && p <= 65535 {
				fmt.Fprintf(&b, "ufw allow %d/tcp >/dev/null\n", p)
			}
		}
		sort.Ints(udpPorts)
		validEntryIPv4 := isIPv4(entryIP)
		canonEntryIP := ""
		if validEntryIPv4 {
			canonEntryIP = net.ParseIP(entryIP).To4().String()
		}
		for _, p := range udpPorts {
			if p < 1 || p > 65535 {
				continue
			}
			if exitPort > 0 && restrictExitToS1 && p == exitPort && validEntryIPv4 {
				fmt.Fprintf(&b, "ufw allow from %s to any port %d proto udp >/dev/null\n", canonEntryIP, p)
			} else {
				fmt.Fprintf(&b, "ufw allow %d/udp >/dev/null\n", p)
			}
		}
		for _, rule := range customRules {
			if portRuleRe.MatchString(rule) {
				fmt.Fprintf(&b, "ufw allow %s >/dev/null\n", rule)
			}
		}
		// Allow traffic arriving over inter-server WireGuard tunnels (wg*), e.g. haproxy -> wg1 backends,
		// without opening awgclients to host services.
		b.WriteString(`
for wgif in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^wg[0-9]+' || true); do
  ufw allow in on "$wgif" >/dev/null
done
`)
		b.WriteString("ufw --force enable >/dev/null\n")

		// Server 2 awgexit.conf installs an unconditional iptables INPUT #1 ACCEPT rule for exitPort/udp.
		// Keep live iptables INPUT and awgexit.conf PostUp/PostDown strictly synchronized so awg-quick down never fails.
		if exitPort > 0 && exitPort <= 65535 {
			if restrictExitToS1 && validEntryIPv4 {
				fmt.Fprintf(&b, `
while iptables -w 10 -C INPUT -p udp --dport %d -j ACCEPT 2>/dev/null; do
  iptables -w 10 -D INPUT -p udp --dport %d -j ACCEPT 2>/dev/null || break
done
iptables -w 10 -S INPUT 2>/dev/null | awk '/-p udp .*--dport %d -j ACCEPT/ && /-s / {sub(/^-A /,""); print}' | while read -r rule; do
  iptables -w 10 -D $rule 2>/dev/null || true
done
if [ -f /etc/amnezia/amneziawg/awgexit.conf ]; then
  sed -i -E 's|(-[ID] INPUT( 1)? )(-s [^ ]+ )?(-p udp --dport %d -j ACCEPT)|\1-s %s \4|g' /etc/amnezia/amneziawg/awgexit.conf
  iptables -w 10 -C INPUT -s %s -p udp --dport %d -j ACCEPT 2>/dev/null || iptables -w 10 -I INPUT 1 -s %s -p udp --dport %d -j ACCEPT
fi
`, exitPort, exitPort, exitPort, exitPort, canonEntryIP, canonEntryIP, exitPort, canonEntryIP, exitPort)
			} else {
				fmt.Fprintf(&b, `
iptables -w 10 -S INPUT 2>/dev/null | awk '/-p udp .*--dport %d -j ACCEPT/ && /-s / {sub(/^-A /,""); print}' | while read -r rule; do
  iptables -w 10 -D $rule 2>/dev/null || true
done
if [ -f /etc/amnezia/amneziawg/awgexit.conf ]; then
  sed -i -E 's|(-[ID] INPUT( 1)? )-s [^ ]+ (-p udp --dport %d -j ACCEPT)|\1\3|g' /etc/amnezia/amneziawg/awgexit.conf
  iptables -w 10 -C INPUT -p udp --dport %d -j ACCEPT 2>/dev/null || iptables -w 10 -I INPUT 1 -p udp --dport %d -j ACCEPT
fi
`, exitPort, exitPort, exitPort, exitPort)
			}
		}
		b.WriteString("echo \"ACTION:UFW_OK\"\n")
	}

	return b.String()
}

func isIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

func formatPortCSV(ports []int) string {
	seen := map[int]bool{}
	clean := make([]int, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return "22"
	}
	sort.Ints(clean)
	parts := make([]string, len(clean))
	for i, p := range clean {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

func parseApplyActions(out string) []string {
	var actions []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch line {
		case "ACTION:SSH_KEY_ONLY_OK":
			actions = append(actions, "SSH: вход по паролю отключён (только ключи)")
		case "ACTION:SSH_KEY_ONLY_SKIPPED_NO_KEYS":
			actions = append(actions, "SSH: пропущено — нет SSH-ключей в /root/.ssh/authorized_keys")
		case "ACTION:FAIL2BAN_OK":
			actions = append(actions, "Fail2ban: включён для SSH")
		case "ACTION:UFW_OK":
			actions = append(actions, "UFW: лишние порты закрыты")
		}
	}
	return actions
}

func (a *App) inspectBoth(ctx context.Context) SecurityReport {
	env := a.readCascadeEnv()
	prefs := a.loadSecurityPrefs()
	var rep SecurityReport
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		rep.Server1 = a.inspectTarget(ctx, "server1", env, prefs)
	}()
	go func() {
		defer wg.Done()
		rep.Server2 = a.inspectTarget(ctx, "server2", env, prefs)
	}()
	wg.Wait()
	return rep
}

func (a *App) securityGet(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeJSON(w, a.inspectBoth(ctx))
}

func (a *App) securityApply(w http.ResponseWriter, r *http.Request) {
	var req securityApplyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "неверный запрос")
		return
	}
	if !req.UFW && !req.Fail2ban && !req.SSHKeyOnly {
		writeErr(w, http.StatusBadRequest, "выбери хотя бы одно действие")
		return
	}

	wantTargets := make([]string, 0, 2)
	seenTarget := map[string]bool{}
	for _, t := range req.Targets {
		if (t == "server1" || t == "server2") && !seenTarget[t] {
			seenTarget[t] = true
			wantTargets = append(wantTargets, t)
		}
	}
	if len(wantTargets) == 0 {
		writeErr(w, http.StatusBadRequest, "выбери сервер (Сервер 1, Сервер 2 или оба)")
		return
	}

	a.secMu.Lock()
	defer a.secMu.Unlock()

	prefs := a.loadSecurityPrefs()
	candidatePrefs := securityPrefs{
		Server1Extra:     append([]string{}, prefs.Server1Extra...),
		Server2Extra:     append([]string{}, prefs.Server2Extra...),
		RestrictExitToS1: prefs.RestrictExitToS1,
	}
	hasS1ExtraUpdate := false
	hasS2ExtraUpdate := false
	hasRestrictUpdate := false
	if req.UFW {
		if req.ExtraPorts != nil {
			if seenTarget["server1"] {
				if raw, ok := req.ExtraPorts["server1"]; ok {
					norm, err := normalizePortRules(raw)
					if err != nil {
						writeErr(w, http.StatusBadRequest, "Сервер 1: "+err.Error())
						return
					}
					candidatePrefs.Server1Extra = norm
					hasS1ExtraUpdate = true
				}
			}
			if seenTarget["server2"] {
				if raw, ok := req.ExtraPorts["server2"]; ok {
					norm, err := normalizePortRules(raw)
					if err != nil {
						writeErr(w, http.StatusBadRequest, "Сервер 2: "+err.Error())
						return
					}
					candidatePrefs.Server2Extra = norm
					hasS2ExtraUpdate = true
				}
			}
		}
		if seenTarget["server2"] && req.RestrictExitToS1 != nil {
			candidatePrefs.RestrictExitToS1 = *req.RestrictExitToS1
			hasRestrictUpdate = true
		}
	}

	applyCtx, applyCancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer applyCancel()

	env := a.readCascadeEnv()
	entryIP := strings.TrimSpace(env["ENTRY_IP"])
	if entryIP == "" {
		entryIP = strings.TrimSpace(a.cfg.Host)
	}

	results := make([]securityApplyTargetResult, len(wantTargets))
	var wg sync.WaitGroup
	for i, target := range wantTargets {
		wg.Add(1)
		go func(idx int, tgt string) {
			defer wg.Done()
			res := securityApplyTargetResult{Target: tgt}
			cur := a.inspectTarget(applyCtx, tgt, env, candidatePrefs)
			if !cur.Available {
				res.Error = "не удалось подключиться: " + cur.Error
				results[idx] = res
				return
			}
			exitPort := cur.exitListenPort
			if tgt == "server2" && exitPort <= 0 {
				exitPort, _ = strconv.Atoi(env["EXIT_PORT"])
			}

			reqTCP, reqUDP := a.requiredPortsForTarget(tgt, env, cur.SSHPorts, exitPort)
			tcpList := make([]int, 0, len(reqTCP))
			for p := range reqTCP {
				tcpList = append(tcpList, p)
			}
			udpList := make([]int, 0, len(reqUDP))
			for p := range reqUDP {
				udpList = append(udpList, p)
			}

			var custom []string
			scriptExitPort := 0
			restrictExit := false
			sshPorts := append([]int{}, cur.SSHPorts...)
			if tgt == "server1" {
				custom = candidatePrefs.Server1Extra
			} else {
				custom = candidatePrefs.Server2Extra
				scriptExitPort = exitPort
				restrictExit = candidatePrefs.RestrictExitToS1
				if p, err := strconv.Atoi(strings.TrimSpace(env["EXIT_SSH_PORT"])); err == nil && p >= 1 && p <= 65535 {
					sshPorts = append(sshPorts, p)
				}
			}

			script := buildHardeningScript(req.UFW, req.Fail2ban, req.SSHKeyOnly, cur.SSHRootLogin, sshPorts, tcpList, udpList, custom, scriptExitPort, restrictExit, entryIP)
			out, err := a.runTargetShell(applyCtx, tgt, script, env)
			res.Actions = parseApplyActions(out)
			if err != nil {
				msg := strings.TrimSpace(out)
				if msg == "" {
					msg = err.Error()
				}
				if len(msg) > 400 {
					msg = msg[len(msg)-400:]
				}
				res.Error = msg
				results[idx] = res
				return
			}
			res.OK = true
			results[idx] = res
		}(i, target)
	}
	wg.Wait()

	allOK := true
	prefsChanged := false
	for _, r := range results {
		if !r.OK {
			allOK = false
			continue
		}
		if req.UFW {
			if r.Target == "server1" && hasS1ExtraUpdate {
				prefs.Server1Extra = candidatePrefs.Server1Extra
				prefsChanged = true
			}
			if r.Target == "server2" {
				if hasS2ExtraUpdate {
					prefs.Server2Extra = candidatePrefs.Server2Extra
					prefsChanged = true
				}
				if hasRestrictUpdate {
					prefs.RestrictExitToS1 = candidatePrefs.RestrictExitToS1
					prefsChanged = true
				}
			}
		}
	}
	if prefsChanged {
		if err := a.saveSecurityPrefs(prefs); err != nil {
			allOK = false
		}
	}

	scanCtx, scanCancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer scanCancel()
	rep := a.inspectBoth(scanCtx)
	writeJSON(w, securityApplyResponse{
		OK:      allOK,
		Results: results,
		Report:  rep,
	})
}
