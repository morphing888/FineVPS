package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Выходные серверы (серверы 2). Программа awg-cascade хранит каждый в exits/N.env и exits/N.label,
// а номер активного и основного сервера и автопереключение в cascade.env.

const (
	maxExits   = 20
	labelMax   = 40
	agentPort  = 8711
	exitJobT   = 40 * time.Minute
	eventsKeep = 10
)

// exitRec: запись о сервере на диске.
type exitRec struct {
	ID      int
	Label   string
	IP      string
	SSHPort int
	Port    int
}

func exitIface(id int) string {
	if id == 1 {
		return "awguplink"
	}
	return fmt.Sprintf("awgup%d", id)
}

func exitAgent(id int) string { return fmt.Sprintf("10.87.%d.1:%d", id+1, agentPort) }

// readKV читает файл вида КЛЮЧ=значение, который пишет printf %q для простых значений.
func readKV(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `'"`)
		out[k] = v
	}
	return out
}

// exitsState: список серверов и выбор из cascade.env.
type exitsState struct {
	Items   []exitRec
	Active  int
	Primary int
	Auto    bool
}

func readExits(state string) exitsState {
	var s exitsState
	dir := filepath.Join(state, "exits")
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".env") {
			continue
		}
		id, err := strconv.Atoi(strings.TrimSuffix(name, ".env"))
		if err != nil || id < 1 || id > maxExits {
			continue
		}
		kv := readKV(filepath.Join(dir, name))
		r := exitRec{ID: id, IP: kv["EXIT_IP"]}
		r.SSHPort, _ = strconv.Atoi(kv["EXIT_SSH_PORT"])
		r.Port, _ = strconv.Atoi(kv["EXIT_PORT"])
		if b, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%d.label", id))); err == nil {
			r.Label = strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
		}
		if r.Label == "" {
			r.Label = r.IP
		}
		s.Items = append(s.Items, r)
	}
	sort.Slice(s.Items, func(i, j int) bool { return s.Items[i].ID < s.Items[j].ID })
	env := readKV(filepath.Join(state, "cascade.env"))
	s.Active, _ = strconv.Atoi(env["ACTIVE_EXIT"])
	s.Primary, _ = strconv.Atoi(env["PRIMARY_EXIT"])
	s.Auto = env["AUTO_FAILOVER"] == "1"
	if len(s.Items) > 0 && !s.has(s.Active) {
		s.Active = s.Items[0].ID
	}
	if !s.has(s.Primary) {
		s.Primary = s.Active
	}
	return s
}

func (s exitsState) has(id int) bool {
	for _, r := range s.Items {
		if r.ID == id {
			return true
		}
	}
	return false
}

// activeIface: туннель активного сервера. До подключения первого сервера: из параметров запуска.
func (c *Collector) activeIface() string {
	if s := readExits(c.cfg.State); s.Active > 0 {
		return exitIface(s.Active)
	}
	return c.cfg.UplinkIf
}

// handshakeAge: секунд с последнего рукопожатия в туннеле, -1 если его не было.
func handshakeAge(awg, iface string, now time.Time) int64 {
	out, err := exec.Command(awg, "show", iface, "latest-handshakes").Output()
	if err != nil {
		return -1
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return -1
	}
	t, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || t <= 0 {
		return -1
	}
	return now.Unix() - t
}

// exitLive: последние сведения агента статистики одного сервера.
type exitLive struct {
	Host   *Host
	Prev   *Counter
	PrevAt time.Time
	RxBps  float64
	TxBps  float64
	SeenAt int64
}

// pollExits опрашивает агентов всех серверов одновременно.
func (c *Collector) pollExits(s exitsState, t time.Time) map[int]*Host {
	res := map[int]*Host{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range s.Items {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			h := c.readAgentAt(exitAgent(id))
			mu.Lock()
			res[id] = h
			mu.Unlock()
		}(r.ID)
	}
	wg.Wait()
	return res
}

// noteExits запоминает сведения агентов и считает скорость каждого сервера.
func (c *Collector) noteExits(hosts map[int]*Host, t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exits == nil {
		c.exits = map[int]*exitLive{}
	}
	for id := range c.exits {
		if _, ok := hosts[id]; !ok {
			delete(c.exits, id)
		}
	}
	for id, h := range hosts {
		l := c.exits[id]
		if l == nil {
			l = &exitLive{}
			c.exits[id] = l
		}
		if h == nil {
			l.Host, l.Prev, l.RxBps, l.TxBps = nil, nil, 0, 0
			continue
		}
		if l.Prev != nil {
			if sec := t.Sub(l.PrevAt).Seconds(); sec > 0 {
				rx, tx := deltaC(h.Wan, l.Prev)
				l.RxBps, l.TxBps = float64(rx)*8/sec, float64(tx)*8/sec
			}
		}
		w := h.Wan
		l.Host, l.Prev, l.PrevAt, l.SeenAt = h, &w, t, t.Unix()
	}
}

// ExitInfo: сервер для страницы «Серверы».
type ExitInfo struct {
	ID           int     `json:"id"`
	Label        string  `json:"label"`
	IP           string  `json:"ip"`
	SSHPort      int     `json:"sshPort"`
	Port         int     `json:"port"`
	Iface        string  `json:"iface"`
	Active       bool    `json:"active"`
	Primary      bool    `json:"primary"`
	HandshakeAge int64   `json:"handshakeAge"`
	OK           bool    `json:"ok"`
	Host         *Host   `json:"host"`
	RxBps        float64 `json:"rxBps"`
	TxBps        float64 `json:"txBps"`
}

func (c *Collector) Exits(now time.Time) ([]ExitInfo, exitsState) {
	s := readExits(c.cfg.State)
	out := make([]ExitInfo, 0, len(s.Items))
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, r := range s.Items {
		e := ExitInfo{ID: r.ID, Label: r.Label, IP: r.IP, SSHPort: r.SSHPort, Port: r.Port,
			Iface: exitIface(r.ID), Active: r.ID == s.Active, Primary: r.ID == s.Primary}
		e.HandshakeAge = handshakeAge(c.cfg.AWG, e.Iface, now)
		e.OK = e.HandshakeAge >= 0 && e.HandshakeAge < 200
		if l := c.exits[r.ID]; l != nil && l.Host != nil {
			e.Host, e.RxBps, e.TxBps = l.Host, l.RxBps, l.TxBps
		}
		out = append(out, e)
	}
	return out, s
}

// exitEvent: запись журнала переключений.
type exitEvent struct {
	T    int64  `json:"t"`
	Text string `json:"text"`
}

func readEvents(state string, keep int) []exitEvent {
	b, err := os.ReadFile(filepath.Join(state, "exits", "events.log"))
	if err != nil {
		return []exitEvent{}
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	out := []exitEvent{}
	for i := len(lines) - 1; i >= 0 && len(out) < keep; i-- {
		ts, text, ok := strings.Cut(lines[i], "|")
		t, err := strconv.ParseInt(ts, 10, 64)
		if !ok || err != nil {
			continue
		}
		out = append(out, exitEvent{t, text})
	}
	return out
}

// ---------- запросы панели ----------

func (a *App) exitAddLog() string { return filepath.Join(a.cfg.State, "panel", "exit-add.log") }

func (a *App) exitsGet(w http.ResponseWriter, r *http.Request) {
	items, s := a.col.Exits(time.Now())
	a.exitJob.mu.Lock()
	running, failed := a.exitJob.running, a.exitJob.failed
	a.exitJob.mu.Unlock()
	job := map[string]any{"running": running, "failed": failed}
	if running || failed {
		lines := tailLog(a.exitAddLog())
		step, msg := 0, ""
		for _, l := range lines {
			if m := stepRe.FindStringSubmatch(l); m != nil {
				step, _ = strconv.Atoi(m[1])
			}
			if strings.HasPrefix(l, "ОШИБКА: ") {
				msg = strings.TrimPrefix(l, "ОШИБКА: ")
			}
		}
		if len(lines) > logLines {
			lines = lines[len(lines)-logLines:]
		}
		if failed && msg == "" {
			msg = "Сервер не добавлен. Подробности ниже"
		}
		job["step"], job["error"], job["log"] = step, msg, lines
	}
	writeJSON(w, map[string]any{
		"items": items, "active": s.Active, "primary": s.Primary, "auto": s.Auto,
		"max": maxExits, "events": readEvents(a.cfg.State, eventsKeep), "job": job,
	})
}

func cleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	for utf8.RuneCountInString(s) > labelMax {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return strings.TrimSpace(s)
}

func (a *App) exitAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Password string `json:"password"`
		Label    string `json:"label"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErr(w, http.StatusBadRequest, "пустой запрос")
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	ip := net.ParseIP(req.IP)
	if ip == nil || ip.To4() == nil || strings.Contains(req.IP, ":") {
		writeErr(w, http.StatusBadRequest, "Укажи IPv4-адрес сервера, например 203.0.113.10")
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeErr(w, http.StatusBadRequest, "Порт SSH: число от 1 до 65535")
		return
	}
	if req.Password == "" || len(req.Password) > 512 || strings.ContainsAny(req.Password, "\r\n\x00") {
		writeErr(w, http.StatusBadRequest, "Укажи пароль root этого сервера")
		return
	}
	label := cleanLabel(req.Label)
	s := readExits(a.cfg.State)
	if len(s.Items) == 0 {
		writeErr(w, http.StatusConflict, "Сначала подключи первый сервер 2")
		return
	}
	if len(s.Items) >= maxExits {
		writeErr(w, http.StatusConflict, fmt.Sprintf("В списке уже %d серверов", maxExits))
		return
	}
	for _, e := range s.Items {
		if e.IP == req.IP {
			writeErr(w, http.StatusConflict, "Этот сервер уже в списке")
			return
		}
	}
	a.exitJob.mu.Lock()
	defer a.exitJob.mu.Unlock()
	if a.exitJob.running {
		writeErr(w, http.StatusConflict, "Другой сервер ещё добавляется")
		return
	}
	f, err := os.OpenFile(a.exitAddLog(), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Не удалось начать добавление")
		return
	}
	// Добавление не зависит от запроса: браузер можно закрыть. Пароль идёт только через stdin.
	ctx, cancel := context.WithTimeout(context.Background(), exitJobT)
	args := []string{"exit", "add", req.IP, "--ssh-port", strconv.Itoa(req.Port), "--password-stdin"}
	if label != "" {
		args = append(args, "--name", label)
	}
	cmd := exec.CommandContext(ctx, a.cfg.CLI, args...)
	cmd.Stdin = strings.NewReader(req.Password + "\n")
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		cancel()
		f.Close()
		writeErr(w, http.StatusInternalServerError, "Не удалось начать добавление")
		return
	}
	a.exitJob.running, a.exitJob.failed = true, false
	go func() {
		err := cmd.Wait()
		cancel()
		f.Close()
		a.exitJob.mu.Lock()
		a.exitJob.running, a.exitJob.failed = false, err != nil
		a.exitJob.mu.Unlock()
	}()
	writeJSON(w, map[string]bool{"ok": true})
}

// exitID: номер сервера из адреса запроса, только из списка.
func (a *App) exitID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || !readExits(a.cfg.State).has(id) {
		writeErr(w, http.StatusNotFound, "Такого сервера нет в списке")
		return "", false
	}
	return strconv.Itoa(id), true
}

func (a *App) exitCLI(w http.ResponseWriter, r *http.Request, args ...string) {
	out, err := a.runCLI(r.Context(), args...)
	if err != nil {
		writeErr(w, http.StatusConflict, lastLine(out))
		return
	}
	a.syncUplink()
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) exitUse(w http.ResponseWriter, r *http.Request) {
	if id, ok := a.exitID(w, r); ok {
		a.exitCLI(w, r, "exit", "use", id)
	}
}

func (a *App) exitReconnect(w http.ResponseWriter, r *http.Request) {
	if id, ok := a.exitID(w, r); ok {
		a.exitCLI(w, r, "reconnect", id)
	}
}

func (a *App) exitDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := a.exitID(w, r)
	if !ok {
		return
	}
	a.exitJob.mu.Lock()
	busy := a.exitJob.running
	a.exitJob.mu.Unlock()
	if busy {
		writeErr(w, http.StatusConflict, "Дождись, пока добавится новый сервер")
		return
	}
	a.exitCLI(w, r, "exit", "del", id)
}

func (a *App) exitRename(w http.ResponseWriter, r *http.Request) {
	id, ok := a.exitID(w, r)
	if !ok {
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErr(w, http.StatusBadRequest, "пустой запрос")
		return
	}
	label := cleanLabel(req.Label)
	if label == "" {
		writeErr(w, http.StatusBadRequest, "Укажи название, до 40 символов")
		return
	}
	a.exitCLI(w, r, "exit", "rename", id, label)
}

func (a *App) exitAuto(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On bool `json:"on"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErr(w, http.StatusBadRequest, "пустой запрос")
		return
	}
	v := "off"
	if req.On {
		v = "on"
	}
	a.exitCLI(w, r, "exit", "auto", v)
}

// syncUplink: Telegram proxy через каскад выходит в туннель активного сервера.
// После переключения, ручного или автоматического, прокси переподключается к новому.
func (a *App) syncUplink() {
	cur := a.col.activeIface()
	a.mu.Lock()
	changed := a.uplinkIf != "" && a.uplinkIf != cur
	a.uplinkIf = cur
	tg := a.tg
	a.mu.Unlock()
	if changed && tg != nil {
		_ = tg.ReloadUsers()
	}
}

func (a *App) watchUplink(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	a.syncUplink()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.syncUplink()
		}
	}
}
