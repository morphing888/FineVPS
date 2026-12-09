package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeExit: запись о сервере в том виде, в каком её пишет awg-cascade.
func writeExit(t *testing.T, state string, id int, ip, label string) {
	dir := filepath.Join(state, "exits")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := fmt.Sprintf("EXIT_IP=%s\nEXIT_SSH_PORT=22\nEXIT_PORT=%d\n", ip, 30000+id)
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.env", id)), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	if label != "" {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.label", id)), []byte(label+"\n"), 0o600)
	}
}

func writeCascadeEnv(t *testing.T, state, extra string) {
	env := "EXIT_IP=198.51.100.1\nEXIT_SSH_PORT=22\nEXIT_PORT=30001\nENTRY_IP=203.0.113.1\n" + extra
	if err := os.WriteFile(filepath.Join(state, "cascade.env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadExits(t *testing.T) {
	dir := t.TempDir()
	if s := readExits(dir); len(s.Items) != 0 || s.Active != 0 {
		t.Fatalf("пустой список: %+v", s)
	}
	writeExit(t, dir, 3, "198.51.100.3", "Финляндия, Хельсинки")
	writeExit(t, dir, 1, "198.51.100.1", "")
	_ = os.WriteFile(filepath.Join(dir, "exits", "x.env"), []byte("EXIT_IP=1.1.1.1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "exits", "99.env"), []byte("EXIT_IP=1.1.1.1\n"), 0o600)
	writeCascadeEnv(t, dir, "ACTIVE_EXIT=3\nPRIMARY_EXIT=1\nAUTO_FAILOVER=1\n")
	s := readExits(dir)
	if len(s.Items) != 2 || s.Items[0].ID != 1 || s.Items[1].ID != 3 {
		t.Fatalf("список: %+v", s.Items)
	}
	if s.Items[0].Label != "198.51.100.1" || s.Items[1].Label != "Финляндия, Хельсинки" || s.Items[1].Port != 30003 {
		t.Fatalf("сведения: %+v", s.Items)
	}
	if s.Active != 3 || s.Primary != 1 || !s.Auto {
		t.Fatalf("выбор: %+v", s)
	}
	// Активный сервер удалён вручную: панель берёт первый из списка.
	writeCascadeEnv(t, dir, "ACTIVE_EXIT=7\nPRIMARY_EXIT=7\n")
	if s := readExits(dir); s.Active != 1 || s.Primary != 1 || s.Auto {
		t.Fatalf("без активного: %+v", s)
	}
	if exitIface(1) != "awguplink" || exitIface(4) != "awgup4" || exitAgent(1) != "10.87.2.1:8711" || exitAgent(4) != "10.87.5.1:8711" {
		t.Fatal("имена туннелей и адреса агентов")
	}
}

func TestCleanLabel(t *testing.T) {
	cases := map[string]string{
		"  Германия ":          "Германия",
		"a\nb\tc":              "a b c",
		strings.Repeat("я", 50): strings.Repeat("я", 40),
		"\x00\x1b[31m":         "[31m",
	}
	for in, want := range cases {
		if got := cleanLabel(in); got != want {
			t.Fatalf("%q: %q, нужно %q", in, got, want)
		}
	}
}

func TestReadEvents(t *testing.T) {
	dir := t.TempDir()
	if e := readEvents(dir, 5); len(e) != 0 {
		t.Fatal(e)
	}
	_ = os.MkdirAll(filepath.Join(dir, "exits"), 0o700)
	log := "100|Добавлен сервер «A»\nмусор\n200|Сервер «A» не отвечает: трафик переключён на «B»\n300|Основной сервер «A» снова отвечает\n"
	_ = os.WriteFile(filepath.Join(dir, "exits", "events.log"), []byte(log), 0o600)
	e := readEvents(dir, 2)
	if len(e) != 2 || e[0].T != 300 || e[1].T != 200 || !strings.Contains(e[1].Text, "переключён") {
		t.Fatalf("%+v", e)
	}
}

func TestNoteExitsSpeed(t *testing.T) {
	c := newCol(t)
	t0 := time.Unix(1000, 0)
	c.noteExits(map[int]*Host{1: {Wan: Counter{1000, 2000}}, 2: nil}, t0)
	c.noteExits(map[int]*Host{1: {Wan: Counter{2000, 4000}}, 2: nil}, t0.Add(10*time.Second))
	if l := c.exits[1]; l.RxBps != 800 || l.TxBps != 1600 || l.SeenAt != 1010 {
		t.Fatalf("скорость: %+v", l)
	}
	if c.exits[2].Host != nil {
		t.Fatal("сервер без агента")
	}
	c.noteExits(map[int]*Host{2: nil}, t0.Add(20*time.Second))
	if _, ok := c.exits[1]; ok {
		t.Fatal("удалённый сервер остался")
	}
}

func TestExitsAPI(t *testing.T) {
	a, h := testApp(t)
	st := a.cfg.State
	cli := filepath.Join(t.TempDir(), "cli")
	seen := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/bash\n" +
		"if [[ $2 == add ]]; then read -r p; printf '%s' \"$p\" >" + seen + ".p; fi\n" +
		"printf '%s\\n' \"$*\" >>" + seen + "\n" +
		"case \"$1 $2\" in\n" +
		" 'exit add') echo '== Шаг 2 из 4. Настройка сервера =='; [[ $p == bad ]] && { echo 'ОШИБКА: не удалось подключиться'; exit 1; } ;;\n" +
		" 'exit del') echo 'ОШИБКА: это единственный сервер 2'; exit 1 ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(cli, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	a.cfg.CLI = cli
	ck := login(t, h)
	if c := do(h, "GET", "/secret/api/exits", "", nil, nil).Code; c != 401 {
		t.Fatalf("без входа: %d", c)
	}
	// Сервер 2 ещё не подключён: добавлять второй нельзя.
	if c := do(h, "POST", "/secret/api/exits", `{"ip":"198.51.100.2","port":22,"password":"x"}`, xhr, ck).Code; c != 409 {
		t.Fatalf("до первого сервера: %d", c)
	}
	writeExit(t, st, 1, "198.51.100.1", "Германия")
	writeExit(t, st, 2, "198.51.100.2", "")
	writeCascadeEnv(t, st, "ACTIVE_EXIT=2\nPRIMARY_EXIT=1\nAUTO_FAILOVER=0\n")
	var m struct {
		Items  []ExitInfo `json:"items"`
		Active int        `json:"active"`
		Auto   bool       `json:"auto"`
		Job    map[string]any
	}
	if err := json.Unmarshal(do(h, "GET", "/secret/api/exits", "", nil, ck).Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Items) != 2 || m.Active != 2 || !m.Items[1].Active || !m.Items[0].Primary || m.Items[0].Label != "Германия" || m.Job["running"] != false {
		t.Fatalf("список: %+v", m)
	}
	for _, body := range []string{
		`{"ip":"здесь","port":22,"password":"x"}`, `{"ip":"::1","port":22,"password":"x"}`,
		`{"ip":"198.51.100.9;id","port":22,"password":"x"}`, `{"ip":"198.51.100.9","port":0,"password":"x"}`,
		`{"ip":"198.51.100.9","port":22,"password":""}`, `{"ip":"198.51.100.9","port":22,"password":"a\nb"}`,
	} {
		if c := do(h, "POST", "/secret/api/exits", body, xhr, ck).Code; c != 400 {
			t.Fatalf("%s: %d", body, c)
		}
	}
	if c := do(h, "POST", "/secret/api/exits", `{"ip":"198.51.100.2","port":22,"password":"x"}`, xhr, ck).Code; c != 409 {
		t.Fatalf("повтор: %d", c)
	}
	wait := func() map[string]any {
		for i := 0; i < 100; i++ {
			var s struct{ Job map[string]any }
			_ = json.Unmarshal(do(h, "GET", "/secret/api/exits", "", nil, ck).Body.Bytes(), &s)
			if s.Job["running"] == false {
				return s.Job
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("добавление не закончилось")
		return nil
	}
	if c := do(h, "POST", "/secret/api/exits", `{"ip":"198.51.100.3","port":22,"password":"bad"}`, xhr, ck).Code; c != 200 {
		t.Fatalf("запуск: %d", c)
	}
	if j := wait(); j["failed"] != true || j["error"] != "не удалось подключиться" || j["step"] != float64(2) {
		t.Fatal(j)
	}
	secret := "pass with 'quotes' $HOME"
	b, _ := json.Marshal(map[string]any{"ip": "198.51.100.3", "port": 2222, "password": secret, "label": " Финляндия\n"})
	if c := do(h, "POST", "/secret/api/exits", string(b), xhr, ck).Code; c != 200 {
		t.Fatalf("запуск: %d", c)
	}
	if j := wait(); j["failed"] != false {
		t.Fatal(j)
	}
	if got, _ := os.ReadFile(seen + ".p"); string(got) != secret {
		t.Fatalf("пароль исказился: %q", got)
	}
	if lg, _ := os.ReadFile(a.exitAddLog()); strings.Contains(string(lg), secret) {
		t.Fatal("пароль попал в журнал")
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/secret/api/exits/1/use", ``},
		{"POST", "/secret/api/exits/2/reconnect", ``},
		{"POST", "/secret/api/exits/1/rename", `{"label":"  Германия, Франкфурт  "}`},
		{"POST", "/secret/api/exits/auto", `{"on":true}`},
		{"POST", "/secret/api/exits/auto", `{"on":false}`},
	} {
		if code := do(h, c.method, c.path, c.body, xhr, ck).Code; code != 200 {
			t.Fatalf("%s %s: %d", c.method, c.path, code)
		}
	}
	for _, p := range []string{"/secret/api/exits/7/use", "/secret/api/exits/x/use", "/secret/api/exits/1;id/use"} {
		if c := do(h, "POST", p, ``, xhr, ck).Code; c != 404 {
			t.Fatalf("%s: %d", p, c)
		}
	}
	if c := do(h, "POST", "/secret/api/exits/1/rename", `{"label":"  "}`, xhr, ck).Code; c != 400 {
		t.Fatalf("пустое название: %d", c)
	}
	w := do(h, "DELETE", "/secret/api/exits/2", ``, xhr, ck)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "единственный сервер") {
		t.Fatalf("ошибка команды: %d %s", w.Code, w.Body.String())
	}
	args, _ := os.ReadFile(seen)
	want := "exit add 198.51.100.3 --ssh-port 22 --password-stdin\n" +
		"exit add 198.51.100.3 --ssh-port 2222 --password-stdin --name Финляндия\n" +
		"exit use 1\nreconnect 2\nexit rename 1 Германия, Франкфурт\nexit auto on\nexit auto off\nexit del 2\n"
	if string(args) != want {
		t.Fatalf("команды:\n%s", args)
	}
}

func TestUplinkStateUsesActiveExit(t *testing.T) {
	a, _ := testApp(t)
	writeExit(t, a.cfg.State, 1, "198.51.100.1", "Германия")
	writeExit(t, a.cfg.State, 2, "198.51.100.2", "Финляндия")
	writeCascadeEnv(t, a.cfg.State, "ACTIVE_EXIT=2\nPRIMARY_EXIT=1\n")
	a.cfg.AWG = "false"
	a.col.cfg.AWG = "false"
	s := a.uplinkState()
	if s["label"] != "Финляндия" || s["exits"] != 2 || s["primary"] != false || s["ok"] != false {
		t.Fatalf("%v", s)
	}
	if a.col.activeIface() != "awgup2" {
		t.Fatal(a.col.activeIface())
	}
}
