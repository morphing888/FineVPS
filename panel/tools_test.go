package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestToolsAPI(t *testing.T) {
	a, h := testApp(t)
	dir := t.TempDir()
	seen := filepath.Join(dir, "args")
	cli := filepath.Join(dir, "cli")
	script := "#!/bin/bash\nprintf '%s\\n' \"$*\" >>" + seen + "\n" +
		"case \"$1 $2\" in\n" +
		" 'tools json') echo '{\"checked\":5,\"job\":{\"state\":\"idle\",\"result\":\"\"},\"items\":[{\"id\":\"zapret2\",\"installed\":\"1.0.8\",\"latest\":\"1.0.9\",\"newer\":true}]}' ;;\n" +
		" 'tools check') [[ -f " + dir + "/offline ]] && { echo 'ОШИБКА: для проверки обновлений нужна панель'; exit 1; } ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(cli, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	a.cfg.CLI = cli
	_ = os.MkdirAll(filepath.Join(a.cfg.State, "tools"), 0o700)
	_ = os.WriteFile(a.toolsLog(), []byte("== zapret2: 1.0.8 → 1.0.9 ==\n\x1b[32m  OK\x1b[0m скачано\n"), 0o600)
	ck := login(t, h)
	if c := do(h, "GET", "/secret/api/tools", "", nil, nil).Code; c != 401 {
		t.Fatalf("без входа: %d", c)
	}
	var st struct {
		Items []map[string]any `json:"items"`
		Log   []string         `json:"log"`
	}
	if err := json.Unmarshal(do(h, "GET", "/secret/api/tools", "", nil, ck).Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Items) != 1 || st.Items[0]["newer"] != true || len(st.Log) != 2 || strings.Contains(st.Log[1], "\x1b") {
		t.Fatalf("%+v", st)
	}
	if c := do(h, "POST", "/secret/api/tools/check", ``, xhr, ck).Code; c != 200 {
		t.Fatalf("проверка: %d", c)
	}
	_ = os.WriteFile(filepath.Join(dir, "offline"), nil, 0o600)
	w := do(h, "POST", "/secret/api/tools/check", ``, xhr, ck)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "нужна панель") {
		t.Fatalf("ошибка проверки: %d %s", w.Code, w.Body.String())
	}
	for _, body := range []string{`{"tool":"zapret2"}`, `{"tool":"all"}`} {
		if c := do(h, "POST", "/secret/api/tools/update", body, xhr, ck).Code; c != 200 {
			t.Fatalf("%s: %d", body, c)
		}
	}
	for _, body := range []string{`{"tool":"bash"}`, `{"tool":"zapret2 --run"}`, `{}`, `x`} {
		if c := do(h, "POST", "/secret/api/tools/update", body, xhr, ck).Code; c != 400 {
			t.Fatalf("%s: %d", body, c)
		}
	}
	// Ежедневная проверка: первая вызывается по таймеру.
	ctx, cancel := context.WithCancel(context.Background())
	go a.watchTools(ctx, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	cancel()
	args, _ := os.ReadFile(seen)
	want := []string{"tools json", "tools check", "tools json", "tools check", "tools update zapret2 --start", "tools update all --start", "tools check"}
	got := strings.Split(strings.TrimSpace(string(args)), "\n")
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("команды: %q", got)
	}
}
