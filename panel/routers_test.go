package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha3"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKeen — имитация интерфейса управления Keenetic: вход, сведения и команды маршрутов.
type fakeKeen struct {
	mu      sync.Mutex
	login   string
	pass    string
	title   string
	main    string
	routes  []keenRoute
	groups  map[string][]string
	dns     []keenDNSRoute
	saves   int
	cmds    []string
	failCmd string

	ndw4      bool // вход по схеме x-ndw4-interactive, как KeeneticOS 5.2
	ndw4Only  bool // старая схема пароль не принимает
	ndw4Dead  bool // схему объявляет, но шаги не начинает
	ndw2Tries int
	n4cn      string
	n4nonce   string

	addr   string // адрес интерфейса каскада, по умолчанию 10.87.1.2
	logins int    // удачные входы: о каждом Keenetic присылает уведомление
	gen    int    // номер сессии; expire() её завершает
	pings  int
}

func (f *fakeKeen) expire() {
	f.mu.Lock()
	f.gen++
	f.mu.Unlock()
}

func newFakeKeen() *fakeKeen {
	return &fakeKeen{login: "panel", pass: "s3cret", title: "5.0.2", main: "Wireguard0", groups: map[string][]string{}}
}

func (f *fakeKeen) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	authed := false
	if c, err := r.Cookie("sess"); err == nil && c.Value == fmt.Sprintf("ok%d", f.gen) {
		authed = true
	}
	js := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	if r.URL.Path == "/auth" {
		if r.Method == http.MethodGet {
			if authed {
				return
			}
			if f.ndw4 {
				w.Header().Add("Www-Authenticate", "x-ndw4-interactive")
				w.Header().Add("Www-Authenticate", "x-ndw2-interactive")
			}
			w.Header().Set("X-NDM-Realm", "Keenetic Giga")
			w.Header().Set("X-NDM-Challenge", "QWERTY")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		data := func(v map[string]string, code int) {
			b, _ := json.Marshal(v)
			w.Header().Set("X-NDM-Data", base64.StdEncoding.EncodeToString(b))
			w.WriteHeader(code)
		}
		salt := []byte("0123456789abcdef")
		saltB64 := base64.StdEncoding.EncodeToString(salt)
		msg := func() string {
			return fmt.Sprintf("login1=%s,nonce1=%s;iter2=2,memcost2=64,nonce2=%s,salt2=%s;login3=%s,nonce3=%s",
				f.login, f.n4cn, f.n4nonce, saltB64, f.login, f.n4nonce)
		}
		// Сервер проверяет доказательство: clientKey = proof XOR HMAC(stored, msg), sha3(clientKey) == stored.
		check := func(proof, m string) bool {
			keys := ndw4Derive(f.pass, salt, 2, 64)
			p, err := base64.StdEncoding.DecodeString(proof)
			mac := hmacSHA3(keys.stored, m)
			if err != nil || len(p) != len(mac) {
				return false
			}
			ck := make([]byte, len(p))
			for i := range p {
				ck[i] = p[i] ^ mac[i]
			}
			sum := sha3.Sum512(ck)
			return hmac.Equal(sum[:], keys.stored)
		}
		switch {
		case req["password"] != "":
			f.ndw2Tries++
			if f.ndw4Only || req["login"] != f.login || req["password"] != keenHash(f.login, "Keenetic Giga", "QWERTY", f.pass) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		case f.ndw4 && f.ndw4Dead:
			w.WriteHeader(http.StatusUnauthorized)
			return
		case f.ndw4 && req["signature-proof"] != "":
			keys := ndw4Derive(f.pass, salt, 2, 64)
			sig := base64.StdEncoding.EncodeToString(hmacSHA3(keys.server, msg()))
			if req["nonce"] != f.n4nonce || !check(req["signature-proof"], msg()+";signature4="+sig) {
				data(map[string]string{"error": "denied"}, http.StatusUnauthorized)
				return
			}
		case f.ndw4 && req["proof"] != "":
			if req["nonce"] != f.n4nonce || !check(req["proof"], msg()) {
				data(map[string]string{"error": "denied"}, http.StatusUnauthorized)
				return
			}
			keys := ndw4Derive(f.pass, salt, 2, 64)
			data(map[string]string{"signature": base64.StdEncoding.EncodeToString(hmacSHA3(keys.server, msg()))}, http.StatusUnauthorized)
			return
		case f.ndw4 && req["nonce"] != "":
			f.n4cn, f.n4nonce = req["nonce"], req["nonce"]+"SRVnonce"
			b, _ := json.Marshal(map[string]any{"salt": saltB64, "nonce": f.n4nonce, "iter": 2, "memcost": "64"})
			w.Header().Set("X-NDM-Data", base64.StdEncoding.EncodeToString(b))
			w.WriteHeader(http.StatusUnauthorized)
			return
		default:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.logins++
		http.SetCookie(w, &http.Cookie{Name: "sess", Value: fmt.Sprintf("ok%d", f.gen), Path: "/"})
		return
	}
	if !authed {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/rci/show/version":
		f.pings++
		js(map[string]string{"model": "Keenetic Giga", "title": f.title, "release": f.title + ".C.0"})
	case r.Method == http.MethodGet && r.URL.Path == "/rci/show/interface":
		js(map[string]map[string]any{
			"Wireguard0":       {"type": "Wireguard", "description": "Каскад", "address": f.vpnAddr(), "connected": "yes", "global": true, "priority": 60000, "defaultgw": f.main == "Wireguard0"},
			"PPPoE0":           {"type": "PPPoE", "description": "Провайдер", "address": "100.64.1.5", "connected": "yes", "global": true, "priority": 50000, "defaultgw": f.main == "PPPoE0"},
			"GigabitEthernet1": {"type": "GigabitEthernet", "description": "Порт 0", "global": false},
			"Bridge0":          {"type": "Bridge", "description": "Домашняя сеть", "address": "192.168.1.1"},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/rci/show/ip/route":
		js([]map[string]string{{"destination": "192.168.1.0/24", "interface": "Bridge0"}, {"destination": "0.0.0.0/0", "interface": f.main}})
	case r.Method == http.MethodGet && r.URL.Path == "/rci/ip/route":
		if len(f.routes) == 1 {
			js(f.routes[0]) // одна запись приходит объектом, а не списком
			return
		}
		js(f.routes)
	case r.Method == http.MethodGet && r.URL.Path == "/rci/object-group/fqdn":
		out := map[string]keenFqdn{}
		for n, ds := range f.groups {
			var g keenFqdn
			for _, d := range ds {
				g.Include = append(g.Include, struct {
					Address string `json:"address"`
				}{d})
			}
			out[n] = g
		}
		js(out)
	case r.Method == http.MethodGet && r.URL.Path == "/rci/dns-proxy/route":
		js(f.dns)
	case r.Method == http.MethodPost && r.URL.Path == "/rci/":
		var body []map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		var res []any
		for _, c := range body {
			msg := f.apply(c["parse"])
			if msg != "" {
				res = append(res, map[string]any{"parse": map[string]any{"status": []map[string]string{{"status": "error", "code": "1", "message": msg}}}})
			} else {
				res = append(res, map[string]any{"parse": map[string]any{"status": []map[string]string{{"status": "message", "message": "ok"}}}})
			}
		}
		js(res)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeKeen) vpnAddr() string {
	if f.addr != "" {
		return f.addr
	}
	return "10.87.1.2"
}

func (f *fakeKeen) apply(c string) string {
	f.cmds = append(f.cmds, c)
	if f.failCmd != "" && strings.Contains(c, f.failCmd) {
		return "argument parse error"
	}
	p := strings.Fields(c)
	switch {
	case c == "system configuration save":
		f.saves++
	case len(p) == 6 && p[0] == "ip" && p[1] == "route" && p[5] == "auto":
		f.routes = append(f.routes, keenRoute{Network: p[2], Mask: p[3], Interface: p[4]})
	case len(p) == 6 && p[0] == "no" && p[1] == "ip" && p[2] == "route":
		out := f.routes[:0]
		found := false
		for _, r := range f.routes {
			if r.Network == p[3] && r.Mask == p[4] && r.Interface == p[5] {
				found = true
				continue
			}
			out = append(out, r)
		}
		f.routes = out
		if !found {
			return "no such route"
		}
	case len(p) == 3 && p[0] == "object-group":
		if _, ok := f.groups[p[2]]; !ok {
			f.groups[p[2]] = nil
		}
	case len(p) == 5 && p[0] == "object-group" && p[3] == "include":
		if _, ok := f.groups[p[2]]; !ok {
			return "no group"
		}
		f.groups[p[2]] = append(f.groups[p[2]], p[4])
	case len(p) == 6 && p[0] == "no" && p[1] == "object-group" && p[4] == "include":
		var out []string
		for _, d := range f.groups[p[3]] {
			if d != p[5] {
				out = append(out, d)
			}
		}
		f.groups[p[3]] = out
	case len(p) == 4 && p[0] == "no" && p[1] == "object-group":
		for _, d := range f.dns {
			if d.Group == p[3] {
				return "group is in use"
			}
		}
		delete(f.groups, p[3])
	case len(p) == 6 && p[0] == "dns-proxy" && p[5] == "auto":
		if _, ok := f.groups[p[3]]; !ok {
			return "no group"
		}
		f.dns = append(f.dns, keenDNSRoute{Group: p[3], Interface: p[4]})
	case len(p) == 6 && p[0] == "no" && p[1] == "dns-proxy":
		var out []keenDNSRoute
		for _, d := range f.dns {
			if !(d.Group == p[4] && d.Interface == p[5]) {
				out = append(out, d)
			}
		}
		f.dns = out
	default:
		return "unknown command"
	}
	return ""
}

func (f *fakeKeen) routeSet() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.routes {
		out = append(out, routeKey(r))
	}
	sort.Strings(out)
	return out
}

// fakeHost запускает имитацию и отдаёт адрес вида 127.0.0.1:порт. Адрес роутера в туннеле
// подменяется: интерфейс каскада в имитации имеет адрес 10.87.1.2.
func startFake(t *testing.T, f *fakeKeen) string {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func syncFake(t *testing.T, host string, r *Router, lists map[string]svcList, remove bool) error {
	t.Helper()
	// Интерфейс каскада ищется по адресу роутера в туннеле, а ходим на адрес имитации.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return syncRouterAt(ctx, r, []keenTarget{{base: "http://" + host}}, "10.87.1.2", lists, remove)
}

var testLists = map[string]svcList{
	"youtube":   {ID: "youtube", Domains: []string{"youtube.com", "www.youtube.com", "googlevideo.com"}},
	"instagram": {ID: "instagram", Domains: []string{"instagram.com", "cdninstagram.com"}, Nets: []string{"157.240.0.0/16"}},
}

func TestRouterSyncModes(t *testing.T) {
	f := newFakeKeen()
	f.routes = []keenRoute{{Host: "8.8.8.8", Interface: "PPPoE0"}} // маршрут, добавленный вручную
	host := startFake(t, f)
	r := &Router{Name: "Дом", Login: "panel", Password: "s3cret", Mode: "all",
		Direct: RList{Custom: []string{"gosuslugi.ru", "109.207.0.0/20", "https://www.edu.gosuslugi.ru/x"}}}
	if err := syncFake(t, host, r, testLists, false); err != nil {
		t.Fatal(err)
	}
	if !r.Status.OK || r.Status.VPN != "Wireguard0" || r.Status.ISP != "PPPoE0" || len(r.Status.Warn) != 0 {
		t.Fatalf("состояние: %+v", r.Status)
	}
	if got := f.routeSet(); strings.Join(got, " ") != "109.207.0.0/20|PPPoE0 8.8.8.8/32|PPPoE0" {
		t.Fatalf("маршруты: %v", got)
	}
	if g := f.groups["finevps-1"]; strings.Join(g, " ") != "gosuslugi.ru" {
		t.Fatalf("группа: %v (поддомен edu должен войти в gosuslugi.ru)", g)
	}
	if len(f.dns) != 1 || f.dns[0].Interface != "PPPoE0" || f.saves != 1 {
		t.Fatalf("маршрут по доменам: %+v, сохранений %d", f.dns, f.saves)
	}
	if strings.Join(r.Applied, " ") != "109.207.0.0/20|PPPoE0" {
		t.Fatalf("панель запомнила: %v", r.Applied)
	}

	// Повторная проверка ничего не меняет и не трогает память роутера.
	n := len(f.cmds)
	if err := syncFake(t, host, r, testLists, false); err != nil || len(f.cmds) != n || f.saves != 1 {
		t.Fatalf("повтор: %v, команд %d → %d", err, n, len(f.cmds))
	}

	// После сброса настроек роутера панель возвращает свои записи.
	f.mu.Lock()
	f.routes, f.groups, f.dns = []keenRoute{{Host: "8.8.8.8", Interface: "PPPoE0"}}, map[string][]string{}, nil
	f.mu.Unlock()
	if err := syncFake(t, host, r, testLists, false); err != nil || len(f.routeSet()) != 2 || len(f.groups["finevps-1"]) != 1 {
		t.Fatalf("восстановление: %v %v %v", err, f.routeSet(), f.groups)
	}

	// Режим «только выбранное»: старые записи убираются, группа уходит на каскад.
	r.Mode = "only"
	r.Via = RList{Services: []string{"youtube", "instagram"}}
	if err := syncFake(t, host, r, testLists, false); err != nil {
		t.Fatal(err)
	}
	if got := f.routeSet(); strings.Join(got, " ") != "157.240.0.0/16|Wireguard0 8.8.8.8/32|PPPoE0" {
		t.Fatalf("маршруты в режиме only: %v", got)
	}
	if g := f.groups["finevps-1"]; strings.Join(g, " ") != "cdninstagram.com googlevideo.com instagram.com youtube.com" {
		t.Fatalf("группа в режиме only: %v", g)
	}
	if len(f.dns) != 1 || f.dns[0].Interface != "Wireguard0" {
		t.Fatalf("маршрут по доменам в режиме only: %+v", f.dns)
	}
	if len(r.Status.Warn) != 1 || !strings.Contains(r.Status.Warn[0], "Приоритетах подключений") {
		t.Fatalf("нет подсказки про основное подключение: %v", r.Status.Warn)
	}

	// Сервис удалили из каталога: остальное настраивается, роутер предупреждает.
	r.Via = RList{Services: []string{"youtube", "netflix"}}
	if err := syncFake(t, host, r, testLists, false); err != nil || !r.Status.OK {
		t.Fatalf("без сервиса в каталоге: %v %+v", err, r.Status)
	}
	if !strings.Contains(strings.Join(r.Status.Warn, " | "), "Сервиса «netflix» больше нет в каталоге") ||
		strings.Join(f.groups["finevps-1"], " ") != "googlevideo.com youtube.com" {
		t.Fatalf("предупреждение: %v, группа %v", r.Status.Warn, f.groups)
	}

	// Удаление роутера из панели: свои записи убираются, ручной маршрут остаётся.
	if err := syncFake(t, host, r, nil, true); err != nil {
		t.Fatal(err)
	}
	if got := f.routeSet(); strings.Join(got, " ") != "8.8.8.8/32|PPPoE0" || len(f.groups) != 0 || len(f.dns) != 0 || len(r.Applied) != 0 {
		t.Fatalf("после удаления: %v %v %v %v", got, f.groups, f.dns, r.Applied)
	}
}

func TestRouterSyncErrors(t *testing.T) {
	f := newFakeKeen()
	host := startFake(t, f)
	r := &Router{Login: "panel", Password: "wrong", Mode: "all", Direct: RList{Custom: []string{"gosuslugi.ru"}}}
	if err := syncFake(t, host, r, nil, false); err == nil || !strings.Contains(r.Status.Error, "логин или пароль") || !r.Status.AuthFail {
		t.Fatalf("неверный пароль: %v / %+v", err, r.Status)
	}

	r.Password = "s3cret"
	f.title = "4.3.6"
	r.Direct.Custom = []string{"gosuslugi.ru", "109.207.9.33"}
	if err := syncFake(t, host, r, nil, false); err != nil {
		t.Fatal(err)
	}
	if len(f.groups) != 0 || strings.Join(f.routeSet(), " ") != "109.207.9.33/32|PPPoE0" || len(r.Status.Warn) != 1 || r.Status.Domains {
		t.Fatalf("старая прошивка: %v %v %v", f.groups, f.routeSet(), r.Status.Warn)
	}

	// Сбой посреди команд: уже добавленное остаётся за панелью и уберётся потом.
	f.title = "5.1"
	f.failCmd = "198.51.100.0"
	r.Direct.Custom = []string{"109.207.9.33", "203.0.113.0/24", "198.51.100.0/24"}
	if err := syncFake(t, host, r, nil, false); err == nil || !strings.Contains(r.Status.Error, "198.51.100.0") {
		t.Fatalf("сбой команды: %v / %q", err, r.Status.Error)
	}
	if strings.Join(r.Applied, " ") != "109.207.9.33/32|PPPoE0 198.51.100.0/24|PPPoE0 203.0.113.0/24|PPPoE0" || f.saves == 0 {
		t.Fatalf("после сбоя запомнено: %v", r.Applied)
	}
	f.failCmd = ""
	r.Direct.Custom = nil
	if err := syncFake(t, host, r, nil, false); err != nil || len(f.routeSet()) != 0 || len(r.Applied) != 0 {
		t.Fatalf("уборка после сбоя: %v %v %v", err, f.routeSet(), r.Applied)
	}

	// Адрес роутера не совпадает с адресом пользователя каскада.
	ctx := context.Background()
	if err := syncRouterAt(ctx, r, []keenTarget{{base: "http://" + host}}, "10.87.1.9", nil, false); err == nil || !strings.Contains(err.Error(), "10.87.1.9") {
		t.Fatalf("чужой адрес: %v", err)
	}
	// Роутер недоступен.
	if err := syncRouterAt(ctx, r, routerTargets("", "127.0.0.1:1"), "10.87.1.2", nil, false); err == nil || !strings.Contains(err.Error(), "не отвечает") {
		t.Fatalf("недоступен: %v", err)
	}
}

func TestRouterManyDomains(t *testing.T) {
	f := newFakeKeen()
	host := startFake(t, f)
	var doms []string
	for i := 0; i < 450; i++ {
		doms = append(doms, fmt.Sprintf("site%03d.example", i))
	}
	r := &Router{Login: "panel", Password: "s3cret", Mode: "only", Via: RList{Custom: doms}}
	if err := syncFake(t, host, r, nil, false); err != nil {
		t.Fatal(err)
	}
	if len(f.groups["finevps-1"]) != 300 || len(f.groups["finevps-2"]) != 150 || len(f.dns) != 2 || r.Status.GroupCount != 2 {
		t.Fatalf("группы: %d %d %d", len(f.groups["finevps-1"]), len(f.groups["finevps-2"]), len(f.dns))
	}
	r.Via.Custom = doms[:10]
	if err := syncFake(t, host, r, nil, false); err != nil || len(f.groups) != 1 || len(f.dns) != 1 || len(f.groups["finevps-1"]) != 10 {
		t.Fatalf("лишняя группа не убрана: %v %d %d", err, len(f.groups), len(f.dns))
	}
}

func TestCleanEntry(t *testing.T) {
	good := map[string]string{
		"gosuslugi.ru": "gosuslugi.ru",
		" HTTPS://WWW.Edu.Gosuslugi.ru/path?x=1 ": "edu.gosuslugi.ru",
		"*.example.org":    "example.org",
		"example.org:8443": "example.org",
		"109.207.9.33":     "109.207.9.33/32",
		"109.207.9.0/20":   "109.207.0.0/20",
		"http://1.2.3.4/x": "1.2.3.4/32",
		"example.org.":     "example.org",
	}
	for in, want := range good {
		if got, ok := cleanEntry(in); !ok || got != want {
			t.Fatalf("%q: %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "a b", "1.2.3.0/4", "300.1.1.1", "2001:db8::/32", "$(id)", "x;rm", "-rf", "example", "ex ample.org", "1.2.3.4/33"} {
		if got, ok := cleanEntry(bad); ok {
			t.Fatalf("%q принят как %q", bad, got)
		}
	}
}

func TestRciError(t *testing.T) {
	if m := rciError(json.RawMessage(`{"parse":{"status":[{"status":"message","message":"ok"}]}}`)); m != "" {
		t.Fatal(m)
	}
	if m := rciError(json.RawMessage(`{"parse":{"status":[{"status":"error","message":"argument parse error"}]}}`)); m != "argument parse error" {
		t.Fatal(m)
	}
	if keenMajor("5.0.2", "") != 5 || keenMajor("", "4.03.C.6.3-0") != 4 || keenMajor("", "") != 0 {
		t.Fatal("версия")
	}
	// Значение из открытых примеров входа в Keenetic: md5 от login:realm:pass, затем sha256 с вызовом.
	if h := keenHash("admin", "Keenetic", "abc", "1234"); len(h) != 64 {
		t.Fatal(h)
	}
}

func TestRoutersAPI(t *testing.T) {
	old := keenTimeout
	keenTimeout = 300 * time.Millisecond
	t.Cleanup(func() { keenTimeout = old })
	a, h := testApp(t)
	cli := filepath.Join(t.TempDir(), "cli")
	script := "#!/bin/bash\ncase \"$1 $2\" in\n" +
		" 'route json') echo '{\"services\":[{\"id\":\"instagram\",\"name\":\"Instagram\"},{\"id\":\"steam\",\"name\":\"Steam\",\"domains\":5,\"nets\":1,\"updated\":100}],\"rules\":[],\"dns\":true,\"ytRouterDomains\":42}' ;;\n" +
		" 'route export') echo '{\"services\":[]}' ;;\nesac\n"
	if err := os.WriteFile(cli, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	a.cfg.CLI = cli
	u := filepath.Join(a.cfg.State, "users")
	_ = os.MkdirAll(u, 0o700)
	_ = os.WriteFile(filepath.Join(u, "home.peer"), []byte("[Peer]\nPublicKey = K=\nAllowedIPs = 10.87.1.2/32\n"), 0o600)
	_ = os.WriteFile(filepath.Join(u, "phone.peer"), []byte("[Peer]\nPublicKey = L=\nAllowedIPs = 10.87.1.3/32\n"), 0o600)
	ck := do(h, "POST", "/secret/api/login", `{"password":"correct-password"}`, xhr, nil).Result().Cookies()[0]

	var g struct {
		Routers  []routerView `json:"routers"`
		Users    []struct{ Name, IP string }
		Services []svcName `json:"services"`
	}
	if json.Unmarshal(do(h, "GET", "/secret/api/routers", "", nil, ck).Body.Bytes(), &g) != nil || len(g.Routers) != 0 ||
		len(g.Users) != 2 || len(g.Services) != 3 || g.Services[0].ID != "youtube" || g.Services[0].Domains != 42 ||
		g.Services[2].Nets != 1 || g.Services[2].Updated != 100 || g.Services[1].Updated != 0 {
		t.Fatalf("список: %+v", g)
	}
	bad := []string{
		`{"name":"","user":"home","login":"panel","password":"x","mode":"all"}`,
		`{"name":"Дом","user":"nobody","login":"panel","password":"x","mode":"all"}`,
		`{"name":"Дом","user":"home","login":"pa nel","password":"x","mode":"all"}`,
		`{"name":"Дом","user":"home","login":"panel","password":"","mode":"all"}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x","mode":"vpn"}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x","mode":"all","isp":"PPPoE0; reboot"}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x","mode":"all","direct":{"services":["netflix"]}}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x","mode":"all","direct":{"custom":["gosuslugi.ru include x"]}}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x\ny","mode":"all"}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x","mode":"all","domain":"home keenetic.pro"}`,
		`{"name":"Дом","user":"home","login":"panel","password":"x","mode":"all","check":7}`,
	}
	for _, b := range bad {
		if c := do(h, "POST", "/secret/api/routers", b, xhr, ck).Code; c != 400 {
			t.Fatalf("%s: %d", b, c)
		}
	}
	w := do(h, "POST", "/secret/api/routers", `{"name":"Дом","user":"home","login":"panel","password":"s3cret","mode":"all","direct":{"custom":["gosuslugi.ru","gosuslugi.ru"," "]},"via":{"services":["youtube","instagram"]}}`, xhr, ck)
	var created struct{ ID string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &created) != nil || !routerIDRe.MatchString(created.ID) {
		t.Fatalf("создание: %d %s", w.Code, w.Body.String())
	}
	if c := do(h, "POST", "/secret/api/routers", `{"name":"Второй","user":"home","login":"panel","password":"x","mode":"all"}`, xhr, ck).Code; c != 409 {
		t.Fatalf("тот же пользователь: %d", c)
	}
	// Пароль не отдаётся браузеру, а без нового пароля остаётся прежний.
	a.routers().update(created.ID, func(x *Router) { x.Paused = true })
	upd := `{"id":"` + created.ID + `","name":"Дача","user":"home","login":"panel","password":"","mode":"only","domain":" Home.Keenetic.PRO. ","check":60,"via":{"services":["youtube"]}}`
	if c := do(h, "POST", "/secret/api/routers", upd, xhr, ck).Code; c != 200 {
		t.Fatalf("изменение: %d", c)
	}
	time.Sleep(200 * time.Millisecond) // фоновая настройка: роутер недоступен, это не мешает
	a.routers().run.Lock()
	a.routers().run.Unlock()
	body := do(h, "GET", "/secret/api/routers", "", nil, ck).Body.String()
	if strings.Contains(body, "s3cret") || !strings.Contains(body, "Дача") || !strings.Contains(body, `"host":"10.87.1.2"`) {
		t.Fatalf("ответ: %s", body)
	}
	x, _ := a.routers().get(created.ID)
	if x.Password != "s3cret" || x.Mode != "only" || x.Domain != "home.keenetic.pro" || x.Check != 60 || x.Paused || strings.Join(x.Direct.Custom, ",") != "" || strings.Join(x.Via.Services, ",") != "youtube" {
		t.Fatalf("сохранено: %+v", x)
	}
	st, _ := os.Stat(filepath.Join(a.cfg.State, "panel", "routers.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("права файла: %v", st.Mode())
	}
	a.routers().update(created.ID, func(x *Router) { x.Paused = true })
	if c := do(h, "POST", "/secret/api/routers/"+created.ID+"/sync", "", xhr, ck).Code; c != 200 {
		t.Fatalf("применить сейчас: %d", c)
	}
	if x, _ := a.routers().get(created.ID); x.Paused {
		t.Fatal("«Применить сейчас» не сняло паузу")
	}
	time.Sleep(200 * time.Millisecond)
	a.routers().run.Lock()
	a.routers().run.Unlock()
	if c := do(h, "POST", "/secret/api/routers/zzz/sync", "", xhr, ck).Code; c != 404 {
		t.Fatalf("чужой номер: %d", c)
	}
	// Роутер недоступен: удалить с уборкой не выйдет, а без уборки можно.
	if c := do(h, "DELETE", "/secret/api/routers/"+created.ID, "", xhr, ck).Code; c != 409 {
		t.Fatalf("удаление с уборкой: %d", c)
	}
	if c := do(h, "DELETE", "/secret/api/routers/"+created.ID+"?keep=1", "", xhr, ck).Code; c != 200 {
		t.Fatalf("удаление: %d", c)
	}
	if _, ok := a.routers().get(created.ID); ok {
		t.Fatal("роутер не удалён")
	}
}

// Keenetic с «ip http security-level public ssl»: по HTTP через туннель отвечает 403, по HTTPS пускает.
func TestRouterHTTPS(t *testing.T) {
	f := newFakeKeen()
	tlsSrv := httptest.NewTLSServer(f)
	t.Cleanup(tlsSrv.Close)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	t.Cleanup(plain.Close)
	ctx := context.Background()
	r := &Router{Login: "panel", Password: "s3cret", Mode: "all", Direct: RList{Custom: []string{"109.207.0.0/20"}}}
	if err := syncRouterAt(ctx, r, []keenTarget{{base: tlsSrv.URL}, {base: plain.URL}}, "10.87.1.2", nil, false); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.routeSet(), " ") != "109.207.0.0/20|PPPoE0" {
		t.Fatalf("по HTTPS: %v", f.routeSet())
	}
	// HTTPS закрыт межсетевым экраном, HTTP отвечает 403: подсказка про порт 443.
	err := syncRouterAt(ctx, r, []keenTarget{{base: "https://127.0.0.1:1"}, {base: plain.URL}}, "10.87.1.2", nil, false)
	if err == nil || !strings.Contains(err.Error(), "порт назначения 443") {
		t.Fatalf("подсказка про HTTPS: %v", err)
	}
	// Неверный пароль по HTTPS не ведёт к попытке по HTTP.
	r.Password = "wrong"
	if err := syncRouterAt(ctx, r, []keenTarget{{base: tlsSrv.URL}, {base: plain.URL}}, "10.87.1.2", nil, false); err == nil || !strings.Contains(err.Error(), "логин или пароль") {
		t.Fatalf("неверный пароль: %v", err)
	}
}

// По имени KeenDNS: в TLS уходит имя, а соединение идёт на адрес роутера в туннеле.
func TestRouterKeenDNS(t *testing.T) {
	f := newFakeKeen()
	var mu sync.Mutex
	var sni []string
	srv := httptest.NewUnstartedServer(f)
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		sni = append(sni, h.ServerName)
		mu.Unlock()
		if h.ServerName != "home.keenetic.pro" {
			return nil, fmt.Errorf("unrecognized name")
		}
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	targets := []keenTarget{{base: "https://home.keenetic.pro:" + port, dial: "127.0.0.1"}}
	r := &Router{Login: "panel", Password: "s3cret", Mode: "all", Domain: "home.keenetic.pro", Direct: RList{Custom: []string{"109.207.0.0/20"}}}
	if err := syncRouterAt(context.Background(), r, targets, "10.87.1.2", nil, false); err != nil {
		t.Fatal(err)
	}
	if len(sni) == 0 || sni[0] != "home.keenetic.pro" || strings.Join(f.routeSet(), " ") != "109.207.0.0/20|PPPoE0" {
		t.Fatalf("SNI %v, маршруты %v", sni, f.routeSet())
	}
	got := routerTargets("home.keenetic.pro", "10.87.1.2")
	if len(got) != 3 || got[0] != (keenTarget{"https://home.keenetic.pro", "10.87.1.2"}) || got[1].base != "https://10.87.1.2" || got[2].base != "http://10.87.1.2" {
		t.Fatalf("порядок: %+v", got)
	}
}

func TestDueRouters(t *testing.T) {
	now := time.Unix(100000, 0)
	list := []Router{
		{ID: "off", Check: 0},
		{ID: "due", Check: 60, Status: RStatus{Checked: now.Unix() - 3600}},
		{ID: "early", Check: 60, Status: RStatus{Checked: now.Unix() - 3500}},
		{ID: "never", Check: 1440},
		{ID: "paused", Check: 5, Paused: true},
		{ID: "busy", Check: 5},
	}
	if got := strings.Join(dueRouters(list, map[string]bool{"busy": true}, now), " "); got != "due never" {
		t.Fatal(got)
	}
}

func TestKeenConnectByNameError(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	t.Cleanup(plain.Close)
	_, err := keenConnect(context.Background(), []keenTarget{{base: "https://home.keenetic.pro:1", dial: "127.0.0.1"}, {base: plain.URL}}, "x", "y", time.Second)
	if err == nil || !strings.Contains(err.Error(), "Вход по имени home.keenetic.pro:1 не удался: роутер отклонил соединение") {
		t.Fatalf("%v", err)
	}
}

// KeeneticOS 5.2: вход по схеме x-ndw4-interactive.
func TestRouterNDW4(t *testing.T) {
	f := newFakeKeen()
	f.ndw4, f.ndw4Only = true, true
	host := startFake(t, f)
	r := &Router{Login: "panel", Password: "s3cret", Mode: "all", Direct: RList{Custom: []string{"109.207.0.0/20"}}}
	if err := syncFake(t, host, r, nil, false); err != nil {
		t.Fatal(err)
	}
	if f.ndw2Tries != 0 || strings.Join(f.routeSet(), " ") != "109.207.0.0/20|PPPoE0" {
		t.Fatalf("старая схема %d раз, маршруты %v", f.ndw2Tries, f.routeSet())
	}
	// Неверный пароль: одна неудачная попытка, без повтора старой схемой.
	r.Password = "wrong"
	if err := syncFake(t, host, r, nil, false); err == nil || !r.Status.AuthFail || f.ndw2Tries != 0 {
		t.Fatalf("неверный пароль: %v, старая схема %d раз", err, f.ndw2Tries)
	}
	// Схема объявлена, но не начата: вход по старой.
	f.ndw4Only, f.ndw4Dead = false, true
	r.Password = "s3cret"
	if err := syncFake(t, host, r, nil, false); err != nil || f.ndw2Tries != 1 {
		t.Fatalf("переход на старую схему: %v, %d", err, f.ndw2Tries)
	}
}

// Панель остаётся в роутере залогиненной: повторная проверка без нового входа.
func TestRouterSession(t *testing.T) {
	f := newFakeKeen()
	host := startFake(t, f)
	f.addr = host
	st := &routerStore{}
	r := &Router{ID: "abcd1234", Login: "panel", Password: "s3cret", Mode: "all", Direct: RList{Custom: []string{"109.207.0.0/20"}}}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := st.syncRouter(ctx, r, host, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if f.logins != 1 {
		t.Fatalf("входов %d, а нужен один", f.logins)
	}
	// Поддержка сессии — не вход.
	st.keepSessions(ctx)
	if f.logins != 1 || st.sessions[r.ID] == nil {
		t.Fatalf("после поддержки: входов %d", f.logins)
	}
	// Роутер забыл сессию: поддержка её отбрасывает, следующая проверка входит заново.
	f.expire()
	st.keepSessions(ctx)
	if st.sessions[r.ID] != nil || f.logins != 1 {
		t.Fatal("истёкшая сессия не отброшена или был вход")
	}
	if err := st.syncRouter(ctx, r, host, nil, false); err != nil || f.logins != 2 {
		t.Fatalf("новый вход: %v, входов %d", err, f.logins)
	}
	// Смена пароля в панели: старая сессия не используется.
	f.pass, r.Password = "n3w", "n3w"
	if err := st.syncRouter(ctx, r, host, nil, false); err != nil || f.logins != 3 {
		t.Fatalf("после смены пароля: %v, входов %d", err, f.logins)
	}
	// Неверный пароль: сессия отбрасывается.
	r.Password = "wrong"
	f.expire()
	if err := st.syncRouter(ctx, r, host, nil, false); err == nil || st.sessions[r.ID] != nil {
		t.Fatalf("неверный пароль: %v, сессия %v", err, st.sessions[r.ID])
	}
	// Удаление из роутера тоже отбрасывает сессию.
	r.Password = "n3w"
	_ = st.syncRouter(ctx, r, host, nil, false)
	if err := st.syncRouter(ctx, r, host, nil, true); err != nil || st.sessions[r.ID] != nil {
		t.Fatalf("удаление: %v", err)
	}
}
