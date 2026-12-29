package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeoSearch(t *testing.T) {
	a, _ := testApp(t)
	dir := a.geoDir()
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "runetfreedom-site.dat"), makeSite(map[string][]tDomain{
		"netflix": {{2, "netflix.com"}}, "ru-blocked": {{2, "a.example"}, {2, "b.example"}}, "netflix-cn": {{2, "nf.cn"}}}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "runetfreedom-ip.dat"), makeIP(map[string][][]byte{"netflix": {{192, 0, 2, 0, 24}}}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "v2fly-site.dat"), makeSite(map[string][]tDomain{"netflix": {{2, "netflix.com"}, {0, "nflx"}}}), 0o600)
	hits, missing := a.geoSearch("NetFlix", 10)
	var got []string
	for _, h := range hits {
		got = append(got, h.Source+":"+h.Kind+":"+h.Name)
	}
	if strings.Join(got, " ") != "runetfreedom:site:netflix v2fly:site:netflix runetfreedom:ip:netflix runetfreedom:site:netflix-cn" {
		t.Fatal(got)
	}
	if strings.Join(missing, " ") != "loyalsoldier daniellavrushin" || hits[1].Other != 1 {
		t.Fatalf("%v %+v", missing, hits[1])
	}
	if h, _ := a.geoSearch("", 2); len(h) != 2 {
		t.Fatalf("предел: %d", len(h))
	}
}

func TestNewServiceID(t *testing.T) {
	taken := map[string]bool{"netflix": true, "youtube": true}
	if id := newServiceID("Netflix", taken); id != "netflix2" {
		t.Fatal(id)
	}
	if id := newServiceID("Список РКН", taken); !strings.HasPrefix(id, "svc") || !svcRe.MatchString(id) {
		t.Fatal(id)
	}
	if id := newServiceID("Very Long Service Name Here", taken); id != "verylongservic" || !svcRe.MatchString(id) {
		t.Fatal(id)
	}
}

func TestRouteSvcAPI(t *testing.T) {
	a, h := testApp(t)
	dir := t.TempDir()
	cli := filepath.Join(dir, "cli")
	log := filepath.Join(dir, "args")
	script := "#!/bin/bash\nprintf '%s\\n' \"$@\" >>" + log + "\necho ---- >>" + log + "\n" +
		"case \"$1 $2\" in 'route json') echo '{\"services\":[{\"id\":\"netflix\"}]}' ;; esac\n"
	if err := os.WriteFile(cli, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	a.cfg.CLI = cli
	ck := do(h, "POST", "/secret/api/login", `{"password":"correct-password"}`, xhr, nil).Result().Cookies()[0]
	bad := []string{
		`{"name":"","sources":["steam"]}`,
		`{"name":"A|B","sources":["steam"]}`,
		`{"name":"Имя","desc":"в\"кавычках","sources":["steam"]}`,
		`{"name":"Имя","sources":["site:evil:x"]}`,
		`{"name":"Имя","sources":["v2fly:../x"]}`,
		`{"name":"Имя","asns":["AS12x"]}`,
		`{"name":"Имя","extra":["300.1.1.1"]}`,
		`{"name":"Имя"}`,
		`{"id":"Bad!","name":"Имя","sources":["steam"]}`,
	}
	for _, b := range bad {
		if c := do(h, "POST", "/secret/api/routes/svc", b, xhr, ck).Code; c != 400 {
			t.Fatalf("%s: %d", b, c)
		}
	}
	w := do(h, "POST", "/secret/api/routes/svc", `{"name":"Netflix","desc":"Фильмы","sources":["site:runetfreedom:netflix","ip:daniellavrushin:netflix","steam"],"asns":["2906"],"extra":["https://www.nf.example/x","198.51.100.7"]}`, xhr, ck)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	b, _ := os.ReadFile(log)
	calls := strings.Split(strings.TrimSuffix(strings.TrimSpace(string(b)), "----"), "----")
	last := strings.Split(strings.TrimSpace(calls[len(calls)-1]), "\n")
	fetch := strings.TrimSpace(calls[len(calls)-2])
	if strings.Join(last, "|") != "route|svc-save|netflix2|Netflix|Фильмы|site:runetfreedom:netflix ip:daniellavrushin:netflix steam|AS2906|nf.example 198.51.100.7" {
		t.Fatalf("сохранение: %q", last)
	}
	if fetch != "route\ngeo-fetch\ndaniellavrushin\nrunetfreedom" {
		t.Fatalf("скачивание наборов: %q", fetch)
	}
	if c := do(h, "POST", "/secret/api/routes/svc/delete", `{"id":"netflix"}`, xhr, ck).Code; c != 200 {
		t.Fatal(c)
	}
	if c := do(h, "POST", "/secret/api/routes/geo/fetch", `{"sources":["evil"]}`, xhr, ck).Code; c != 400 {
		t.Fatalf("неизвестный набор: %d", c)
	}
	var g map[string]any
	if json.Unmarshal(do(h, "GET", "/secret/api/routes/geo?q=x", "", nil, ck).Body.Bytes(), &g) != nil || g["popular"] == nil {
		t.Fatalf("%v", g)
	}
}
