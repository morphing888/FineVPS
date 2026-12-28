package main

// Редактируемый каталог сервисов: поиск по категориям наборов geosite/geoip, которые скачивает
// каскад (awg-cascade route geo-fetch), добавление, изменение и удаление сервисов.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	"unicode/utf8"
)

var geoSources = []struct{ Slug, Name string }{
	{"runetfreedom", "RuNet Freedom"},
	{"loyalsoldier", "Loyalsoldier"},
	{"daniellavrushin", "DanielLavrushin"},
	{"v2fly", "v2fly"},
}

func geoSourceName(slug string) string {
	for _, s := range geoSources {
		if s.Slug == slug {
			return s.Name
		}
	}
	return ""
}

// Популярные сервисы: группа, название и категории наборов (одинаковые имена в разных наборах).
var geoPopular = []struct {
	Group    string
	Services []struct{ Name, Query string }
}{
	{"Мессенджеры", []struct{ Name, Query string }{{"Telegram", "telegram"}, {"WhatsApp", "whatsapp"}, {"Viber", "viber"}, {"Signal", "signal"}, {"Discord", "discord"}}},
	{"Видео и музыка", []struct{ Name, Query string }{{"YouTube", "youtube"}, {"Netflix", "netflix"}, {"Twitch", "twitch"}, {"TikTok", "tiktok"}, {"Spotify", "spotify"}, {"SoundCloud", "soundcloud"}}},
	{"Соцсети", []struct{ Name, Query string }{{"Instagram", "instagram"}, {"Facebook", "facebook"}, {"Twitter/X", "twitter"}, {"LinkedIn", "linkedin"}, {"Reddit", "reddit"}, {"Pinterest", "pinterest"}}},
	{"Нейросети", []struct{ Name, Query string }{{"ChatGPT", "openai"}, {"Claude", "anthropic"}, {"Gemini", "google-gemini"}, {"Perplexity", "perplexity"}, {"Hugging Face", "huggingface"}}},
	{"Игры", []struct{ Name, Query string }{{"Steam", "steam"}, {"Epic Games", "epicgames"}, {"PlayStation", "playstation"}, {"Xbox", "xbox"}, {"Blizzard", "blizzard"}, {"Roblox", "roblox"}}},
	{"Работа", []struct{ Name, Query string }{{"Google", "google"}, {"Microsoft", "microsoft"}, {"GitHub", "github"}, {"Zoom", "zoom"}, {"Notion", "notion"}, {"Figma", "figma"}}},
	{"Заблокировано в РФ", []struct{ Name, Query string }{{"Список РКН", "ru-blocked"}, {"Антифильтр", "antifilter"}, {"Заблокированные СМИ", "category-media-ru-blocked"}}},
}

type geoHit struct {
	Source     string `json:"source"`
	SourceName string `json:"sourceName"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Count      int    `json:"count"`
	Other      int    `json:"other,omitempty"`
}

type geoIndexCache struct {
	mu       sync.Mutex
	idx      map[string][]datCategory // путь → категории
	mtime    map[string]time.Time
	fetching bool
	fetchErr string
}

func (a *App) geoDir() string { return filepath.Join(a.cfg.State, "routes", "geo") }

// geoIndex: категории файла набора, с кешем до смены файла.
func (a *App) geoIndex(path, kind string) []datCategory {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	c := &a.geoCache
	c.mu.Lock()
	if c.idx == nil {
		c.idx, c.mtime = map[string][]datCategory{}, map[string]time.Time{}
	}
	if idx, ok := c.idx[path]; ok && c.mtime[path].Equal(st.ModTime()) {
		c.mu.Unlock()
		return idx
	}
	c.mu.Unlock()
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	idx, err := datIndex(f, kind)
	if err != nil {
		return nil
	}
	c.mu.Lock()
	c.idx[path], c.mtime[path] = idx, st.ModTime()
	c.mu.Unlock()
	return idx
}

// geoSearch: категории всех скачанных наборов, подходящие под запрос. Сначала точное совпадение,
// потом начало имени, потом вхождение; внутри — по набору в порядке geoSources.
func (a *App) geoSearch(q string, limit int) ([]geoHit, []string) {
	q = strings.ToLower(strings.TrimSpace(q))
	var hits []geoHit
	var missing []string
	for _, src := range geoSources {
		have := false
		for _, kind := range []string{"site", "ip"} {
			p := filepath.Join(a.geoDir(), src.Slug+"-"+kind+".dat")
			idx := a.geoIndex(p, kind)
			if idx != nil {
				have = true
			}
			for _, c := range idx {
				if q == "" || strings.Contains(c.Name, q) {
					hits = append(hits, geoHit{src.Slug, src.Name, kind, c.Name, c.Count, c.Other})
				}
			}
		}
		if !have {
			missing = append(missing, src.Slug)
		}
	}
	rank := func(h geoHit) int {
		switch {
		case h.Name == q:
			return 0
		case strings.HasPrefix(h.Name, q):
			return 1
		}
		return 2
	}
	order := map[string]int{}
	for i, s := range geoSources {
		order[s.Slug] = i
	}
	sort.SliceStable(hits, func(i, j int) bool {
		ri, rj := rank(hits[i]), rank(hits[j])
		if ri != rj {
			return ri < rj
		}
		if hits[i].Name != hits[j].Name {
			return hits[i].Name < hits[j].Name
		}
		if hits[i].Kind != hits[j].Kind {
			return hits[i].Kind > hits[j].Kind // сначала домены (site), потом сети
		}
		return order[hits[i].Source] < order[hits[j].Source]
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, missing
}

func (a *App) geoSearchHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if len(q) > 64 {
		q = q[:64]
	}
	hits, missing := a.geoSearch(q, 80)
	if hits == nil {
		hits = []geoHit{}
	}
	a.geoCache.mu.Lock()
	fetching, ferr := a.geoCache.fetching, a.geoCache.fetchErr
	a.geoCache.mu.Unlock()
	pop := []map[string]any{}
	for _, g := range geoPopular {
		pop = append(pop, map[string]any{"group": g.Group, "services": g.Services})
	}
	writeJSON(w, map[string]any{"results": hits, "missing": missing, "fetching": fetching, "fetchError": ferr, "popular": pop})
}

// runCLILong: долгая команда каскада без общего замка панели (скачивание наборов до 100 МБ).
func (a *App) runCLILong(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, a.cfg.CLI, args...).CombinedOutput()
	return ansiRe.ReplaceAllString(string(out), ""), err
}

// geoFetch скачивает наборы в фоне. Повторный вызов во время скачивания ничего не делает.
func (a *App) geoFetch(srcs ...string) bool {
	c := &a.geoCache
	c.mu.Lock()
	if c.fetching {
		c.mu.Unlock()
		return false
	}
	c.fetching, c.fetchErr = true, ""
	c.mu.Unlock()
	go func() {
		out, err := a.runCLILong(context.Background(), 20*time.Minute, append([]string{"route", "geo-fetch"}, srcs...)...)
		c.mu.Lock()
		c.fetching = false
		if err != nil {
			c.fetchErr = strings.TrimSpace(strings.TrimPrefix(lastLine(out), "!!"))
		}
		c.mu.Unlock()
	}()
	return true
}

// geoFetchHandler: скачать наборы, по умолчанию все. {"sources":[...]} — только эти.
func (a *App) geoFetchHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Sources []string `json:"sources"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req)
	var srcs []string
	for _, s := range req.Sources {
		if geoSourceName(s) == "" {
			writeErr(w, http.StatusBadRequest, "неизвестный набор: "+s)
			return
		}
		srcs = append(srcs, s)
	}
	a.geoFetch(srcs...)
	writeJSON(w, map[string]bool{"ok": true})
}

var (
	srcTokRe = regexp.MustCompile(`^((v2fly:)?[a-z0-9][a-z0-9!._-]{0,63}|site:(runetfreedom|loyalsoldier|v2fly):[a-z0-9][a-z0-9!@._-]{0,63}|ip:(runetfreedom|loyalsoldier|daniellavrushin|v2fly):[a-z0-9][a-z0-9!._-]{0,63})$`)
	asnRe    = regexp.MustCompile(`^AS[0-9]{1,10}$`)
	slugRe   = regexp.MustCompile(`[^a-z0-9]+`)
)

func (a *App) serviceIDs(ctx context.Context) map[string]bool {
	ids := map[string]bool{"youtube": true}
	out, err := a.runCLI(ctx, "route", "json")
	if err != nil {
		return ids
	}
	var d struct {
		Services []struct{ ID string } `json:"services"`
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if json.Unmarshal([]byte(lines[len(lines)-1]), &d) == nil {
		for _, s := range d.Services {
			ids[s.ID] = true
		}
	}
	return ids
}

// newServiceID: номер из латинских букв и цифр названия, иначе случайный.
func newServiceID(name string, taken map[string]bool) string {
	base := slugRe.ReplaceAllString(strings.ToLower(name), "")
	if len(base) > 14 {
		base = base[:14]
	}
	if len(base) < 2 {
		b := make([]byte, 3)
		_, _ = rand.Read(b)
		base = "svc" + hex.EncodeToString(b)
	}
	id := base
	for i := 2; taken[id]; i++ {
		id = base + strconv.Itoa(i)
	}
	return id
}

func (a *App) routeSvcSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Desc    string   `json:"desc"`
		Sources []string `json:"sources"`
		ASNs    []string `json:"asns"`
		Extra   []string `json:"extra"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil {
		writeErr(w, http.StatusBadRequest, "неверный запрос")
		return
	}
	name, ok := cleanText(req.Name, 40)
	if !ok || strings.ContainsAny(name, `|"\`) {
		writeErr(w, http.StatusBadRequest, "Название: до 40 знаков, без «|», кавычек и обратной косой черты")
		return
	}
	desc := strings.TrimSpace(req.Desc)
	if utf8.RuneCountInString(desc) > 120 || strings.ContainsAny(desc, "|\"\\\n\r\t") {
		writeErr(w, http.StatusBadRequest, "Описание: до 120 знаков, без «|», кавычек и обратной косой черты")
		return
	}
	if len(req.Sources) > 20 || len(req.ASNs) > 20 || len(req.Extra) > 300 {
		writeErr(w, http.StatusBadRequest, "слишком много источников")
		return
	}
	need := map[string]bool{}
	for _, s := range req.Sources {
		if !srcTokRe.MatchString(s) {
			writeErr(w, http.StatusBadRequest, "неверный источник: "+s)
			return
		}
		if p := strings.Split(s, ":"); len(p) == 3 {
			need[p[1]] = true
		}
	}
	for i, s := range req.ASNs {
		s = strings.ToUpper(strings.TrimSpace(s))
		if !strings.HasPrefix(s, "AS") {
			s = "AS" + s
		}
		if !asnRe.MatchString(s) {
			writeErr(w, http.StatusBadRequest, "Неверный номер сети: "+req.ASNs[i]+". Пример: AS62041")
			return
		}
		req.ASNs[i] = s
	}
	var extra []string
	for _, e := range req.Extra {
		if strings.TrimSpace(e) == "" {
			continue
		}
		v, ok := cleanEntry(e)
		if !ok {
			writeErr(w, http.StatusBadRequest, "Не понял адрес «"+strings.TrimSpace(e)+"». Нужен сайт, IP-адрес или подсеть")
			return
		}
		extra = append(extra, strings.TrimSuffix(v, "/32"))
	}
	if len(req.Sources)+len(req.ASNs)+len(extra) == 0 {
		writeErr(w, http.StatusBadRequest, "Выбери хотя бы одну категорию или впиши свой адрес")
		return
	}
	id := req.ID
	if id == "" {
		id = newServiceID(name, a.serviceIDs(r.Context()))
	} else if !svcRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "неверный номер сервиса")
		return
	}
	// Наборы скачиваются заранее и без общего замка: в одном из них около 100 МБ.
	if len(need) > 0 {
		srcs := make([]string, 0, len(need))
		for s := range need {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		if out, err := a.runCLILong(r.Context(), 20*time.Minute, append([]string{"route", "geo-fetch"}, srcs...)...); err != nil {
			writeErr(w, http.StatusConflict, "Не удалось скачать наборы: "+lastLine(out))
			return
		}
	}
	a.cliOK(w, r, "route", "svc-save", id, name, desc, strings.Join(req.Sources, " "), strings.Join(req.ASNs, " "), strings.Join(extra, " "))
}

func (a *App) routeSvcDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || !svcRe.MatchString(req.ID) {
		writeErr(w, http.StatusBadRequest, "неверный запрос")
		return
	}
	a.cliOK(w, r, "route", "svc-del", req.ID)
}

func (a *App) routeCatalogReset(w http.ResponseWriter, r *http.Request) {
	a.cliOK(w, r, "route", "catalog-reset")
}
