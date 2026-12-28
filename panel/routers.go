package main

// Роутеры Keenetic: панель сама прописывает в них маршруты.
// Режим «all»: основное подключение роутера — каскад, а выбранное идёт напрямую через провайдера.
// Режим «only»: основное подключение — провайдер, а через каскад идёт только выбранное.
// Сайты становятся маршрутами по доменам (object-group fqdn + dns-proxy route), сети — обычными
// маршрутами. Панель меняет только свои записи: группы finevps-N и маршруты, которые она добавила сама.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	groupPrefix     = "finevps-"
	domainsPerGroup = 300 // столько доменов Keenetic принимает в одну группу
	maxRouterNets   = 1000
	maxRouterDoms   = 1200
	maxCustom       = 300
	cmdsPerRequest  = 150
)

var (
	routerIDRe  = regexp.MustCompile(`^[a-f0-9]{8}$`)
	keenLoginRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	keenIfRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9/._-]{0,31}$`)
	domainRe    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)
)

type RList struct {
	Services []string `json:"services"`
	Custom   []string `json:"custom"`
}

type RIface struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Up   bool   `json:"up"`
}

type RStatus struct {
	Checked    int64    `json:"checked"`
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
	Warn       []string `json:"warn,omitempty"`
	Model      string   `json:"model,omitempty"`
	Version    string   `json:"version,omitempty"`
	VPN        string   `json:"vpn,omitempty"`  // подключение к каскаду
	ISP        string   `json:"isp,omitempty"`  // подключение к провайдеру, которым пользуется панель
	Main       string   `json:"main,omitempty"` // подключение основного маршрута
	Ifaces     []RIface `json:"ifaces,omitempty"`
	Domains    bool     `json:"domains"` // прошивка умеет маршруты по доменам
	AuthFail   bool     `json:"authFail,omitempty"`
	NetCount   int      `json:"nets"`
	DomCount   int      `json:"domainsCount"`
	GroupCount int      `json:"groups"`
}

type Router struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	User     string   `json:"user"`
	Login    string   `json:"login"`
	Password string   `json:"password"`
	Mode     string   `json:"mode"`
	ISP      string   `json:"isp"`    // пусто: панель выберет сама
	Domain   string   `json:"domain"` // имя KeenDNS: по нему роутер пускает по HTTPS
	Check    int      `json:"check"`  // автопроверка, минут; 0 — выключена
	Paused   bool     `json:"paused"` // автопроверка приостановлена: роутер не принял пароль
	Direct   RList    `json:"direct"`
	Via      RList    `json:"via"`
	Applied  []string `json:"applied"` // маршруты «сеть|подключение», которые добавила панель
	Status   RStatus  `json:"status"`
}

func (r *Router) list() RList {
	if r.Mode == "only" {
		return r.Via
	}
	return r.Direct
}

type svcList struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Nets    []string `json:"nets"`
}

type routerStore struct {
	mu   sync.Mutex
	path string
	busy map[string]bool
	run  sync.Mutex // одновременно настраивается один роутер

	svcMu sync.Mutex
	svc   []svcName
	svcAt time.Time

	// Сессии роутеров: панель остаётся в роутере залогиненной, чтобы Keenetic не присылал
	// уведомление о входе при каждой проверке. Только в памяти; под замком run.
	sessions map[string]*routerSession
}

type routerSession struct {
	k   *keenClient
	key string // адрес, имя, логин и пароль: при их смене сессия не годится
}

func sessionKey(r *Router, host string) string {
	sum := sha256.Sum256([]byte(host + "\x00" + r.Domain + "\x00" + r.Login + "\x00" + r.Password))
	return hex.EncodeToString(sum[:])
}

func (s *routerStore) load() []Router {
	var list []Router
	b, err := os.ReadFile(s.path)
	if err == nil {
		_ = json.Unmarshal(b, &list)
	}
	return list
}

func (s *routerStore) save(list []Router) error {
	if list == nil {
		list = []Router{}
	}
	b, _ := json.MarshalIndent(list, "", " ")
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// update меняет один роутер под замком: между загрузкой и записью файл никто не трогает.
func (s *routerStore) update(id string, fn func(*Router)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.load()
	for i := range list {
		if list[i].ID == id {
			fn(&list[i])
			_ = s.save(list)
			return true
		}
	}
	return false
}

func (s *routerStore) get(id string) (Router, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.load() {
		if r.ID == id {
			return r, true
		}
	}
	return Router{}, false
}

// ---------- что должно быть на роутере ----------

// cleanEntry приводит свой сайт или сеть к виду для роутера: домен, адрес или подсеть.
// Ссылку на страницу сайта превращает в домен: https://www.Example.org/path → example.org.
func cleanEntry(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if n, ok := normNet(s); ok {
		return n, true
	}
	if strings.Contains(s, "/") && net.ParseIP(s[:strings.Index(s, "/")]) != nil {
		return "", false // подсеть с ошибкой или IPv6
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if n, ok := normNet(s); ok {
		return n, true
	}
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, "www.")
	if domainRe.MatchString(s) && net.ParseIP(s) == nil {
		return s, true
	}
	return "", false
}

// normNet: адрес или подсеть IPv4 в виде a.b.c.d/n, с обнулёнными битами хоста.
func normNet(s string) (string, bool) {
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return "", false
		}
		return ip.String() + "/32", true
	}
	ip, n, err := net.ParseCIDR(s)
	if err != nil || ip.To4() == nil {
		return "", false
	}
	if ones, _ := n.Mask.Size(); ones < 8 {
		return "", false
	}
	return n.String(), true
}

func maskOf(cidr string) (string, string) {
	_, n, _ := net.ParseCIDR(cidr)
	m := n.Mask
	return n.IP.String(), fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

type desired struct {
	Domains []string
	Nets    []string
}

func buildDesired(l RList, lists map[string]svcList) desired {
	doms, nets := map[string]bool{}, map[string]bool{}
	add := func(v string) {
		if c, ok := cleanEntry(v); ok {
			if strings.Contains(c, "/") {
				nets[c] = true
			} else {
				doms[c] = true
			}
		}
	}
	for _, id := range l.Services {
		for _, d := range lists[id].Domains {
			add(d)
		}
		for _, n := range lists[id].Nets {
			add(n)
		}
	}
	for _, c := range l.Custom {
		add(c)
	}
	var d desired
	for k := range doms {
		d.Domains = append(d.Domains, k)
	}
	for k := range nets {
		d.Nets = append(d.Nets, k)
	}
	d.Domains = collapseDomains(d.Domains)
	sort.Strings(d.Nets)
	return d
}

// collapseDomains убирает поддомены, если в списке уже есть домен выше.
func collapseDomains(list []string) []string {
	set := map[string]bool{}
	for _, d := range list {
		set[d] = true
	}
	var out []string
	for _, d := range list {
		keep := true
		parts := strings.Split(d, ".")
		for i := 1; i < len(parts)-1; i++ {
			if set[strings.Join(parts[i:], ".")] {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func groupsOf(domains []string) map[string][]string {
	g := map[string][]string{}
	for i := 0; i < len(domains); i += domainsPerGroup {
		g[fmt.Sprintf("%s%d", groupPrefix, i/domainsPerGroup+1)] = domains[i:min(i+domainsPerGroup, len(domains))]
	}
	return g
}

// ---------- текущее состояние роутера ----------

func rawList[T any](raw json.RawMessage) []T {
	var list []T
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one T
	t := strings.Join(strings.Fields(string(raw)), "")
	if json.Unmarshal(raw, &one) == nil && strings.HasPrefix(t, "{") && t != "{}" {
		return []T{one}
	}
	return nil
}

func routeKey(r keenRoute) string {
	if strings.Contains(r.Network, "/") {
		if n, ok := normNet(r.Network); ok {
			return n + "|" + r.Interface
		}
		return ""
	}
	if r.Host != "" {
		if n, ok := normNet(r.Host); ok {
			return n + "|" + r.Interface
		}
		return ""
	}
	ip := net.ParseIP(r.Network).To4()
	m := net.ParseIP(r.Mask).To4()
	if ip == nil || m == nil {
		return ""
	}
	ones, bits := net.IPMask(m).Size()
	if bits == 0 {
		return ""
	}
	return fmt.Sprintf("%s/%d|%s", ip.Mask(net.IPMask(m)).String(), ones, r.Interface)
}

// planRoutes: команды для сетей. applied — маршруты, которые панель добавила раньше.
func planRoutes(want []string, target string, current []keenRoute, applied []string) (cmds []string, keep []string) {
	cur := map[string]bool{}
	for _, r := range current {
		if k := routeKey(r); k != "" {
			cur[k] = true
		}
	}
	wantKeys := map[string]bool{}
	for _, n := range want {
		wantKeys[n+"|"+target] = true
	}
	mine := map[string]bool{}
	for _, k := range applied {
		mine[k] = true
	}
	for _, k := range applied {
		if wantKeys[k] {
			continue
		}
		if cur[k] {
			n, iface, _ := strings.Cut(k, "|")
			ip, m := maskOf(n)
			if keenIfRe.MatchString(iface) {
				cmds = append(cmds, fmt.Sprintf("no ip route %s %s %s", ip, m, iface))
			}
		}
	}
	for _, n := range want {
		k := n + "|" + target
		if !cur[k] {
			ip, m := maskOf(n)
			cmds = append(cmds, fmt.Sprintf("ip route %s %s %s auto", ip, m, target))
			keep = append(keep, k)
		} else if mine[k] {
			keep = append(keep, k) // маршрут свой: остаётся за панелью
		}
	}
	return cmds, keep
}

func planGroups(want map[string][]string, target string, current map[string]keenFqdn, routes []keenDNSRoute) []string {
	var cmds []string
	names := make([]string, 0, len(current))
	for n := range current {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if !strings.HasPrefix(name, groupPrefix) || want[name] != nil {
			continue
		}
		for _, r := range routes {
			if r.Group == name && keenIfRe.MatchString(r.Interface) {
				cmds = append(cmds, fmt.Sprintf("no dns-proxy route object-group %s %s", name, r.Interface))
			}
		}
		cmds = append(cmds, "no object-group fqdn "+name)
	}
	wnames := make([]string, 0, len(want))
	for n := range want {
		wnames = append(wnames, n)
	}
	sort.Strings(wnames)
	for _, name := range wnames {
		have := map[string]bool{}
		g, exists := current[name]
		for _, e := range g.Include {
			have[e.Address] = true
		}
		need := map[string]bool{}
		for _, d := range want[name] {
			need[d] = true
		}
		if !exists {
			cmds = append(cmds, "object-group fqdn "+name)
		}
		for _, e := range g.Include {
			if !need[e.Address] && domainRe.MatchString(e.Address) {
				cmds = append(cmds, fmt.Sprintf("no object-group fqdn %s include %s", name, e.Address))
			}
		}
		for _, d := range want[name] {
			if !have[d] {
				cmds = append(cmds, fmt.Sprintf("object-group fqdn %s include %s", name, d))
			}
		}
		routed := false
		for _, r := range routes {
			if r.Group != name {
				continue
			}
			if r.Interface == target {
				routed = true
			} else if keenIfRe.MatchString(r.Interface) {
				cmds = append(cmds, fmt.Sprintf("no dns-proxy route object-group %s %s", name, r.Interface))
			}
		}
		if !routed {
			cmds = append(cmds, fmt.Sprintf("dns-proxy route object-group %s %s auto", name, target))
		}
	}
	return cmds
}

// ---------- настройка роутера ----------

type routerInfo struct {
	Model, Version string
	Major          int
	Ifaces         []keenIface
	Main           string
}

func readRouterInfo(ctx context.Context, k *keenClient) (routerInfo, error) {
	var ri routerInfo
	var ver struct {
		Model   string `json:"model"`
		Device  string `json:"device"`
		Title   string `json:"title"`
		Release string `json:"release"`
	}
	if err := k.Get(ctx, "/show/version", &ver); err != nil {
		return ri, err
	}
	ri.Model = ver.Model
	if ri.Model == "" {
		ri.Model = ver.Device
	}
	ri.Version = ver.Title
	if ri.Version == "" {
		ri.Version = ver.Release
	}
	ri.Major = keenMajor(ver.Title, ver.Release)
	var raw json.RawMessage
	if err := k.Get(ctx, "/show/interface", &raw); err != nil {
		return ri, err
	}
	ri.Ifaces = parseIfaces(raw)
	var rt json.RawMessage
	if k.Get(ctx, "/show/ip/route", &rt) == nil {
		for _, r := range rawList[struct {
			Destination string `json:"destination"`
			Interface   string `json:"interface"`
		}](rt) {
			if r.Destination == "0.0.0.0/0" {
				ri.Main = r.Interface
				break
			}
		}
	}
	if ri.Main == "" {
		for _, it := range ri.Ifaces {
			if it.DefaultGw {
				ri.Main = it.ID
				break
			}
		}
	}
	return ri, nil
}

// pickISP: подключение провайдера. Выбранное вручную, иначе основное подключение,
// если это не каскад, иначе подключение к интернету с наибольшим приоритетом.
func pickISP(want, vpn, main string, ifaces []keenIface) string {
	if want != "" {
		for _, it := range ifaces {
			if it.ID == want {
				return want
			}
		}
		return ""
	}
	if main != "" && main != vpn {
		return main
	}
	best, prio := "", -1
	for _, it := range ifaces {
		if it.ID == vpn || !(it.Global || it.DefaultGw) || strings.EqualFold(it.Type, "Wireguard") {
			continue
		}
		if it.Priority > prio {
			best, prio = it.ID, it.Priority
		}
	}
	return best
}

func ifaceName(ifaces []keenIface, id string) string {
	for _, it := range ifaces {
		if it.ID == id {
			if it.Description != "" {
				return it.Description
			}
			break
		}
	}
	return id
}

var keenTimeout = 15 * time.Second

// syncRouter приводит роутер к нужному виду. remove: убрать всё, что панель туда добавила.
// Сессия из прошлой проверки используется, если роутер её ещё помнит: нового входа нет.
func (s *routerStore) syncRouter(ctx context.Context, r *Router, host string, lists map[string]svcList, remove bool) error {
	key := sessionKey(r, host)
	var reuse *keenClient
	if ss := s.sessions[r.ID]; ss != nil && ss.key == key {
		reuse = ss.k
	}
	k, err := syncRouterWith(ctx, r, routerTargets(r.Domain, host), host, lists, remove, reuse)
	if s.sessions == nil {
		s.sessions = map[string]*routerSession{}
	}
	switch {
	case k != nil && !remove:
		s.sessions[r.ID] = &routerSession{k: k, key: key}
	case remove || r.Status.AuthFail || err != nil && reuse != nil && k == nil:
		delete(s.sessions, r.ID)
	}
	return err
}

// keepSessions раз в несколько минут обращается к роутерам с сессией, чтобы она не истекла.
// Это не вход: если роутер сессию уже забыл, она просто отбрасывается до следующей проверки.
func (s *routerStore) keepSessions(ctx context.Context) {
	for id, ss := range s.sessions {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		var v json.RawMessage
		err := ss.k.Get(c, "/show/version", &v)
		cancel()
		if err != nil {
			delete(s.sessions, id)
		}
	}
}

func (s *routerStore) dropSession(id string) {
	s.run.Lock()
	delete(s.sessions, id)
	s.run.Unlock()
}

// routerTargets: сначала имя KeenDNS (соединение всё равно идёт на адрес в туннеле), потом IP.
func routerTargets(domain, host string) []keenTarget {
	var t []keenTarget
	if domain != "" {
		t = append(t, keenTarget{base: "https://" + domain, dial: host})
	}
	return append(t, keenTarget{base: "https://" + host}, keenTarget{base: "http://" + host})
}

// syncRouterAt: targets — куда ходить по очереди, host — адрес роутера в туннеле каскада.
func syncRouterAt(ctx context.Context, r *Router, targets []keenTarget, host string, lists map[string]svcList, remove bool) error {
	_, err := syncRouterWith(ctx, r, targets, host, lists, remove, nil)
	return err
}

// syncRouterWith: reuse — клиент с сессией из прошлой проверки. Возвращает клиента, вошедшего
// в роутер (даже если дальше что-то не удалось), чтобы сессию можно было использовать снова.
func syncRouterWith(ctx context.Context, r *Router, targets []keenTarget, host string, lists map[string]svcList, remove bool, reuse *keenClient) (*keenClient, error) {
	var k *keenClient
	err := syncRouterSteps(ctx, r, targets, host, lists, remove, reuse, &k)
	return k, err
}

func syncRouterSteps(ctx context.Context, r *Router, targets []keenTarget, host string, lists map[string]svcList, remove bool, reuse *keenClient, out **keenClient) error {
	st := RStatus{Checked: time.Now().Unix()}
	defer func() { r.Status = st }()
	fail := func(err error) error {
		st.Error = err.Error()
		st.AuthFail = errors.Is(err, errKeenAuth)
		var ne net.Error
		if errors.As(err, &ne) {
			st.Error = "Роутер не отвечает по туннелю. Проверь, что он подключён к каскаду, что в «Межсетевом экране» для подключения к каскаду разрешён TCP от 10.87.1.1 на порт 443 и что у роутера в панели указано его имя KeenDNS"
		}
		return errors.New(st.Error)
	}
	var k *keenClient
	if reuse != nil && reuse.Alive(ctx) {
		k = reuse
	} else {
		var err error
		if k, err = keenConnect(ctx, targets, r.Login, r.Password, keenTimeout); err != nil {
			return fail(err)
		}
	}
	*out = k
	ri, err := readRouterInfo(ctx, k)
	if err != nil {
		return fail(err)
	}
	st.Model, st.Version, st.Main = ri.Model, ri.Version, ri.Main
	st.Domains = ri.Major >= 5
	for _, it := range ri.Ifaces {
		if it.Address == host {
			st.VPN = it.ID
		}
	}
	for _, it := range ri.Ifaces {
		if it.ID == st.VPN || !(it.Global || it.DefaultGw || it.ID == ri.Main) {
			continue
		}
		st.Ifaces = append(st.Ifaces, RIface{ID: it.ID, Name: ifaceName(ri.Ifaces, it.ID), Up: it.Connected == "yes" || it.State == "up"})
	}
	if st.VPN == "" {
		return fail(fmt.Errorf("в роутере нет подключения с адресом %s: проверь, что пользователь выбран верно", host))
	}
	st.ISP = pickISP(r.ISP, st.VPN, ri.Main, ri.Ifaces)
	if st.ISP == "" && (r.Mode == "all" || remove) && r.ISP != "" {
		return fail(fmt.Errorf("в роутере нет подключения %s", r.ISP))
	}
	target := st.VPN
	if r.Mode != "only" {
		target = st.ISP
	}
	var want desired
	if !remove {
		want = buildDesired(r.list(), lists)
		for _, id := range r.list().Services {
			if _, ok := lists[id]; !ok {
				st.Warn = append(st.Warn, "Сервиса «"+id+"» больше нет в каталоге: он пропущен. Убери его в настройках роутера")
			}
		}
	}
	if target == "" && (len(want.Nets) > 0 || len(want.Domains) > 0) {
		return fail(errors.New("не нашёл подключение к провайдеру: выбери его в настройках роутера"))
	}
	if !keenIfRe.MatchString(target) && target != "" {
		return fail(fmt.Errorf("непонятное имя подключения: %s", target))
	}
	if len(want.Nets) > maxRouterNets {
		st.Warn = append(st.Warn, fmt.Sprintf("Сетей больше %d: лишние не добавлены", maxRouterNets))
		want.Nets = want.Nets[:maxRouterNets]
	}
	if len(want.Domains) > maxRouterDoms {
		st.Warn = append(st.Warn, fmt.Sprintf("Сайтов больше %d: лишние не добавлены", maxRouterDoms))
		want.Domains = want.Domains[:maxRouterDoms]
	}
	if !st.Domains && len(want.Domains) > 0 {
		st.Warn = append(st.Warn, "Прошивка роутера не умеет маршруты по доменам (нужна KeeneticOS 5 или новее): работают только сети и адреса")
		want.Domains = nil
	}
	switch {
	case remove:
	case r.Mode == "only" && ri.Main == st.VPN:
		st.Warn = append(st.Warn, "Основное подключение роутера — каскад, поэтому через него и так идёт всё. Чтобы через каскад шло только выбранное, сделай основным подключение провайдера в «Приоритетах подключений»")
	case r.Mode != "only" && ri.Main != "" && ri.Main != st.VPN:
		st.Warn = append(st.Warn, "Основное подключение роутера — не каскад: через каскад сейчас идёт только то, что направлено в него отдельно")
	}

	var routes json.RawMessage
	if err := k.Get(ctx, "/ip/route", &routes); err != nil {
		return fail(err)
	}
	cmds, keep := planRoutes(want.Nets, target, rawList[keenRoute](routes), r.Applied)
	if st.Domains {
		var groups map[string]keenFqdn
		var raw json.RawMessage
		if err := k.Get(ctx, "/object-group/fqdn", &raw); err != nil {
			return fail(err)
		}
		_ = json.Unmarshal(raw, &groups)
		var dr json.RawMessage
		if err := k.Get(ctx, "/dns-proxy/route", &dr); err != nil {
			return fail(err)
		}
		// Сначала группы: «no object-group» не должен ждать маршрутов, а новые маршруты по
		// доменам появляются после того, как группа заполнена.
		cmds = append(planGroups(groupsOf(want.Domains), target, groups, rawList[keenDNSRoute](dr)), cmds...)
	}
	for i := 0; i < len(cmds); i += cmdsPerRequest {
		part := cmds[i:min(i+cmdsPerRequest, len(cmds))]
		if _, err := k.Run(ctx, part); err != nil {
			r.Applied = mergeApplied(r.Applied, cmds[:i+len(part)])
			_, _ = k.Run(ctx, []string{"system configuration save"})
			return fail(err)
		}
	}
	if len(cmds) > 0 {
		if _, err := k.Run(ctx, []string{"system configuration save"}); err != nil {
			r.Applied = mergeApplied(r.Applied, cmds)
			return fail(err)
		}
	}
	r.Applied = keep
	st.OK = true
	st.NetCount, st.DomCount, st.GroupCount = len(want.Nets), len(want.Domains), len(groupsOf(want.Domains))
	return nil
}

// mergeApplied после сбоя: роутер мог выполнить и часть команд после ошибки, поэтому за панелью
// остаются прежние маршруты и все, что она пыталась добавить. Лишнее уберётся при следующей
// настройке: команда удаления уходит, только если маршрут на роутере есть.
func mergeApplied(old []string, sent []string) []string {
	set := map[string]bool{}
	for _, k := range old {
		set[k] = true
	}
	for _, c := range sent {
		if f := strings.Fields(c); len(f) == 6 && f[0] == "ip" && f[1] == "route" {
			ones, _ := net.IPMask(net.ParseIP(f[3]).To4()).Size()
			set[fmt.Sprintf("%s/%d|%s", f[2], ones, f[4])] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------- панель ----------

func (a *App) routers() *routerStore {
	a.routersOnce.Do(func() {
		a.rstore = &routerStore{path: filepath.Join(a.cfg.State, "panel", "routers.json"), busy: map[string]bool{}}
	})
	return a.rstore
}

func userIPs(state string) map[string]string {
	m := map[string]string{}
	for _, u := range listUsers(state) {
		if u.IP != "" {
			m[u.Name] = u.IP
		}
	}
	return m
}

// exportLists спрашивает у каскада домены и сети нужных сервисов.
func (a *App) exportLists(ctx context.Context, ids []string) (map[string]svcList, error) {
	out := map[string]svcList{}
	if len(ids) == 0 {
		return out, nil
	}
	s, err := a.runCLI(ctx, append([]string{"route", "export"}, ids...)...)
	if err != nil {
		return nil, errors.New(lastLine(s))
	}
	var d struct {
		Services []svcList `json:"services"`
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if json.Unmarshal([]byte(lines[len(lines)-1]), &d) != nil {
		return nil, errors.New("каскад не отдал списки сервисов")
	}
	for _, sv := range d.Services {
		out[sv.ID] = sv
	}
	return out, nil
}

func usedServices(list []Router) []string {
	set := map[string]bool{}
	for _, r := range list {
		for _, id := range r.list().Services {
			set[id] = true
		}
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// syncRouters настраивает роутеры по очереди. ids пусто: все.
func (a *App) syncRouters(ctx context.Context, ids ...string) {
	st := a.routers()
	st.run.Lock()
	defer st.run.Unlock()
	st.mu.Lock()
	list := st.load()
	st.mu.Unlock()
	var todo []Router
	for _, r := range list {
		if len(ids) == 0 || contains(ids, r.ID) {
			todo = append(todo, r)
		}
	}
	if len(todo) == 0 {
		return
	}
	// Сервис могли удалить из каталога: его не спрашиваем, роутер получит остальное и предупреждение.
	known := map[string]bool{}
	for _, s := range a.routerServices(ctx) {
		known[s.ID] = true
	}
	var want []string
	for _, id := range usedServices(todo) {
		if known[id] {
			want = append(want, id)
		}
	}
	lists, lerr := a.exportLists(ctx, want)
	ips := userIPs(a.cfg.State)
	for _, r := range todo {
		st.mu.Lock()
		st.busy[r.ID] = true
		st.mu.Unlock()
		var err error
		cur, ok := st.get(r.ID)
		if !ok {
			continue
		}
		switch {
		case lerr != nil:
			err = lerr
			cur.Status = RStatus{Checked: time.Now().Unix(), Error: "Не удалось получить списки сервисов: " + lerr.Error()}
		case ips[cur.User] == "":
			err = errors.New("пользователь не найден")
			cur.Status = RStatus{Checked: time.Now().Unix(), Error: "Пользователь каскада «" + cur.User + "» не найден: выбери другого"}
		default:
			sctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			err = st.syncRouter(sctx, &cur, ips[cur.User], lists, false)
			cancel()
		}
		if err != nil {
			log.Printf("роутер %s: %v", cur.Name, err)
		}
		st.update(r.ID, func(x *Router) {
			x.Status, x.Applied = cur.Status, cur.Applied
			// Неверный пароль: дальше не стучимся, иначе роутер заблокирует вход.
			if cur.Status.AuthFail {
				x.Paused = true
			}
		})
		st.mu.Lock()
		delete(st.busy, r.ID)
		st.mu.Unlock()
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

var checkChoices = map[int]bool{0: true, 5: true, 15: true, 60: true, 360: true, 1440: true}

// dueRouters: роутеры, которым пора на автопроверку.
func dueRouters(list []Router, busy map[string]bool, now time.Time) []string {
	var ids []string
	for _, r := range list {
		if r.Check <= 0 || r.Paused || busy[r.ID] {
			continue
		}
		if now.Unix()-r.Status.Checked >= int64(r.Check)*60 {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

func (a *App) watchRouters(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			st := a.routers()
			if n++; n%4 == 0 {
				st.run.Lock()
				st.keepSessions(ctx)
				st.run.Unlock()
			}
			st.mu.Lock()
			ids := dueRouters(st.load(), st.busy, now)
			st.mu.Unlock()
			if len(ids) > 0 {
				a.syncRouters(ctx, ids...)
			}
		}
	}
}

type routerView struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	User   string  `json:"user"`
	Host   string  `json:"host"`
	Login  string  `json:"login"`
	Mode   string  `json:"mode"`
	ISP    string  `json:"isp"`
	Domain string  `json:"domain"`
	Check  int     `json:"check"`
	Paused bool    `json:"paused"`
	Direct RList   `json:"direct"`
	Via    RList   `json:"via"`
	Busy   bool    `json:"busy"`
	Status RStatus `json:"status"`
}

func (a *App) routersGet(w http.ResponseWriter, r *http.Request) {
	st := a.routers()
	ips := userIPs(a.cfg.State)
	st.mu.Lock()
	list := st.load()
	views := make([]routerView, 0, len(list))
	for _, x := range list {
		views = append(views, routerView{ID: x.ID, Name: x.Name, User: x.User, Host: ips[x.User], Login: x.Login,
			Mode: x.Mode, ISP: x.ISP, Domain: x.Domain, Check: x.Check, Paused: x.Paused, Direct: x.Direct, Via: x.Via, Busy: st.busy[x.ID], Status: x.Status})
	}
	st.mu.Unlock()
	type user struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
	}
	users := []user{}
	for _, u := range listUsers(a.cfg.State) {
		users = append(users, user{u.Name, u.IP})
	}
	writeJSON(w, map[string]any{"routers": views, "users": users, "services": a.routerServices(r.Context()), "maxDomains": maxRouterDoms, "maxNets": maxRouterNets})
}

type svcName struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Domains int    `json:"domains"`
	Nets    int    `json:"nets"`
	Updated int64  `json:"updated"`
}

// routerServices: сервисы, которые можно выбрать для роутера, с размерами списков. YouTube первым.
func (a *App) routerServices(ctx context.Context) []svcName {
	st := a.routers()
	st.svcMu.Lock()
	defer st.svcMu.Unlock()
	if st.svc != nil && time.Since(st.svcAt) < 2*time.Minute {
		return st.svc
	}
	out := []svcName{{ID: "youtube", Name: "YouTube"}}
	s, err := a.runCLI(ctx, "route", "json")
	if err != nil {
		return out
	}
	defer func() { st.svc, st.svcAt = out, time.Now() }()
	var d struct {
		Services []svcName `json:"services"`
		YT       int       `json:"ytRouterDomains"`
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if json.Unmarshal([]byte(lines[len(lines)-1]), &d) == nil {
		out[0].Domains, out[0].Updated = d.YT, 1
		out = append(out, d.Services...)
	}
	return out
}

// forgetServices: каталог изменился, роутерам нужен свежий список сервисов.
func (a *App) forgetServices() {
	st := a.routers()
	st.svcMu.Lock()
	st.svc = nil
	st.svcMu.Unlock()
}

func cleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > max || !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return "", false
		}
	}
	return s, true
}

func cleanRList(l RList, known map[string]bool) (RList, string) {
	out := RList{Services: []string{}, Custom: []string{}}
	seen := map[string]bool{}
	for _, id := range l.Services {
		if !known[id] {
			return out, "неизвестный сервис: " + id
		}
		if !seen[id] {
			seen[id] = true
			out.Services = append(out.Services, id)
		}
	}
	if len(l.Custom) > maxCustom {
		return out, fmt.Sprintf("своих адресов не больше %d", maxCustom)
	}
	for _, c := range l.Custom {
		if strings.TrimSpace(c) == "" {
			continue
		}
		v, ok := cleanEntry(c)
		if !ok {
			return out, "Не понял адрес «" + strings.TrimSpace(c) + "». Нужен сайт, IP-адрес или подсеть, например gosuslugi.ru или 109.207.0.0/20"
		}
		if !seen["c:"+v] {
			seen["c:"+v] = true
			out.Custom = append(out.Custom, v)
		}
	}
	return out, ""
}

func newRouterID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *App) routerSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		User     string `json:"user"`
		Login    string `json:"login"`
		Password string `json:"password"`
		Mode     string `json:"mode"`
		ISP      string `json:"isp"`
		Domain   string `json:"domain"`
		Check    int    `json:"check"`
		Direct   RList  `json:"direct"`
		Via      RList  `json:"via"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil {
		writeErr(w, http.StatusBadRequest, "неверный запрос")
		return
	}
	name, ok := cleanText(req.Name, 40)
	if !ok {
		writeErr(w, http.StatusBadRequest, "Укажи название роутера, до 40 знаков")
		return
	}
	if userIPs(a.cfg.State)[req.User] == "" {
		writeErr(w, http.StatusBadRequest, "Выбери пользователя каскада, через которого подключён роутер")
		return
	}
	if !keenLoginRe.MatchString(req.Login) {
		writeErr(w, http.StatusBadRequest, "Укажи логин пользователя Keenetic: латинские буквы, цифры, точка, дефис")
		return
	}
	if req.Password != "" {
		if _, ok := cleanText(req.Password, 128); !ok {
			writeErr(w, http.StatusBadRequest, "Пароль не подходит")
			return
		}
	}
	if req.Mode != "all" && req.Mode != "only" {
		writeErr(w, http.StatusBadRequest, "неверный режим")
		return
	}
	if req.ISP != "" && !keenIfRe.MatchString(req.ISP) {
		writeErr(w, http.StatusBadRequest, "неверное подключение провайдера")
		return
	}
	req.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Domain)), ".")
	if req.Domain != "" && !domainRe.MatchString(req.Domain) {
		writeErr(w, http.StatusBadRequest, "Имя KeenDNS должно быть вида home.keenetic.pro")
		return
	}
	if !checkChoices[req.Check] {
		writeErr(w, http.StatusBadRequest, "неверный интервал автопроверки")
		return
	}
	known := map[string]bool{}
	for _, s := range a.routerServices(r.Context()) {
		known[s.ID] = true
	}
	direct, msg := cleanRList(req.Direct, known)
	if msg == "" {
		var via RList
		via, msg = cleanRList(req.Via, known)
		req.Via = via
	}
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	st := a.routers()
	st.mu.Lock()
	list := st.load()
	idx := -1
	if req.ID != "" {
		for i := range list {
			if list[i].ID == req.ID {
				idx = i
			}
		}
		if idx < 0 {
			st.mu.Unlock()
			writeErr(w, http.StatusNotFound, "роутер не найден")
			return
		}
	}
	for i, x := range list {
		if i != idx && x.User == req.User {
			st.mu.Unlock()
			writeErr(w, http.StatusConflict, "Этот пользователь уже занят роутером «"+x.Name+"»")
			return
		}
	}
	if idx < 0 {
		if req.Password == "" {
			st.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "Укажи пароль пользователя Keenetic")
			return
		}
		if len(list) >= 20 {
			st.mu.Unlock()
			writeErr(w, http.StatusConflict, "роутеров уже 20")
			return
		}
		list = append(list, Router{ID: newRouterID(), Applied: []string{}})
		idx = len(list) - 1
	}
	x := &list[idx]
	x.Name, x.User, x.Login, x.Mode, x.ISP, x.Domain, x.Check, x.Direct, x.Via = name, req.User, req.Login, req.Mode, req.ISP, req.Domain, req.Check, direct, req.Via
	x.Paused = false
	if req.Password != "" {
		x.Password = req.Password
	}
	id := x.ID
	st.busy[id] = true
	err := st.save(list)
	st.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "не удалось сохранить")
		return
	}
	go a.syncRouters(context.Background(), id)
	writeJSON(w, map[string]string{"id": id})
}

func (a *App) routerSync(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st := a.routers()
	if _, ok := st.get(id); !routerIDRe.MatchString(id) || !ok {
		writeErr(w, http.StatusNotFound, "роутер не найден")
		return
	}
	st.update(id, func(x *Router) { x.Paused = false })
	st.mu.Lock()
	st.busy[id] = true
	st.mu.Unlock()
	go a.syncRouters(context.Background(), id)
	writeJSON(w, map[string]bool{"ok": true})
}

// routerDelete убирает из роутера всё, что туда добавила панель, и забывает роутер.
// keep=1: забыть, не трогая роутер (например, если он уже недоступен).
func (a *App) routerDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st := a.routers()
	cur, ok := st.get(id)
	if !routerIDRe.MatchString(id) || !ok {
		writeErr(w, http.StatusNotFound, "роутер не найден")
		return
	}
	if r.URL.Query().Get("keep") != "1" {
		st.run.Lock()
		ip := userIPs(a.cfg.State)[cur.User]
		var err error
		if ip == "" {
			err = errors.New("пользователь каскада для роутера не найден")
		} else {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
			err = st.syncRouter(ctx, &cur, ip, nil, true)
			cancel()
		}
		st.run.Unlock()
		if err != nil {
			writeErr(w, http.StatusConflict, "Не удалось убрать маршруты из роутера: "+err.Error())
			return
		}
	}
	st.dropSession(id)
	st.mu.Lock()
	list := st.load()
	out := list[:0]
	for _, x := range list {
		if x.ID != id {
			out = append(out, x)
		}
	}
	err := st.save(out)
	st.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "не удалось сохранить")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
