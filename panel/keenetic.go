package main

// Клиент интерфейса управления Keenetic (RCI). Панель ходит в роутер по туннелю каскада,
// на его внутренний адрес, так же как веб-страница роутера: вход через /auth,
// команды командной строки через POST /rci/ с полями "parse".

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

var (
	errKeenAuth      = errors.New("роутер не принял логин или пароль. Если пароль верный, вход мог временно заблокироваться после нескольких неудачных попыток: подожди 15 минут")
	errKeenForbidden = errors.New("роутер не пускает в веб-интерфейс через подключение к каскаду (код 403)")
	errKeenHTTPS     = errors.New("Роутер пускает в веб-интерфейс через туннель только по HTTPS и по своему имени. Укажи у роутера в панели имя KeenDNS (в Keenetic: «Доменное имя»), а в «Межсетевом экране» для подключения к каскаду разреши TCP, источник 10.87.1.1, порт назначения 443")
)

type keenClient struct {
	base  string
	login string
	pass  string
	hc    *http.Client
}

// keenTarget: куда ходить. dial — адрес, к которому на самом деле подключаться: по имени
// KeenDNS роутер отвечает только с этим именем в TLS (SNI), а соединение должно идти по туннелю.
type keenTarget struct {
	base string
	dial string
}

func newKeenClient(t keenTarget, login, pass string, timeout time.Duration) *keenClient {
	jar, _ := cookiejar.New(nil)
	d := &net.Dialer{Timeout: 6 * time.Second}
	dial := d.DialContext
	if t.dial != "" {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, network, net.JoinHostPort(t.dial, port))
		}
	}
	return &keenClient{base: strings.TrimRight(t.base, "/"), login: login, pass: pass,
		hc: &http.Client{Timeout: timeout, Jar: jar,
			// Роутер внутри туннеля: прокси из окружения сюда не нужен. Сертификат не проверяется:
			// по IP он у Keenetic самоподписанный, а адрес 10.87.1.x в туннеле может быть только
			// у роутера с ключом этого пользователя каскада.
			Transport: &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
				DialContext:         dial,
				TLSHandshakeTimeout: 8 * time.Second,
				// Без постквантового ключа (X25519MLKEM768): с ним первое сообщение TLS весит
				// ~1500 байт и не помещается в один пакет туннеля, а Keenetic ищет имя сайта
				// в первом пакете и иначе молча отбрасывает соединение. P-384 и P-521 нужны:
				// без них Keenetic отвечает handshake failure. Ключ в приветствии один (X25519),
				// остальные группы добавляют по 2 байта.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
					CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}},
			// Роутер не должен уводить панель на другой адрес.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func keenHash(login, realm, challenge, pass string) string {
	m := md5.Sum([]byte(login + ":" + realm + ":" + pass))
	s := sha256.Sum256([]byte(challenge + hex.EncodeToString(m[:])))
	return hex.EncodeToString(s[:])
}

func (k *keenClient) do(ctx context.Context, method, path string, body any) (int, http.Header, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, resp.Header, b, err
}

func (k *keenClient) Login(ctx context.Context) error {
	code, h, _, err := k.do(ctx, http.MethodGet, "/auth", nil)
	if err != nil {
		return err
	}
	if code == http.StatusOK {
		return nil
	}
	realm, ch := h.Get("X-NDM-Realm"), h.Get("X-NDM-Challenge")
	if code == http.StatusForbidden {
		return errKeenForbidden
	}
	if code != http.StatusUnauthorized || (realm == "" || ch == "") && !offersNDW4(h) {
		return fmt.Errorf("по этому адресу отвечает не Keenetic (код %d)", code)
	}
	// KeeneticOS 5.2 входит по новой схеме x-ndw4-interactive (Argon2id и SHA3). Пароль,
	// заданный на такой прошивке, старая схема может уже не принимать. Отказ новой схемы
	// не повторяется старой: это была бы вторая неудачная попытка для защиты от подбора.
	if offersNDW4(h) {
		err := k.loginNDW4(ctx)
		if !errors.Is(err, errNDW4NotStarted) {
			return err
		}
		if code, h, _, err = k.do(ctx, http.MethodGet, "/auth", nil); err != nil {
			return err
		}
		realm, ch = h.Get("X-NDM-Realm"), h.Get("X-NDM-Challenge")
		if code != http.StatusUnauthorized || realm == "" || ch == "" {
			return fmt.Errorf("по этому адресу отвечает не Keenetic (код %d)", code)
		}
	}
	code, _, _, err = k.do(ctx, http.MethodPost, "/auth",
		map[string]string{"login": k.login, "password": keenHash(k.login, realm, ch, k.pass)})
	if err != nil {
		return err
	}
	if code < 200 || code > 299 {
		return errKeenAuth
	}
	return nil
}

var errNDW4NotStarted = errors.New("роутер не начал вход по схеме x-ndw4")

func offersNDW4(h http.Header) bool {
	for _, v := range h.Values("Www-Authenticate") {
		if strings.Contains(strings.ToLower(v), "x-ndw4-interactive") {
			return true
		}
	}
	return false
}

// ndw4Fields читает шаг входа из заголовка X-NDM-Data (base64 от JSON).
func ndw4Fields(code int, h http.Header) (map[string]json.RawMessage, error) {
	if code != http.StatusUnauthorized && (code < 200 || code > 299) {
		return nil, errKeenAuth
	}
	enc := h.Get("X-NDM-Data")
	if enc == "" {
		return nil, errNDW4NotStarted
	}
	raw, err := b64(enc)
	if err != nil {
		return nil, errKeenAuth
	}
	f := map[string]json.RawMessage{}
	if json.Unmarshal(raw, &f) != nil {
		return nil, errKeenAuth
	}
	for _, key := range []string{"error", "e"} {
		if v, ok := f[key]; ok {
			var t string
			if json.Unmarshal(v, &t) != nil || t != "" {
				return nil, errKeenAuth
			}
		}
	}
	return f, nil
}

func b64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func hmacSHA3(key []byte, msg string) []byte {
	m := hmac.New(func() hash.Hash { return sha3.New512() }, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// ndw4Num: число из шага входа и его запись как есть (она входит в подписываемое сообщение).
func ndw4Num(raw json.RawMessage, lo, hi uint64) (string, uint32, bool) {
	t := strings.Trim(string(raw), `"`)
	n, err := strconv.ParseUint(t, 10, 32)
	if err != nil || n < lo || n > hi {
		return "", 0, false
	}
	return t, uint32(n), true
}

type ndw4Keys struct{ client, stored, server []byte }

func ndw4Derive(pass string, salt []byte, iter, mem uint32) ndw4Keys {
	salted := argon2.IDKey([]byte(pass), salt, iter, mem, 1, 64)
	client := hmacSHA3(salted, "NDW4 Interactive Client Key")
	st := sha3.Sum512(client)
	return ndw4Keys{client: client, stored: st[:], server: hmacSHA3(salted, "NDW4 Interactive Server Key")}
}

func (k ndw4Keys) proof(msg string) string {
	m := hmacSHA3(k.stored, msg)
	out := make([]byte, len(k.client))
	for i := range out {
		out[i] = k.client[i] ^ m[i]
	}
	return base64.StdEncoding.EncodeToString(out)
}

// loginNDW4: вход по схеме x-ndw4-interactive. Роутер присылает соль и параметры Argon2id,
// панель доказывает знание пароля, роутер подписью доказывает, что пароль знает и он.
func (k *keenClient) loginNDW4(ctx context.Context) error {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return err
	}
	cn := base64.StdEncoding.EncodeToString(nb)
	code, h, _, err := k.do(ctx, http.MethodPost, "/auth", map[string]string{"login": k.login, "nonce": cn})
	if err != nil {
		return err
	}
	f, err := ndw4Fields(code, h)
	if err != nil {
		return err
	}
	var saltB64, nonce string
	if json.Unmarshal(f["salt"], &saltB64) != nil || json.Unmarshal(f["nonce"], &nonce) != nil || !strings.HasPrefix(nonce, cn) {
		return errKeenAuth
	}
	iterS, iter, ok1 := ndw4Num(f["iter"], 1, 64)
	memS, mem, ok2 := ndw4Num(f["memcost"], 8, 262144)
	salt, err := b64(saltB64)
	if !ok1 || !ok2 || err != nil || len(salt) != 16 {
		return errKeenAuth
	}
	keys := ndw4Derive(k.pass, salt, iter, mem)
	msg := fmt.Sprintf("login1=%s,nonce1=%s;iter2=%s,memcost2=%s,nonce2=%s,salt2=%s;login3=%s,nonce3=%s",
		k.login, cn, iterS, memS, nonce, saltB64, k.login, nonce)
	code, h, _, err = k.do(ctx, http.MethodPost, "/auth", map[string]string{"login": k.login, "nonce": nonce, "proof": keys.proof(msg)})
	if err != nil {
		return err
	}
	f, err = ndw4Fields(code, h)
	if err != nil {
		if errors.Is(err, errNDW4NotStarted) {
			return errKeenAuth
		}
		return err
	}
	var sigB64 string
	sig, serr := []byte(nil), error(nil)
	if json.Unmarshal(f["signature"], &sigB64) == nil {
		sig, serr = b64(sigB64)
	}
	if sigB64 == "" || serr != nil || !hmac.Equal(sig, hmacSHA3(keys.server, msg)) {
		return errKeenAuth
	}
	code, h, _, err = k.do(ctx, http.MethodPost, "/auth", map[string]string{"login": k.login, "nonce": nonce,
		"signature-proof": keys.proof(msg + ";signature4=" + sigB64)})
	if err != nil {
		return err
	}
	if code < 200 || code > 299 {
		return errKeenAuth
	}
	if h.Get("X-NDM-Data") != "" {
		if _, err := ndw4Fields(code, h); err != nil {
			return errKeenAuth
		}
	}
	return nil
}

// Alive: роутер ещё помнит сессию этого клиента. Не вход: на неверную сессию ответит 401.
func (k *keenClient) Alive(ctx context.Context) bool {
	code, _, _, err := k.do(ctx, http.MethodGet, "/auth", nil)
	return err == nil && code == http.StatusOK
}

// keenConnect входит в роутер по первому адресу, который ответил: по имени KeenDNS, по HTTPS, по HTTP.
// Keenetic с «ip http security-level public ssl» по HTTP через внешнее подключение отвечает 403.
func keenConnect(ctx context.Context, targets []keenTarget, login, pass string, timeout time.Duration) (*keenClient, error) {
	var first, byName error
	name := ""
	forbidden := false
	for _, t := range targets {
		k := newKeenClient(t, login, pass, timeout)
		err := k.Login(ctx)
		if err == nil {
			return k, nil
		}
		if errors.Is(err, errKeenAuth) {
			return nil, err
		}
		if t.dial != "" {
			byName, name = err, strings.TrimPrefix(t.base, "https://")
			continue
		}
		if errors.Is(err, errKeenForbidden) {
			forbidden = true
			continue
		}
		var ne net.Error
		if first == nil || (errors.As(first, &ne) && !errors.As(err, &ne)) {
			first = err
		}
	}
	if byName != nil {
		return nil, fmt.Errorf("Вход по имени %s не удался: %s. Проверь имя KeenDNS и что роутер пускает в веб-интерфейс по HTTPS", name, netReason(byName))
	}
	if forbidden {
		return nil, errKeenHTTPS
	}
	return nil, first
}

// netReason: понятная причина сетевой ошибки и, для защищённого соединения, её точный текст.
func netReason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	var ne net.Error
	switch {
	case errors.Is(err, errKeenForbidden):
		return "роутер ответил «доступ запрещён» (403)"
	case errors.As(err, &ne) && ne.Timeout():
		return "роутер не ответил вовремя"
	case strings.Contains(s, "connection refused"):
		return "роутер отклонил соединение"
	case strings.Contains(s, "connection reset"), strings.Contains(s, "EOF"):
		return "роутер оборвал соединение"
	case strings.Contains(s, "tls"), strings.Contains(s, "x509"), strings.Contains(s, "handshake"):
		return "не получилось защищённое соединение (" + s + ")"
	}
	return s
}

func (k *keenClient) Get(ctx context.Context, path string, v any) error {
	code, _, b, err := k.do(ctx, http.MethodGet, "/rci"+path, nil)
	if err != nil {
		return err
	}
	if code == http.StatusUnauthorized {
		return errKeenAuth
	}
	if code != http.StatusOK {
		return fmt.Errorf("роутер ответил кодом %d на %s", code, path)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("непонятный ответ роутера на %s", path)
	}
	return nil
}

// Run выполняет команды командной строки роутера и возвращает первую ошибку, о которой он сообщил,
// и сколько команд перед ней прошло.
func (k *keenClient) Run(ctx context.Context, cmds []string) (int, error) {
	if len(cmds) == 0 {
		return 0, nil
	}
	body := make([]map[string]string, len(cmds))
	for i, c := range cmds {
		body[i] = map[string]string{"parse": c}
	}
	code, _, b, err := k.do(ctx, http.MethodPost, "/rci/", body)
	if err != nil {
		return 0, err
	}
	if code == http.StatusUnauthorized {
		return 0, errKeenAuth
	}
	if code != http.StatusOK {
		return 0, fmt.Errorf("роутер ответил кодом %d на команды", code)
	}
	var res []json.RawMessage
	if json.Unmarshal(b, &res) != nil {
		return 0, errors.New("непонятный ответ роутера на команды")
	}
	for i, r := range res {
		if msg := rciError(r); msg != "" && i < len(cmds) {
			return i, fmt.Errorf("роутер не выполнил «%s»: %s", cmds[i], msg)
		}
	}
	return len(cmds), nil
}

// rciError ищет в ответе на команду сообщение со статусом error.
func rciError(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	var walk func(any) string
	walk = func(x any) string {
		switch t := x.(type) {
		case map[string]any:
			if s, _ := t["status"].(string); s == "error" {
				m, _ := t["message"].(string)
				if m == "" {
					m = "ошибка"
				}
				return m
			}
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if m := walk(t[k]); m != "" {
					return m
				}
			}
		case []any:
			for _, e := range t {
				if m := walk(e); m != "" {
					return m
				}
			}
		}
		return ""
	}
	return walk(v)
}

// ---------- сведения о роутере ----------

type keenIface struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Address     string `json:"address"`
	Connected   string `json:"connected"`
	State       string `json:"state"`
	Global      bool   `json:"global"`
	DefaultGw   bool   `json:"defaultgw"`
	Priority    int    `json:"priority"`
}

// /show/interface отдаёт словарь по номерам интерфейсов, на некоторых прошивках список.
func parseIfaces(b json.RawMessage) []keenIface {
	var out []keenIface
	var m map[string]keenIface
	if json.Unmarshal(b, &m) == nil {
		for id, it := range m {
			if it.ID == "" {
				it.ID = id
			}
			out = append(out, it)
		}
	} else {
		_ = json.Unmarshal(b, &out)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var verRe = regexp.MustCompile(`\d+`)

// keenMajor: первая цифра версии KeeneticOS, 0 если не удалось понять.
func keenMajor(title, release string) int {
	for _, s := range []string{title, release} {
		if m := verRe.FindString(s); m != "" {
			n, _ := strconv.Atoi(m)
			return n
		}
	}
	return 0
}

type keenRoute struct {
	Network   string `json:"network"`
	Host      string `json:"host"`
	Mask      string `json:"mask"`
	Interface string `json:"interface"`
}

type keenFqdn struct {
	Include []struct {
		Address string `json:"address"`
	} `json:"include"`
}

type keenDNSRoute struct {
	Group     string `json:"group"`
	Interface string `json:"interface"`
}
