package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReleaseAsset(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	body := map[string]string{
		"/repos/bol-van/zapret2/releases/latest": `{"tag_name":"v1.0.9","assets":[
			{"name":"zapret2-v1.0.9.zip","browser_download_url":"https://x/z.zip","digest":"sha256:` + sum + `"},
			{"name":"zapret2-v1.0.9.tar.gz","browser_download_url":"https://github.com/d/zapret2-v1.0.9.tar.gz","digest":"sha256:` + sum + `"}]}`,
		"/repos/a/nodigest/releases/latest": `{"tag_name":"v1","assets":[{"name":"f.tar.gz","browser_download_url":"https://x/f","digest":null}]}`,
		"/repos/a/pre/releases/latest":      `{"tag_name":"v2","prerelease":true,"assets":[]}`,
		"/repos/a/badtag/releases/latest":   `{"tag_name":"v1; rm -rf /","assets":[]}`,
		"/repos/a/badurl/releases/latest":   `{"tag_name":"v1","assets":[{"name":"f.tar.gz","browser_download_url":"https://x/f 'y","digest":"sha256:` + sum + `"}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := body[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()
	line, err := releaseAsset(srv.URL, "bol-van/zapret2", `^zapret2-v[0-9.]+\.tar\.gz$`, 2*time.Second)
	if err != nil || line != "v1.0.9\tzapret2-v1.0.9.tar.gz\thttps://github.com/d/zapret2-v1.0.9.tar.gz\t"+sum {
		t.Fatalf("%q %v", line, err)
	}
	for _, c := range []struct{ repo, pat, want string }{
		{"a/nodigest", `\.tar\.gz$`, "контрольную сумму"},
		{"a/pre", `x`, "неверный тег"},
		{"a/badtag", `x`, "неверный тег"},
		{"a/badurl", `\.tar\.gz$`, "неверное имя или адрес"},
		{"a/missing", `x`, "ошибкой 404"},
		{"bol-van/zapret2", `\.deb$`, "нет нужного файла"},
		{"../x", `x`, "неверный репозиторий"},
		{"a/b", ``, "неверный шаблон"},
	} {
		if _, err := releaseAsset(srv.URL, c.repo, c.pat, 2*time.Second); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.repo, err)
		}
	}
}
