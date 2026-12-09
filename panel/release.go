package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// release-asset: последний выпуск программы на GitHub и нужный файл из него.
// Нужен awg-cascade для обновления программ обхода: разбирать JSON в bash ненадёжно.
// Вывод одной строкой через табуляцию: тег, имя файла, адрес, sha256 из сведений GitHub.
// Без контрольной суммы файл не обновляется, поэтому её отсутствие считается ошибкой.

var (
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$`)
	relTagRe  = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]{0,40}$`)
	sha256Re  = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
	assetName = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,120}$`)
)

type ghAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

type ghRelease struct {
	Tag        string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []ghAsset `json:"assets"`
}

func cmdReleaseAsset(args []string) {
	fs := flag.NewFlagSet("release-asset", flag.ExitOnError)
	repo := fs.String("repo", "", "владелец/репозиторий")
	pattern := fs.String("asset", "", "регулярное выражение для имени файла")
	_ = fs.Parse(args)
	api := os.Getenv("AWGC_GH_API")
	if api == "" {
		api = "https://api.github.com"
	}
	line, err := releaseAsset(api, *repo, *pattern, 20*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(line)
}

func releaseAsset(api, repo, pattern string, timeout time.Duration) (string, error) {
	if !repoRe.MatchString(repo) || strings.Contains(repo, "..") {
		return "", fmt.Errorf("неверный репозиторий: %q", repo)
	}
	re, err := regexp.Compile(pattern)
	if err != nil || pattern == "" {
		return "", fmt.Errorf("неверный шаблон файла: %q", pattern)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(api, "/")+"/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "FineVPS-panel/"+version)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub не ответил")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub ответил ошибкой %d", resp.StatusCode)
	}
	var rel ghRelease
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel) != nil {
		return "", fmt.Errorf("GitHub прислал непонятный ответ")
	}
	if rel.Draft || rel.Prerelease || !relTagRe.MatchString(rel.Tag) {
		return "", fmt.Errorf("у выпуска неверный тег: %q", rel.Tag)
	}
	for _, a := range rel.Assets {
		if !re.MatchString(a.Name) {
			continue
		}
		if !assetName.MatchString(a.Name) || !(strings.HasPrefix(a.URL, "https://") || strings.HasPrefix(a.URL, "http://")) ||
			strings.ContainsAny(a.URL, " \t\n'\"") {
			return "", fmt.Errorf("у файла %q неверное имя или адрес", a.Name)
		}
		m := sha256Re.FindStringSubmatch(a.Digest)
		if m == nil {
			return "", fmt.Errorf("GitHub не сообщил контрольную сумму файла %s", a.Name)
		}
		return strings.Join([]string{rel.Tag, a.Name, a.URL, m[1]}, "\t"), nil
	}
	return "", fmt.Errorf("в выпуске %s нет нужного файла", rel.Tag)
}
