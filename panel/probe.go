package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// probe: проверка сайта для автоподбора способа обхода YouTube.
// Начало соединения как у современных браузеров и приложений: TLS 1.3 с обменом ключами
// X25519MLKEM768 и HTTP/2. Такое приветствие длиннее одного пакета, как у приложения YouTube.
// Вывод как у curl -w '%{http_code} %{time_total}': код ответа и время в секундах.
// Любой ответ сервера считается успехом: важно, что соединение не заглушили.
func cmdProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	timeout := fs.Duration("timeout", 4*time.Second, "предел времени")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "использование: probe [-timeout 4s] https://адрес/")
		os.Exit(2)
	}
	code, took, err := probeURL(fs.Arg(0), *timeout)
	if err != nil {
		fmt.Printf("000 %.3f\n", took.Seconds())
		os.Exit(1)
	}
	fmt.Printf("%d %.3f\n", code, took.Seconds())
}

func probeURL(url string, timeout time.Duration) (int, time.Duration, error) {
	return probeURLWith(url, timeout, nil)
}

func probeURLWith(url string, timeout time.Duration, roots *x509.CertPool) (int, time.Duration, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			RootCAs:          roots,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, time.Since(start), err
	}
	req.Header.Set("User-Agent", "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3 like Mac OS X)")
	resp, err := (&http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return 0, time.Since(start), err
	}
	defer resp.Body.Close()
	if _, err := io.CopyN(io.Discard, resp.Body, 64<<10); err != nil && err != io.EOF {
		return 0, time.Since(start), err
	}
	return resp.StatusCode, time.Since(start), nil
}
