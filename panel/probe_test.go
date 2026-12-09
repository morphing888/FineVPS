package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeURL(t *testing.T) {
	var hello *tls.ClientHelloInfo
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(make([]byte, 100<<10))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { hello = h; return nil, nil }}
	srv.StartTLS()
	defer srv.Close()
	// Сертификат тестового сервера самоподписанный: передаём его как доверенный.
	code, took, err := probeURLWith(srv.URL+"/x", 3*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	if err != nil || code != 404 || took <= 0 {
		t.Fatalf("код %d, ошибка %v", code, err)
	}
	if hello == nil || len(hello.SupportedCurves) == 0 || hello.SupportedCurves[0] != tls.X25519MLKEM768 {
		t.Fatalf("обмен ключами: %+v", hello)
	}

	// Заглушённое соединение: сервер принимает TCP и молчит.
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	start := time.Now()
	if _, _, err := probeURL("https://"+ln.Addr().String()+"/", 500*time.Millisecond); err == nil {
		t.Fatal("молчащий сервер принят за рабочий")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("предел времени не соблюдён")
	}
}
