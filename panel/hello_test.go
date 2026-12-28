package main

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Размер первого сообщения TLS от панели. Keenetic по HTTPS разбирает имя сайта (SNI) в первом
// пакете соединения: если сообщение больше одного пакета, роутер его молча отбрасывает.
func helloSize(t *testing.T, domain string) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- -1
			return
		}
		defer c.Close()
		h := make([]byte, 5)
		if _, err := io.ReadFull(c, h); err != nil {
			got <- -1
			return
		}
		got <- 5 + int(h[3])<<8 | int(h[4])
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	k := newKeenClient(keenTarget{base: "https://" + domain + ":" + port, dial: "127.0.0.1"}, "x", "y", time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = k.Login(ctx) }()
	return <-got
}

// От 512 байт (на 256–511 Keenetic зависает) до одного пакета туннеля (MSS 1240).
func TestClientHelloSize(t *testing.T) {
	for _, d := range []string{"a.keenetic.io", "alkov.keenetic.pro", strings.Repeat("x", 60) + ".keenetic.pro"} {
		n := helloSize(t, d)
		t.Logf("%s: ClientHello %d байт", d, n)
		if n < 512 || n > 1000 {
			t.Fatalf("%s: ClientHello %d байт, нужно от 512 до 1000", d, n)
		}
	}
}
