package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// Размер первого сообщения TLS от панели. Keenetic по HTTPS разбирает имя сайта (SNI) в первом
// пакете соединения: если сообщение больше одного пакета, роутер его молча отбрасывает.
func helloSize(t *testing.T) int {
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
	k := newKeenClient(keenTarget{base: "https://alkov.keenetic.pro:" + port, dial: "127.0.0.1"}, "x", "y", time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = k.Login(ctx) }()
	return <-got
}

func TestClientHelloFitsOnePacket(t *testing.T) {
	n := helloSize(t)
	t.Logf("ClientHello: %d байт", n)
	if n <= 0 || n > 1000 {
		t.Fatalf("ClientHello %d байт: не помещается в один пакет туннеля (MSS 1240)", n)
	}
}
