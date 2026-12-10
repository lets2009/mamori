package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// 管理画面のポートがふさがっていても落ちず、空いたら開く。
func TestServeWithRetryWaitsForThePort(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := busy.Addr().String()
	srv := &http.Server{Addr: addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { serveWithRetry(ctx, "テスト", srv.ListenAndServe, 20*time.Millisecond); close(done) }()

	time.Sleep(80 * time.Millisecond) // ふさがっている間、やり直し続けている（戻ってこない）
	select {
	case <-done:
		t.Fatal("ポートがふさがっている間にあきらめた")
	default:
	}
	busy.Close()
	ok := false
	for range 100 {
		if resp, err := http.Get("http://" + addr + "/"); err == nil {
			resp.Body.Close()
			ok = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ok {
		t.Fatal("ポートが空いても開かなかった")
	}
	srv.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("止めても戻ってこない")
	}
}
