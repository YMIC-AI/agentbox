package boxd

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
)

// startProxy 起只用 Proxy 的服务端与客户端，box 那边用 httptest 代替：请求经 serveHandler 转回 h。
func startProxy(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := &Server{}
	g := grpc.NewServer(authInterceptors("k")...)
	s.Register(g)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go g.Serve(ln)
	c, err := Dial(ln.Addr().String(), "k", nil, errDown)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	box := httptest.NewServer(s.serveHandler(func(id uint64) error {
		go c.proxy(ctx, id, h)
		return nil
	}))
	t.Cleanup(func() {
		box.Close()
		cancel()
		c.Close()
		g.Stop()
	})
	return box
}

func TestProxy(t *testing.T) {
	release := make(chan struct{})
	box := startProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Len", r.Header.Get("Content-Length"))
			w.Header().Set("X-Query", r.URL.RawQuery)
			w.WriteHeader(http.StatusCreated)
			w.Write(b)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Write([]byte("data: first\n\n"))
			<-release
			w.Write([]byte("data: second\n\n"))
		case "/abort":
			w.Write([]byte("partial"))
			panic(http.ErrAbortHandler)
		case "/reject":
			http.Error(w, "nope", http.StatusUnauthorized)
		}
	}))

	big := bytes.Repeat([]byte("0123456789abcdef"), 300<<10) // ~4.8MB，超过单条消息的默认上限
	resp, err := http.Post(box.URL+"/echo?a=1", "application/octet-stream", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || !bytes.Equal(got, big) || resp.Header.Get("X-Query") != "a=1" || resp.Header.Get("X-Len") == "" {
		t.Fatalf("echo: %d len %d %v", resp.StatusCode, len(got), resp.Header)
	}

	resp, err = http.Get(box.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	line := make([]byte, len("data: first\n\n"))
	if _, err := io.ReadFull(resp.Body, line); err != nil || string(line) != "data: first\n\n" {
		t.Fatalf("first event not flushed: %q %v", line, err)
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(rest) != "data: second\n\n" {
		t.Fatalf("rest: %q", rest)
	}

	resp, err = http.Get(box.URL + "/abort")
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("aborted response read cleanly")
	}

	resp, err = http.Post(box.URL+"/reject", "text/plain", strings.NewReader(strings.Repeat("x", 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reject: %d", resp.StatusCode)
	}
}

// 客户端没来取（调用已结束、连接断了）时回 502，不卡住 box 里的请求。
func TestProxyUnclaimed(t *testing.T) {
	s := &Server{}
	box := httptest.NewServer(s.serveHandler(func(uint64) error { return io.ErrClosedPipe }))
	defer box.Close()
	start := time.Now()
	resp, err := http.Get(box.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || time.Since(start) > time.Second {
		t.Fatalf("unclaimed: %d after %v", resp.StatusCode, time.Since(start))
	}
}
