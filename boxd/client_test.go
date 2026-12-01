package boxd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ymic-ai/agentbox/sandbox"
)

var errDown = errors.New("test: down")

type uids struct {
	mu sync.Mutex
	m  map[string]int
}

func (u *uids) ClaimUID(_ context.Context, p string, base, _ int) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[string]int{}
	}
	if _, ok := u.m[p]; !ok {
		u.m[p] = base + len(u.m)
	}
	return u.m[p], nil
}

func start(t *testing.T) *Client {
	t.Helper()
	root := t.TempDir()
	sb := sandbox.New(sandbox.Config{Root: root, SpillDir: ".spill", Log: slog.Default()})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewServer(sb, root, Options{}).Serve(ctx, ln, "test", time.Second)
	}()
	c, err := Dial(ln.Addr().String(), "test", &uids{}, errDown)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetAgent(context.Background(), sandbox.Agent{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		cancel()
		<-done
		sb.Close()
	})
	return c
}

func TestErrors(t *testing.T) {
	ctx := context.Background()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	down, err := Dial(addr, "x", &uids{}, errDown)
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	if _, err := down.Run(ctx, sandbox.Request{User: "u1", Argv: []string{"true"}}); !errors.Is(err, errDown) {
		t.Fatalf("down: %v", err)
	}
	if err := down.SetAgent(ctx, sandbox.Agent{Master: "u1"}); err != nil {
		t.Fatalf("set agent while down: %v", err)
	}

	c := start(t)
	if _, err := c.Run(ctx, sandbox.Request{User: "u1", Op: "x"}); !errors.Is(err, sandbox.ErrUnavailable) && !errors.Is(err, sandbox.ErrBadUser) {
		t.Fatalf("sentinel lost on the wire: %v", err)
	}
	if _, err := c.Run(ctx, sandbox.Request{User: "../x", Op: "x"}); !errors.Is(err, sandbox.ErrBadUser) {
		t.Fatalf("bad user: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Run(cctx, sandbox.Request{User: "u1", Op: "x"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

func TestRemoteRejectsManaged(t *testing.T) {
	r := NewRemote(nil, errDown)
	for _, req := range []sandbox.Request{{Argv: []string{"true"}}, {Command: "x", Long: true}, {Command: "x", Overlay: &sandbox.Overlay{Dir: "/etc/x"}}, {Command: "x", Serve: http.NotFoundHandler()}} {
		if _, err := r.Run(context.Background(), req); !errors.Is(err, sandbox.ErrManaged) {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

func TestNextMidnight(t *testing.T) {
	now := time.Date(2026, 11, 8, 23, 30, 0, 0, time.UTC)
	if got := nextMidnight(now, time.FixedZone("CST", 8*3600)); !got.Equal(time.Date(2026, 11, 9, 16, 0, 0, 0, time.UTC)) {
		t.Fatal(got)
	}
}
