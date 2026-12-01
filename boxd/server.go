// Package boxd 把 sandbox.Sandbox 经 gRPC 提供出去（协议见 boxpb），并给出对应的客户端。
// 服务端持有 box 与用户目录，不持有凭据：uid 由客户端申领后随请求带来，Request.Serve 的请求经 Proxy 转回客户端处理。
package boxd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/ymic-ai/agentbox/boxpb"
	"github.com/ymic-ai/agentbox/sandbox"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/proto"
)

// MaxMsg 是单条消息上限：文件操作的输入（写文件的内容）与输出都整条传。
const MaxMsg = 64 << 20

// Chunk 是 stdin、输出流与 Proxy 分块的大小。
const Chunk = 64 << 10

// keepaliveTime 是客户端 ping 的间隔，服务端按它放宽 ping 限制（默认 5min 一次，多了会断连）。
const keepaliveTime = 10 * time.Second

// DefaultListen 是默认的监听地址。
const DefaultListen = ":7070"

type Options struct {
	// Prepare 在换上 agent 配置前检查、补全（如加 Binds），返回的才交给 Sandbox；nil 即原样。
	Prepare func(sandbox.Agent) (sandbox.Agent, error)
	// Changed 在换上新配置后调用（含启动时从 State 恢复的），不能阻塞。
	Changed func(sandbox.Agent)
	// State 存上次的 agent 配置，重启后照它恢复；空即不存。
	State string
	// SpillDir 同 sandbox.Config.SpillDir，每日维护时清理。
	SpillDir string
	// Location 是每日维护（0 点）的时区，nil 为 time.Local。
	Location *time.Location
	Log      *slog.Logger
}

type Server struct {
	pb.UnimplementedSandboxServer
	pb.UnimplementedManagedServer
	sb   *sandbox.Sandbox
	root string
	o    Options

	mu      sync.Mutex
	agent   *pb.Agent                     // nil 即还没收到过
	watches map[string]context.CancelFunc // 正在放开权限的共享区

	tunnelID atomic.Uint64
	tunnels  sync.Map // id → *tunnel，等客户端开 Proxy 取走
}

// NewServer 的 root 与 sandbox.Config.Root 相同。
func NewServer(sb *sandbox.Sandbox, root string, o Options) *Server {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Location == nil {
		o.Location = time.Local
	}
	s := &Server{sb: sb, root: root, o: o, watches: map[string]context.CancelFunc{}}
	if o.State == "" {
		return s
	}
	if b, err := os.ReadFile(o.State); err == nil {
		a := &pb.Agent{}
		if err := proto.Unmarshal(b, a); err == nil {
			err = s.setAgent(a)
		}
		if err != nil {
			o.Log.Warn("boxd: saved agent config", "err", err)
		}
	}
	return s
}

// Register 把 Sandbox 与 Managed 注册到 g；自己起 grpc.Server 时用（选项见 ServerOptions），另须起 Upkeep。
func (s *Server) Register(g grpc.ServiceRegistrar) {
	pb.RegisterSandboxServer(g, s)
	pb.RegisterManagedServer(g, s)
}

// ServerOptions 是令牌校验、消息上限与 keepalive 设置。
func ServerOptions(token string) []grpc.ServerOption {
	return append(authInterceptors(token), grpc.MaxRecvMsgSize(MaxMsg), grpc.MaxSendMsgSize(MaxMsg),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: keepaliveTime / 2, PermitWithoutStream: true}))
}

// Serve 在 ln 上服务直到 ctx 结束，extra 可再注册别的 service；结束时给进行中的调用 grace 收尾，然后强停。
func (s *Server) Serve(ctx context.Context, ln net.Listener, token string, grace time.Duration, extra ...func(grpc.ServiceRegistrar)) error {
	g := grpc.NewServer(ServerOptions(token)...)
	s.Register(g)
	for _, f := range extra {
		f(g)
	}
	go s.Upkeep(ctx)
	go func() {
		<-ctx.Done()
		t := time.AfterFunc(grace, g.Stop)
		defer t.Stop()
		g.GracefulStop()
	}()
	if err := g.Serve(ln); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// Current 是当前的 agent 配置（Prepare 之前的），还没收到过时 ok 为假。
func (s *Server) Current() (a sandbox.Agent, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agent == nil {
		return sandbox.Agent{}, false
	}
	a, err := AgentFrom(s.agent)
	return a, err == nil
}

// setAgent 换上新配置（与当前相同则什么都不做），存盘并通知 Changed。
func (s *Server) setAgent(p *pb.Agent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agent != nil && proto.Equal(s.agent, p) {
		return nil
	}
	a, err := AgentFrom(p)
	if err != nil {
		return err
	}
	if err := a.Net.Validate(); err != nil {
		return err
	}
	orig := a
	if s.o.Prepare != nil {
		if a, err = s.o.Prepare(a); err != nil {
			return err
		}
	}
	for _, sh := range a.Shared {
		if err := sandbox.EnsureShared(s.root, sh.Name); err != nil {
			return fmt.Errorf("shared %s: %w", sh.Name, err)
		}
	}
	if err := s.sb.QuotaShared(a.Shared); err != nil {
		return err
	}
	if err := s.sb.SetAgent(a); err != nil {
		return err
	}
	s.watchShared(a)
	s.agent = p
	if s.o.State != "" {
		if b, err := proto.Marshal(p); err == nil {
			if err := os.WriteFile(s.o.State, b, 0o600); err != nil {
				s.o.Log.Warn("boxd: save agent config", "err", err)
			}
		}
	}
	if s.o.Changed != nil {
		s.o.Changed(orig)
	}
	return nil
}

// watchShared 给共享区起 WatchShared，从配置里去掉的停掉监听、目录留着。
func (s *Server) watchShared(a sandbox.Agent) {
	want := map[string]bool{}
	for _, sh := range a.Shared {
		want[sh.Name] = true
	}
	for name, stop := range s.watches {
		if !want[name] {
			stop()
			delete(s.watches, name)
		}
	}
	for name := range want {
		if s.watches[name] != nil {
			continue
		}
		ctx, stop := context.WithCancel(context.Background())
		s.watches[name] = stop
		go func() {
			if err := sandbox.WatchShared(ctx, sandbox.SharedSource(s.root, name), s.o.Log); err != nil {
				s.o.Log.Warn("boxd: watch shared", "name", name, "err", err)
			}
		}()
	}
}

func (s *Server) SetAgent(ctx context.Context, a *pb.Agent) (*pb.Empty, error) {
	return &pb.Empty{}, ErrStatus(ctx, s.setAgent(a))
}

func (s *Server) Info(context.Context, *pb.Empty) (*pb.NodeInfo, error) {
	host, _ := os.Hostname()
	return &pb.NodeInfo{Hostname: host, Os: runtime.GOOS, Arch: runtime.GOARCH, Shell: strings.Join(sandbox.Shell, " ")}, nil
}

func (s *Server) Exec(st pb.Sandbox_ExecServer) error {
	return ServeExec(st, func(start *pb.Request, req *sandbox.Request, send func(*pb.ExecOut) error) error {
		if a := start.GetManaged().GetAgent(); a != nil {
			if err := s.setAgent(a); err != nil {
				return err
			}
		} else if _, ok := s.Current(); !ok {
			return sandbox.ErrNoAgent
		}
		if t := start.GetManaged().GetServeToken(); t != "" {
			req.ServeToken = t
			req.Serve = s.serveHandler(func(id uint64) error { return send(&pb.ExecOut{Msg: &pb.ExecOut_Serve{Serve: id}}) })
		}
		return nil
	}, s.sb.Run)
}

func (s *Server) Spill(ctx context.Context, r *pb.SpillRequest) (*pb.SpillReply, error) {
	p, err := s.sb.Spill(ctx, r.User, int(r.Uid), r.Text)
	return &pb.SpillReply{Path: p}, ErrStatus(ctx, err)
}

func (s *Server) ClearUser(ctx context.Context, u *pb.User) (*pb.Empty, error) {
	if !sandbox.ValidUser(u.User) {
		return nil, ErrStatus(ctx, sandbox.ErrBadUser)
	}
	return &pb.Empty{}, ErrStatus(ctx, s.sb.Hold(u.User, func() error { return sandbox.RemoveUser(s.root, u.User) }))
}

// Upkeep 每天 0 点（Options.Location）删一天前的 spill，并删掉 Retention 天没用过的使用者目录（N=1 即昨天及更早用过的），
// 正在调用的这次跳过；直到 ctx 结束。
func (s *Server) Upkeep(ctx context.Context) {
	next := nextMidnight(time.Now(), s.o.Location)
	midnight := time.NewTimer(time.Until(next))
	defer midnight.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-midnight.C:
			today := next
			next = nextMidnight(today, s.o.Location)
			midnight.Reset(time.Until(next))
			s.expire(today)
		}
	}
}

func (s *Server) expire(today time.Time) {
	if s.o.SpillDir != "" {
		if n, err := sandbox.CleanSpill(s.root, s.o.SpillDir, today.Add(-24*time.Hour)); err != nil {
			s.o.Log.Warn("boxd: clean spill", "err", err)
		} else {
			s.o.Log.Info("boxd: cleaned spill", "files", n)
		}
	}
	a, ok := s.Current()
	if !ok {
		return
	}
	days := cmp.Or(a.Retention, sandbox.DefaultRetentionDays)
	users, err := sandbox.Idle(s.root, a.Master, today.AddDate(0, 0, 1-days))
	if err != nil {
		s.o.Log.Warn("boxd: list idle users", "err", err)
	}
	removed := 0
	for _, u := range users {
		err := s.sb.Hold(u, func() error { return sandbox.RemoveUser(s.root, u) })
		switch {
		case err == nil:
			removed++
		case !errors.Is(err, sandbox.ErrBusy):
			s.o.Log.Warn("boxd: remove user", "user", u, "err", err)
		}
	}
	s.o.Log.Info("boxd: removed idle users", "removed", removed, "retention_days", days)
}

// nextMidnight 是 now 之后 loc 的下一个 0 点。
func nextMidnight(now time.Time, loc *time.Location) time.Time {
	t := now.In(loc)
	return time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc)
}

// ChunkReader 把分块消息接成 io.Reader，Recv 返回 io.EOF 即结束。
type ChunkReader struct {
	Buf  []byte
	Recv func() ([]byte, error)
}

func (r *ChunkReader) Read(p []byte) (int, error) {
	for len(r.Buf) == 0 {
		b, err := r.Recv()
		if err != nil {
			return 0, err
		}
		r.Buf = b
	}
	n := copy(p, r.Buf)
	r.Buf = r.Buf[n:]
	return n, nil
}
