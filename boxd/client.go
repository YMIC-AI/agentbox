package boxd

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	pb "github.com/ymic-ai/agentbox/boxpb"
	"github.com/ymic-ai/agentbox/sandbox"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

// UIDSource 是 user → uid 的登记，须跨进程、跨重启稳定（uid 即目录属主与配额项目号）。
type UIDSource interface {
	ClaimUID(ctx context.Context, principal string, base, size int) (int, error)
}

// Client 是 boxd 服务端的客户端：uid 在这里申领，托管的部分随每次调用带过去。
type Client struct {
	*Remote
	rpc  pb.ManagedClient
	conn *grpc.ClientConn
	uids UIDSource
	ids  sync.Map // user → uid

	mu    sync.Mutex
	agent *pb.Agent
}

// Dial 不等连上；服务端不在时各调用报 down。
// 连接 2s 超时、重连最多隔 1s，挂了很快报错，起来很快连上；连接无声断开的靠 keepalive 约 13s 发现。
func Dial(addr, token string, uids UIDSource, down error) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithPerRPCCredentials(tokenCreds(token)),
		grpc.WithConnectParams(grpc.ConnectParams{MinConnectTimeout: 2 * time.Second,
			Backoff: backoff.Config{BaseDelay: 100 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: time.Second}}),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: keepaliveTime, Timeout: 3 * time.Second, PermitWithoutStream: true}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxMsg), grpc.MaxCallSendMsgSize(MaxMsg)))
	if err != nil {
		return nil, err
	}
	c := &Client{Remote: NewRemote(conn, down), rpc: pb.NewManagedClient(conn), conn: conn, uids: uids}
	c.Remote.serve = c.proxy
	return c, nil
}

func (c *Client) Close() error { return c.conn.Close() }

// Conn 给调用方在同一连接上调自己注册的 service（见 Server.Serve 的 extra）。
func (c *Client) Conn() grpc.ClientConnInterface { return c.conn }

// Down 是连不上时报的错误。
func (c *Client) Down() error { return c.down }

// uid 的范围不含 MaxUID（留给服务端的网络自检）。
func (c *Client) uid(ctx context.Context, user string) (int, error) {
	if !sandbox.ValidUser(user) {
		return 0, sandbox.ErrBadUser
	}
	if v, ok := c.ids.Load(user); ok {
		return v.(int), nil
	}
	uid, err := c.uids.ClaimUID(ctx, user, sandbox.MinUID, sandbox.MaxUID-sandbox.MinUID)
	if err != nil {
		return 0, fmt.Errorf("%w: claim uid: %v", sandbox.ErrUnavailable, err)
	}
	if uid < sandbox.MinUID || uid >= sandbox.MaxUID {
		return 0, fmt.Errorf("%w: uid %d of %s out of range", sandbox.ErrUnavailable, uid, user)
	}
	c.ids.Store(user, uid)
	return uid, nil
}

// SetAgent 记下配置（每次调用都带上，服务端重启后照样生效）并尽早推过去，好让配置不符的 box 立刻销毁；服务端不在不算错。
// MasterUID 由这里申领，不用填。
func (c *Client) SetAgent(ctx context.Context, a sandbox.Agent) error {
	if err := a.Net.Validate(); err != nil {
		return err
	}
	if a.Master != "" {
		uid, err := c.uid(ctx, a.Master)
		if err != nil {
			return err
		}
		a.MasterUID = uid
	}
	p := AgentPB(a)
	c.mu.Lock()
	c.agent = p
	c.mu.Unlock()
	var tr metadata.MD
	_, err := c.rpc.SetAgent(ctx, p, grpc.Trailer(&tr))
	if err = ClientErr(ctx, tr, err, c.down); errors.Is(err, c.down) {
		return nil
	}
	return err
}

func (c *Client) current() *pb.Agent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agent
}

// Run 的 Request.UID 由这里申领，不用填。
func (c *Client) Run(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	uid, err := c.uid(ctx, req.User)
	if err != nil {
		return sandbox.Result{}, err
	}
	return c.run(ctx, req, managedPB(req, uid, c.current()))
}

func (c *Client) Spill(ctx context.Context, user, text string) (string, error) {
	uid, err := c.uid(ctx, user)
	if err != nil {
		return "", err
	}
	return c.spill(ctx, &pb.SpillRequest{User: user, Uid: int32(uid), Text: text})
}

// ClearUser 删掉该用户的目录；有调用在执行报 ErrBusy。
func (c *Client) ClearUser(ctx context.Context, user string) error {
	var tr metadata.MD
	_, err := c.rpc.ClearUser(ctx, &pb.User{User: user}, grpc.Trailer(&tr))
	return ClientErr(ctx, tr, err, c.down)
}
