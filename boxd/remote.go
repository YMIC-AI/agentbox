package boxd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	pb "github.com/ymic-ai/agentbox/boxpb"
	"github.com/ymic-ai/agentbox/sandbox"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// cancelGrace 是调用取消后等服务端收尾的时间。
const cancelGrace = 10 * time.Second

// Remote 是实现了 Sandbox service 的一个沙箱（boxd 服务端或非托管的执行器），只做 sandbox.Executor。
type Remote struct {
	rpc pb.SandboxClient
	// down 是连不上时报的错误。
	down error
	// serve 处理 Exec 上的 serve，只有托管沙箱会发。
	serve func(ctx context.Context, id uint64, h http.Handler)
}

var _ sandbox.Executor = (*Remote)(nil)

// NewRemote 用于非托管的执行器：conn 断了各调用报 down。
func NewRemote(conn grpc.ClientConnInterface, down error) *Remote {
	return &Remote{rpc: pb.NewSandboxClient(conn), down: down}
}

func (r *Remote) Info(ctx context.Context) (*pb.NodeInfo, error) {
	var tr metadata.MD
	info, err := r.rpc.Info(ctx, &pb.Empty{}, grpc.Trailer(&tr))
	return info, ClientErr(ctx, tr, err, r.down)
}

func (r *Remote) Run(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	if req.IsManaged() {
		return sandbox.Result{}, sandbox.ErrManaged
	}
	return r.run(ctx, req, nil)
}

func (r *Remote) Spill(ctx context.Context, user, text string) (string, error) {
	return r.spill(ctx, &pb.SpillRequest{User: user, Text: text})
}

func (r *Remote) spill(ctx context.Context, req *pb.SpillRequest) (string, error) {
	var tr metadata.MD
	out, err := r.rpc.Spill(ctx, req, grpc.Trailer(&tr))
	return out.GetPath(), ClientErr(ctx, tr, err, r.down)
}

func (r *Remote) run(ctx context.Context, req sandbox.Request, m *pb.ManagedRequest) (sandbox.Result, error) {
	// 流不随 ctx 断：ctx 取消时发 cancel，等对端杀完（名额已释放）再返回；cancelGrace 内没结束才断流。
	sctx, kill := context.WithCancel(context.WithoutCancel(ctx))
	defer kill()
	st, err := r.rpc.Exec(sctx)
	if err != nil {
		return sandbox.Result{}, ClientErr(ctx, nil, err, r.down)
	}
	var mu sync.Mutex
	send := func(m *pb.ExecIn) error {
		mu.Lock()
		defer mu.Unlock()
		return st.Send(m)
	}
	if err := send(&pb.ExecIn{Msg: &pb.ExecIn_Start{Start: requestPB(req, m)}}); err != nil {
		return sandbox.Result{}, r.streamErr(ctx, st)
	}
	if req.Stdin != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			SendChunks(req.Stdin, func(b []byte) error { return send(&pb.ExecIn{Msg: &pb.ExecIn_Stdin{Stdin: b}}) })
			send(&pb.ExecIn{Msg: &pb.ExecIn_StdinEof{StdinEof: &pb.Empty{}}})
		}()
		// 照 os/exec：返回前等 Stdin 的拷贝结束（断流后下一次 Send 即失败），调用方随后可以接着用这个 reader。
		defer func() {
			kill()
			<-done
		}()
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-sctx.Done():
			return
		}
		send(&pb.ExecIn{Msg: &pb.ExecIn_Cancel{Cancel: &pb.Empty{}}})
		select {
		case <-time.After(cancelGrace):
			kill()
		case <-sctx.Done():
		}
	}()
	detached := make(chan bool, 1)
	if req.Detach != nil {
		var dmu sync.Mutex
		req.Detach.Bind(func() bool {
			dmu.Lock()
			defer dmu.Unlock()
			if send(&pb.ExecIn{Msg: &pb.ExecIn_Detach{Detach: &pb.Empty{}}}) != nil {
				return false
			}
			select {
			case ok := <-detached:
				return ok
			case <-sctx.Done():
				return false
			}
		})
		defer req.Detach.Bind(nil)
	}
	for {
		m, err := st.Recv()
		if err != nil {
			return sandbox.Result{}, r.streamErr(ctx, st)
		}
		switch m := m.Msg.(type) {
		case *pb.ExecOut_Output:
			if req.Stream != nil {
				req.Stream.Write(m.Output)
			}
		case *pb.ExecOut_Detached:
			select {
			case detached <- m.Detached:
			default:
			}
		case *pb.ExecOut_Serve:
			if req.Serve != nil && r.serve != nil {
				go r.serve(sctx, m.Serve, req.Serve)
			}
		case *pb.ExecOut_Result:
			if ctx.Err() != nil {
				return sandbox.Result{}, ctx.Err()
			}
			return resultFrom(m.Result), nil
		}
	}
}

// streamErr 取流的最终状态（Send 失败时真正的原因要 Recv 才拿得到）。
func (r *Remote) streamErr(ctx context.Context, st grpc.ClientStream) error {
	var err error
	for err == nil {
		err = st.RecvMsg(&pb.ExecOut{})
	}
	if err == io.EOF {
		err = errors.New("sandbox: stream ended without a result")
	}
	return ClientErr(ctx, st.Trailer(), err, r.down)
}

// ServeExec 是 Exec 的通用部分：收 start，prep 看过它、补好 req 后用 run 跑这次调用，期间收 stdin、detach、cancel，回输出与结果。
func ServeExec(st pb.Sandbox_ExecServer, prep func(start *pb.Request, req *sandbox.Request, send func(*pb.ExecOut) error) error,
	run func(context.Context, sandbox.Request) (sandbox.Result, error)) error {
	ctx := st.Context()
	in, err := st.Recv()
	if err != nil {
		return err
	}
	start := in.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "first message must be start")
	}
	var mu sync.Mutex
	ended := false
	send := func(m *pb.ExecOut) error {
		mu.Lock()
		defer mu.Unlock()
		if ended {
			return io.ErrClosedPipe
		}
		return st.Send(m)
	}
	req := RequestFrom(start)
	if err := prep(start, &req, send); err != nil {
		return ErrStatus(ctx, err)
	}
	if start.Stream {
		// 输出流断了也不能报错，否则 MultiWriter 连留存的输出一起停掉。
		req.Stream = writerFunc(func(p []byte) {
			send(&pb.ExecOut{Msg: &pb.ExecOut_Output{Output: p}})
		})
	}
	var stdin *io.PipeWriter
	if start.Stdin {
		pr, pw := io.Pipe()
		defer pr.Close() // 解开 Sandbox.Run 返回后还卡在 Read 上的拷贝
		req.Stdin, stdin = pr, pw
	}
	if start.Detach {
		req.Detach = &sandbox.Detacher{}
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		for {
			m, err := st.Recv()
			if err != nil {
				if stdin != nil {
					stdin.CloseWithError(io.ErrUnexpectedEOF)
				}
				return
			}
			switch m := m.Msg.(type) {
			case *pb.ExecIn_Stdin:
				if stdin != nil {
					stdin.Write(m.Stdin)
				}
			case *pb.ExecIn_StdinEof:
				if stdin != nil {
					stdin.Close()
				}
			case *pb.ExecIn_Detach:
				ok := req.Detach != nil && req.Detach.Detach()
				send(&pb.ExecOut{Msg: &pb.ExecOut_Detached{Detached: ok}})
			case *pb.ExecIn_Cancel:
				cancel()
			}
		}
	}()
	res, err := run(rctx, req)
	// handler 返回后不能再 Send：box 里迟到的请求不再通知。
	mu.Lock()
	ended = true
	mu.Unlock()
	if err != nil {
		return ErrStatus(ctx, err)
	}
	return st.Send(&pb.ExecOut{Msg: &pb.ExecOut_Result{Result: ResultPB(res)}})
}

type writerFunc func(p []byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }
