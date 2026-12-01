package boxd

import (
	"context"
	"io"
	"net/http"
	"time"

	pb "github.com/ymic-ai/agentbox/boxpb"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// box 里发往 ServeAddr 的请求经 Proxy 转回客户端，由 Request.Serve 处理：凭据留在客户端，不进服务端。

// claimWait 是 Exec 上发出 serve 后等客户端开 Proxy 的时间。
const claimWait = 10 * time.Second

type tunnel struct {
	w       http.ResponseWriter
	r       *http.Request
	claimed chan struct{}
	done    chan bool // 响应写完；true 即响应只写了一半，要断开 box 那边的连接
}

// serveHandler 登记 box 里来的请求、经 notify（Exec 流）告诉客户端，等它开 Proxy 取走。
func (s *Server) serveHandler(notify func(id uint64) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		id := s.tunnelID.Add(1)
		t := &tunnel{w: w, r: r, claimed: make(chan struct{}), done: make(chan bool, 1)}
		s.tunnels.Store(id, t)
		if notify(id) == nil {
			timer := time.NewTimer(claimWait)
			select {
			case <-t.claimed:
			case <-timer.C:
			case <-r.Context().Done():
			}
			timer.Stop()
		}
		if _, ok := s.tunnels.LoadAndDelete(id); ok {
			http.Error(w, "sandbox: model proxy unavailable", http.StatusBadGateway)
			return
		}
		if <-t.done {
			panic(http.ErrAbortHandler)
		}
	})
}

func (s *Server) Proxy(st pb.Managed_ProxyServer) error {
	in, err := st.Recv()
	if err != nil {
		return err
	}
	v, ok := s.tunnels.LoadAndDelete(in.GetId())
	if !ok {
		return status.Error(codes.NotFound, "no such request")
	}
	t := v.(*tunnel)
	close(t.claimed)
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		r := t.r
		head := &pb.HTTPHead{Method: r.Method, Uri: r.URL.RequestURI(), ContentLength: r.ContentLength, Headers: headerPB(r.Header)}
		if st.Send(&pb.ProxyOut{Msg: &pb.ProxyOut_Head{Head: head}}) != nil {
			return
		}
		if SendChunks(r.Body, func(b []byte) error { return st.Send(&pb.ProxyOut{Msg: &pb.ProxyOut_Body{Body: b}}) }) == nil {
			st.Send(&pb.ProxyOut{Msg: &pb.ProxyOut_Eof{Eof: &pb.Empty{}}})
		}
	}()
	t.done <- relayResponse(st, t.w)
	// 处理者返回后 box 那边的请求体随之关闭，pump 不会卡在读上。
	<-pumped
	return nil
}

// relayResponse 把客户端回的响应写给 box；返回 true 即响应已开头却没写完。
func relayResponse(st pb.Managed_ProxyServer, w http.ResponseWriter) bool {
	rc := http.NewResponseController(w)
	started := false
	for {
		m, err := st.Recv()
		if err == io.EOF && started {
			return false
		}
		if err != nil {
			if !started {
				http.Error(w, "sandbox: model proxy failed", http.StatusBadGateway)
			}
			return started
		}
		switch m := m.Msg.(type) {
		case *pb.ProxyIn_Head:
			if started || m.Head.Status < 200 || m.Head.Status > 999 {
				continue
			}
			setHeader(w.Header(), m.Head.Headers)
			w.WriteHeader(int(m.Head.Status))
			started = true
		case *pb.ProxyIn_Body:
			if !started {
				continue
			}
			if _, err := w.Write(m.Body); err != nil {
				return true
			}
			rc.Flush()
		}
	}
}

// proxy 处理服务端转来的第 id 个请求：交给 h，响应经流送回；ctx 结束（调用结束）即断开。
func (c *Client) proxy(ctx context.Context, id uint64, h http.Handler) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := c.rpc.Proxy(ctx)
	if err != nil || st.Send(&pb.ProxyIn{Msg: &pb.ProxyIn_Id{Id: id}}) != nil {
		return
	}
	m, err := st.Recv()
	head := m.GetHead()
	if err != nil || head == nil {
		return
	}
	eof := false
	body := &ChunkReader{Recv: func() ([]byte, error) {
		if eof {
			return nil, io.EOF
		}
		m, err := st.Recv()
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
		if m.GetEof() != nil {
			eof = true
			return nil, io.EOF
		}
		return m.GetBody(), nil
	}}
	r, err := http.NewRequestWithContext(ctx, head.Method, head.Uri, body)
	if err != nil {
		return
	}
	r.Header, r.ContentLength = headerFrom(head.Headers), head.ContentLength
	if r.ContentLength == 0 {
		r.Body = http.NoBody
	}
	w := &proxyWriter{header: http.Header{}, send: st.Send}
	// 处理者 panic（ReverseProxy 转到一半断了是 ErrAbortHandler）时不 CloseSend，直接断流，服务端那边随之断开连接。
	defer func() { recover() }()
	h.ServeHTTP(w, r)
	w.WriteHeader(http.StatusOK)
	if w.err != nil || st.CloseSend() != nil {
		return
	}
	// 等服务端写完再断流，免得 cancel 抢在最后几块前面。
	for st.RecvMsg(&pb.ProxyOut{}) == nil {
	}
}

// proxyWriter 是转回来的请求的 ResponseWriter：头与每次 Write 立即发出，1xx 不转。
type proxyWriter struct {
	header http.Header
	send   func(*pb.ProxyIn) error
	wrote  bool
	err    error
}

func (w *proxyWriter) Header() http.Header { return w.header }

func (w *proxyWriter) WriteHeader(code int) {
	if w.wrote || code < 200 {
		return
	}
	w.wrote = true
	w.err = w.send(&pb.ProxyIn{Msg: &pb.ProxyIn_Head{Head: &pb.HTTPHead{Status: int32(code), Headers: headerPB(w.header)}}})
}

func (w *proxyWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	n := 0
	for w.err == nil && n < len(p) {
		k := min(len(p)-n, Chunk)
		if w.err = w.send(&pb.ProxyIn{Msg: &pb.ProxyIn_Body{Body: p[n : n+k]}}); w.err == nil {
			n += k
		}
	}
	return n, w.err
}

func (w *proxyWriter) Flush() {}

// SendChunks 把 r 按 Chunk 分块交给 send，读到 EOF 返回 nil。
func SendChunks(r io.Reader, send func([]byte) error) error {
	buf := make([]byte, Chunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if serr := send(buf[:n]); serr != nil {
				return serr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func headerPB(h http.Header) []*pb.HTTPHeader {
	out := make([]*pb.HTTPHeader, 0, len(h))
	for k, v := range h {
		out = append(out, &pb.HTTPHeader{Name: k, Values: v})
	}
	return out
}

func headerFrom(hs []*pb.HTTPHeader) http.Header {
	h := http.Header{}
	setHeader(h, hs)
	return h
}

func setHeader(h http.Header, hs []*pb.HTTPHeader) {
	for _, x := range hs {
		h[http.CanonicalHeaderKey(x.Name)] = x.Values
	}
}
