//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	initEnv   = "AGENTBOX_INIT"
	runDir    = "/run/agentbox"
	hostsFile = runDir + "/hosts"
	// drainDelay 是主进程退出后再收输出的时间：留在后台的进程若还拿着输出，之后的就不要了。
	drainDelay = time.Second
)

type Sandbox struct {
	cfg   Config
	self  string
	cg    confiner
	net   netjail
	err   error
	sem   chan struct{}
	long  chan struct{} // 长任务的并发名额
	bg    chan struct{} // 后台调用的并发名额
	up    chan struct{} // 带 Stdin 的调用的并发名额
	hide  []string
	spawn spawner
	quota *quota // nil 即不限

	mu     sync.Mutex
	active map[string]int           // user → 进行中的调用数
	holds  map[string]chan struct{} // user → Hold 进行中，结束时关闭

	bmu   sync.Mutex
	agent Agent
	boxes map[string]*box
	quit  chan struct{}
	once  sync.Once
}

// New 做一次性准备；失败不返回错误，而是让之后每次 Run 都拒绝（fail closed），由调用方告警。
func New(cfg Config) *Sandbox {
	if cfg.BoxIdle <= 0 {
		cfg.BoxIdle = DefaultBoxIdle
	}
	s := &Sandbox{cfg: cfg, sem: make(chan struct{}, max(cfg.MaxConcurrent, 1)), long: make(chan struct{}, max(cfg.MaxLong, 1)),
		bg: make(chan struct{}, max(cfg.MaxBackground, 1)), up: make(chan struct{}, max(cfg.MaxUploads, 1)), active: map[string]int{}, holds: map[string]chan struct{}{}, boxes: map[string]*box{}, quit: make(chan struct{})}
	s.err = s.setup()
	if s.err == nil {
		s.spawn = newSpawner()
		go s.upkeep()
	}
	if s.err == nil && len(cfg.MustBlock) > 0 {
		if err := s.net.ready(); err != nil {
			cfg.Log.Warn("sandbox: network modes disabled, only none is available", "err", err)
		} else {
			s.err = s.checkNet()
		}
	}
	return s
}

func (s *Sandbox) Err() error { return s.err }

// enter 登记该用户的一次调用，Hold 进行中则等它结束。
func (s *Sandbox) enter(ctx context.Context, user string) error {
	for {
		s.mu.Lock()
		ch := s.holds[user]
		if ch == nil {
			s.active[user]++
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *Sandbox) leave(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[user]--; s.active[user] <= 0 {
		delete(s.active, user)
	}
}

// Hold 在该用户没有调用（含排队等名额的）时销毁其 box 再执行 fn，期间该用户的新调用等着；有调用报 ErrBusy。
// 判忙、销毁与 fn 之间没有空档，清目录用。
func (s *Sandbox) Hold(user string, fn func() error) error {
	s.mu.Lock()
	if s.active[user] > 0 || s.holds[user] != nil {
		s.mu.Unlock()
		return ErrBusy
	}
	ch := make(chan struct{})
	s.holds[user] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.holds, user)
		close(ch)
		s.mu.Unlock()
	}()
	s.Recycle(user)
	return fn()
}

func (s *Sandbox) setup() error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root")
	}
	if s.cfg.Root == "" || !filepath.IsAbs(s.cfg.Root) || !localPath(s.cfg.SpillDir) || s.cfg.SpillDir == "." {
		return errors.New("bad config")
	}
	s.hide = []string{s.cfg.Root, runDir}
	var err error
	if s.self, err = os.Executable(); err != nil {
		return err
	}
	dirs := []string{WorkDir, "/var/tmp", "/dev/shm"}
	for _, h := range s.cfg.Homes {
		if !localPath(h.Name) || strings.Contains(h.Name, "/") || h.Name == "." || h.Name == "work" || h.Name == "tmp" || !absPath(h.Dst) {
			return fmt.Errorf("bad home %q", h.Name)
		}
		dirs = append(dirs, h.Dst)
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(s.cfg.Root, "users"), 0o711); err != nil {
		return err
	}
	for _, d := range []string{"passwd", "group"} {
		if err := os.MkdirAll(filepath.Join(runDir, d), 0o711); err != nil {
			return err
		}
	}
	if s.cfg.Quota {
		if s.quota, err = openQuota(s.cfg.Root); err != nil {
			return fmt.Errorf("quota: %w", err)
		}
	}
	// 主机名是 sandbox（uts namespace），要能解析：none 模式下没有 DNS。
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1\tlocalhost sandbox\n::1\tlocalhost sandbox\n"), 0o644); err != nil {
		return err
	}
	if s.cg, err = newConfiner(); err != nil {
		return fmt.Errorf("cgroup: %w", err)
	}
	if s.net, err = newVethJail(s.cfg.NetPool, s.cfg.DNS, MaxBoxesLimit); err != nil {
		return fmt.Errorf("net: %w", err)
	}
	s.cfg.Log.Info("sandbox ready", "confiner", s.cg.describe(), "net", s.net.describe(), "quota", s.quota != nil)
	return nil
}

// slot 是一次调用占的并发名额；前台调用经 Detacher 转后台时换成 bg。
type slot struct {
	mu sync.Mutex
	ch chan struct{}
}

func (sl *slot) release() {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	<-sl.ch
	sl.ch = nil
}

func (s *Sandbox) acquire(ctx context.Context, req Request) (*slot, error) {
	try := func(ch chan struct{}, busy error) (*slot, error) {
		select {
		case ch <- struct{}{}:
			return &slot{ch: ch}, nil
		default:
			return nil, busy
		}
	}
	switch {
	case req.Long:
		return try(s.long, ErrLongBusy)
	case req.Background:
		return try(s.bg, ErrJobsBusy)
	case req.Stdin != nil:
		return try(s.up, ErrUploadsBusy)
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	sl := &slot{ch: s.sem}
	if req.Detach != nil {
		req.Detach.Bind(func() bool {
			sl.mu.Lock()
			defer sl.mu.Unlock()
			if sl.ch != s.sem {
				return sl.ch == s.bg
			}
			select {
			case s.bg <- struct{}{}:
				<-s.sem
				sl.ch = s.bg
				return true
			default:
				return false
			}
		})
	}
	return sl, nil
}

// Run 返回的 error 是环境问题（拒绝执行、启动失败）；命令自己失败看 Result.Exit。
func (s *Sandbox) Run(ctx context.Context, req Request) (Result, error) { return s.run(ctx, req, nil) }

// run 的 agent 非空时按它建 box，而不是 SetAgent 的（启动自检用）。
func (s *Sandbox) run(ctx context.Context, req Request, agent *Agent) (Result, error) {
	if s.err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrUnavailable, s.err)
	}
	if !validID(req.User) || !validUID(req.UID) {
		return Result{}, ErrBadUser
	}
	if req.Command != "" {
		if len(req.Argv) > 0 || req.Op != "" {
			return Result{}, errors.New("sandbox: command, argv and op are exclusive")
		}
		req.Argv = append(slices.Clip(Shell), req.Command)
	}
	if o := req.Overlay; o != nil {
		if req.Op != "" {
			return Result{}, errors.New("sandbox: overlay needs argv")
		}
		if err := o.check(); err != nil {
			return Result{}, err
		}
	}
	if req.Serve != nil && (req.ServeToken == "" || req.Op != "") {
		return Result{}, errors.New("sandbox: serve needs a token and argv")
	}
	if err := s.enter(ctx, req.User); err != nil {
		return Result{}, err
	}
	defer s.leave(req.User)
	sl, err := s.acquire(ctx, req)
	if err != nil {
		return Result{}, err
	}
	defer sl.release()
	b, err := s.box(ctx, req.User, req.UID, agent)
	if err != nil {
		return Result{}, err
	}
	defer s.done(b)
	return s.exec(ctx, req, b)
}

func (s *Sandbox) callSpec(req Request, b *box) callSpec {
	name := "u" + strconv.Itoa(b.uid)
	env := map[string]string{
		"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME": WorkDir, "PWD": WorkDir, "TMPDIR": "/tmp", "LANG": "C.UTF-8",
		"USER": name, "LOGNAME": name,
	}
	for k, v := range req.Env {
		env[k] = v
	}
	spec := callSpec{UID: b.uid, Argv: req.Argv, Op: req.Op, Input: req.Input, Overlay: req.Overlay}
	for k, v := range env {
		spec.Env = append(spec.Env, k+"="+v)
	}
	return spec
}

// gate 在调用结束后截断输出：之后留在后台的进程写的都丢掉。
type gate struct {
	mu sync.Mutex
	w  io.Writer
}

func (g *gate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.w != nil {
		g.w.Write(p)
	}
	return len(p), nil
}

func (g *gate) cut() {
	g.mu.Lock()
	g.w = nil
	g.mu.Unlock()
}

// pump 把 r 抄进 g 直到 EOF，返回结束信号。
func pump(r *os.File, g *gate) chan struct{} {
	done := make(chan struct{})
	go func() {
		io.Copy(g, r)
		r.Close()
		close(done)
	}()
	return done
}

func (s *Sandbox) exec(ctx context.Context, req Request, b *box) (Result, error) {
	sc, err := b.cg.open(req.Limits)
	if err != nil {
		return Result{}, fmt.Errorf("%w: cgroup: %v", ErrUnavailable, err)
	}
	killed := false
	defer func() {
		switch {
		case killed:
			if !closeScope(sc) {
				s.cfg.Log.Warn("sandbox: confinement not cleaned up", "confiner", s.cg.describe())
			}
		case !sc.remove():
			b.linger(sc)
		}
	}()
	if req.Serve != nil {
		b.serve(req.ServeToken, req.Serve)
		defer b.serve(req.ServeToken, nil)
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	limit := max(req.OutCap, 1024)
	out := newCapBuf(limit, req.OutLines)
	errBuf := newCapBuf(8<<10, 0)
	var sink io.Writer = out
	var spill *spillFile
	if req.Spill && req.Op == "" {
		spill = &spillFile{userDir: filepath.Join(UserDir(s.cfg.Root, req.User), "work"), dir: s.cfg.SpillDir, uid: b.uid, limit: limit, lines: req.OutLines}
		sink = io.MultiWriter(out, spill)
	}
	if req.Stream != nil && req.Op == "" {
		sink = io.MultiWriter(sink, req.Stream)
	}

	// local 是要交给 box 的 fd 在本地的副本，发出去后立即关掉，否则输出等不到 EOF。
	var local []*os.File
	closeLocal := func() {
		for _, f := range local {
			f.Close()
		}
		local = nil
	}
	defer closeLocal()
	outR, outW, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}
	local = append(local, outW)
	outGate, errGate := &gate{w: sink}, &gate{w: errBuf}
	pumps := []chan struct{}{pump(outR, outGate)}
	errW := outW
	if req.Op != "" {
		var errR *os.File
		if errR, errW, err = os.Pipe(); err != nil {
			return Result{}, err
		}
		local = append(local, errW)
		pumps = append(pumps, pump(errR, errGate))
	}
	var inR, inW *os.File
	if req.Op != "" && req.Stdin != nil {
		if inR, inW, err = os.Pipe(); err != nil {
			return Result{}, err
		}
		defer inW.Close()
		go func() {
			io.Copy(inW, req.Stdin)
			inW.Close()
		}()
	} else if inR, err = os.Open(os.DevNull); err != nil {
		return Result{}, err
	}
	local = append(local, inR)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return Result{}, err
	}
	callBox := os.NewFile(uintptr(fds[1]), "call")
	local = append(local, callBox)
	conn, err := fileConn(os.NewFile(uintptr(fds[0]), "call"))
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()

	// box 的根只读，盖 tmpfs 的挂载点要在外面先建好。
	if req.Overlay != nil {
		if err := os.MkdirAll(req.Overlay.Dir, 0o755); err != nil {
			return Result{}, err
		}
	}
	start := time.Now()
	if err := b.send(callBox, inR, outW, errW); err != nil {
		return Result{}, fmt.Errorf("%w: execution environment terminated: %v", ErrUnavailable, err)
	}
	closeLocal()
	if err := json.NewEncoder(conn).Encode(callRequest{Procs: sc.procs(), Spec: s.callSpec(req, b)}); err != nil {
		return Result{}, fmt.Errorf("%w: send call: %v", ErrUnavailable, err)
	}
	replies := make(chan callReply, 1)
	go func() {
		var rep callReply
		if err := json.NewDecoder(conn).Decode(&rep); err != nil {
			rep.Error = "execution environment terminated"
		}
		replies <- rep
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var rep callReply
	got, timedOut := false, false
	select {
	case rep = <-replies:
		got = true
	case <-timer.C:
		timedOut = true
	case <-ctx.Done():
	}
	if !got {
		killed = true
		sc.kill()
		select {
		case rep = <-replies:
		case <-time.After(5 * time.Second):
			rep.Error = "no exit status after kill"
		}
	}
	drain := time.NewTimer(drainDelay)
	for _, p := range pumps {
		select {
		case <-p:
		case <-drain.C:
		}
	}
	drain.Stop()
	outGate.cut()
	errGate.cut()

	res := Result{Duration: time.Since(start)}
	if spill != nil {
		res.Spill = spill.close()
	}
	res.Output, res.Truncated = out.bytes(res.Spill)
	switch {
	case timedOut:
		res.TimedOut, res.Exit = true, -1
		return res, nil
	case ctx.Err() != nil:
		return res, ctx.Err()
	case rep.Error != "":
		return res, fmt.Errorf("%w: %s", ErrUnavailable, rep.Error)
	}
	res.Exit = rep.Exit
	if res.Exit == exitSetup && (req.Op != "" || strings.HasPrefix(string(res.Output), setupPrefix)) {
		msg, _ := errBuf.bytes("")
		if req.Op == "" {
			msg = res.Output
		}
		return res, fmt.Errorf("%w: setup: %s", ErrUnavailable, msg)
	}
	if req.Op != "" && res.Exit != 0 && res.Exit != ExitUserError {
		msg, _ := errBuf.bytes("")
		return res, fmt.Errorf("sandbox: op %s exit %d: %s", req.Op, res.Exit, msg)
	}
	return res, nil
}

func fileConn(f *os.File) (*net.UnixConn, error) {
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, errors.New("not a unix socket")
	}
	return uc, nil
}

// passwd 生成该 uid 的 passwd 与 group（root + 自己），box 里 bind 到 /etc。
func passwd(uid int, user string) (string, string, error) {
	pw := filepath.Join(runDir, "passwd", strconv.Itoa(uid))
	gr := filepath.Join(runDir, "group", strconv.Itoa(uid))
	name := "u" + strconv.Itoa(uid)
	if err := ensureFile(pw, uid, fmt.Sprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:%d:%d:%s:%s:/bin/sh\n", name, uid, uid, user, WorkDir)); err != nil {
		return "", "", err
	}
	if err := ensureFile(gr, uid, fmt.Sprintf("root:x:0:\n%s:x:%d:\n", name, uid)); err != nil {
		return "", "", err
	}
	return pw, gr, nil
}

// workspace 建好用户目录；开了配额时整个目录归项目 uid、按当前的 agent 配置设上限（主人不限）。
func (s *Sandbox) workspace(user string, uid int) (string, error) {
	ws := UserDir(s.cfg.Root, user)
	if err := ensureWorkspace(filepath.Join(s.cfg.Root, "users"), ws, uid); err != nil {
		return "", err
	}
	if s.quota != nil {
		s.bmu.Lock()
		limit := s.agent.UserQuota
		if s.agent.Master == user {
			limit = Quota{}
		}
		s.bmu.Unlock()
		return ws, s.quota.apply(ws, uint32(uid), limit)
	}
	return ws, nil
}

// ensureWorkspace 从 base 往下到 ws 逐层建成 root 0711，叶子 work、tmp 属用户 0700。
func ensureWorkspace(base, ws string, uid int) error {
	rel, err := filepath.Rel(base, ws)
	if err != nil {
		return err
	}
	d := base
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		d = filepath.Join(d, seg)
		if err := ensureOwned(d, 0, 0o711); err != nil {
			return err
		}
	}
	for _, leaf := range []string{"work", "tmp"} {
		if err := ensureDir(filepath.Join(ws, leaf), uid); err != nil {
			return err
		}
	}
	return nil
}

// ensureDir 保证 d 是 700、属主属组为 uid 的真实目录；chmod 失败不继续 chown。
func ensureDir(d string, uid int) error { return ensureOwned(d, uid, 0o700) }

func ensureOwned(d string, uid int, mode uint32) error {
	if err := os.Mkdir(d, os.FileMode(mode)); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(d, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%s is not a directory", d)
	}
	if st.Mode&0o7777 == mode && int(st.Uid) == uid && int(st.Gid) == uid {
		return nil
	}
	if err := os.Chmod(d, os.FileMode(mode)); err != nil {
		return err
	}
	return os.Lchown(d, uid, uid)
}

func ensureFile(path string, uid int, content string) error {
	if b, err := os.ReadFile(path); err == nil && string(b) == content {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(content)
	err = errors.Join(err, f.Chown(0, uid), f.Chmod(0o440), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func isDir(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.IsDir()
}

// checkNet 在最宽的 public 模式下实测平台底线：initContainer 漏写或地址池对不上时，这里会连通。
func (s *Sandbox) checkNet() error {
	in, _ := json.Marshal(s.cfg.MustBlock)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := s.run(ctx, Request{User: netcheckUser, UID: netcheckUID, Op: "_netcheck", Input: in, Timeout: 20 * time.Second, Limits: ToolLimits, OutCap: 4096},
		&Agent{Net: Net{Mode: NetPublic}})
	s.Recycle(netcheckUser)
	switch {
	case err != nil:
		return fmt.Errorf("network check: %w", err)
	case r.TimedOut || r.Exit != 0:
		return fmt.Errorf("network check: exit %d timedOut %v", r.Exit, r.TimedOut)
	case len(r.Output) > 0:
		return fmt.Errorf("network policy not in effect: sandbox uid can reach %s", r.Output)
	}
	return nil
}
