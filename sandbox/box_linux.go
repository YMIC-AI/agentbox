//go:build linux

package sandbox

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// boxSpec 是 box 的 1 号进程挂载用的参数。
type boxSpec struct {
	UserDir string        `json:"user_dir"`
	TmpDir  string        `json:"tmp_dir"`
	Binds   []bindMount   `json:"binds,omitempty"`
	Homes   []bindMount   `json:"homes"`
	UID     int           `json:"uid"`
	Shared  []sharedMount `json:"shared,omitempty"`
	Passwd  string        `json:"passwd"`
	Group   string        `json:"group"`
	Hide    []string      `json:"hide"`
}

// sharedMount 把共享区目录 Root 下的 Src 挂到 WorkDir 下的 Dst。
type sharedMount struct {
	Root string `json:"root"`
	Src  string `json:"src"`
	Dst  string `json:"dst"`
}

type bindMount struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	RW  bool   `json:"rw,omitempty"`
}

// boxConfig 决定 box 怎么建，key 不同（spec 改了 binds、network、master、shared、box 的限制）就销毁重建。
type boxConfig struct {
	binds  []bindMount
	net    Net
	shared []sharedMount
	limits Limits
	key    string
}

func (s *Sandbox) boxConfig(user string, a Agent) (boxConfig, error) {
	c := boxConfig{net: a.Net, limits: a.BoxLimits}
	if c.limits == (Limits{}) {
		c.limits = BoxLimits
	}
	for _, b := range a.Binds {
		if !absPath(b.Src) || !absPath(b.Dst) || b.Dst == "/" {
			return c, fmt.Errorf("sandbox: bad bind %q", b.Dst)
		}
		if isDir(b.Src) {
			c.binds = append(c.binds, bindMount{Src: b.Src, Dst: b.Dst, RW: b.MasterRW && a.Master != "" && user == a.Master})
		}
	}
	if err := CheckShared(a.Shared, s.cfg.SpillDir); err != nil {
		return c, fmt.Errorf("sandbox: %w", err)
	}
	for _, sh := range a.Shared {
		for _, m := range sh.Mounts {
			c.shared = append(c.shared, sharedMount{Root: SharedSource(s.cfg.Root, sh.Name), Src: m.Src, Dst: m.Dst})
		}
	}
	key := []any{c.binds, a.Net, c.shared, c.limits}
	b, err := json.Marshal(key)
	c.key = string(b)
	return c, err
}

// box 是一个用户的常驻执行环境。ready 关闭前其余字段只归创建者；calls、used 由 Sandbox.bmu 保护。
type box struct {
	user  string
	uid   int
	cfg   boxConfig
	ready chan struct{}
	err   error
	dead  chan struct{}

	cmd  *exec.Cmd
	ctrl *net.UnixConn
	cg   confinement
	nb   netBinding
	srv  *http.Server

	mu       sync.Mutex
	handlers map[string]http.Handler
	lingers  []confinement

	calls int
	used  time.Time
}

func (b *box) isReady() bool {
	select {
	case <-b.ready:
		return true
	default:
		return false
	}
}

func (b *box) alive() bool {
	select {
	case <-b.dead:
		return false
	default:
		return true
	}
}

// send 把一次调用的 fd 交给 supervisor。
func (b *box) send(files ...*os.File) error {
	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, _, err := b.ctrl.WriteMsgUnix([]byte{'C'}, unix.UnixRights(fds...), nil)
	runtime.KeepAlive(files)
	return err
}

// serve 登记（h 为 nil 时注销）发往 ServeAddr、带该令牌的请求的处理者。
func (b *box) serve(token string, h http.Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if h == nil {
		delete(b.handlers, token)
	} else {
		b.handlers[token] = h
	}
}

func (b *box) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	h := b.handlers[ServeTokenOf(r)]
	b.mu.Unlock()
	if h == nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	h.ServeHTTP(w, r)
}

// linger 留下还有进程（命令留在后台的）的调用 cgroup，进程都退出后由 sweep 删掉。
func (b *box) linger(c confinement) {
	b.mu.Lock()
	b.lingers = append(b.lingers, c)
	b.mu.Unlock()
}

func (b *box) sweep() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lingers = slices.DeleteFunc(b.lingers, func(c confinement) bool { return c.remove() })
}

// destroy 杀掉 1 号进程（pid namespace 随之销毁，里面的进程全部被杀），等清理完。
func (b *box) destroy() {
	if b.err != nil || b.cmd == nil {
		return
	}
	b.cmd.Process.Kill()
	<-b.dead
}

// spawner 在一个永不退出的锁定线程上起 box：Pdeathsig 跟的是创建者线程，换成会退出的线程 box 会被误杀。
type spawner chan func()

func newSpawner() spawner {
	sp := make(spawner)
	go func() {
		runtime.LockOSThread()
		for f := range sp {
			f()
		}
	}()
	return sp
}

func (sp spawner) start(cmd *exec.Cmd) error {
	errc := make(chan error, 1)
	sp <- func() { errc <- cmd.Start() }
	return <-errc
}

// box 取该用户的 box，没有就建；配置变了的、已退出的销毁后重建。满了回收最久没用的空闲 box，都在忙则 ErrBoxesFull。
func (s *Sandbox) box(ctx context.Context, user string, uid int, agent *Agent) (*box, error) {
	for {
		s.bmu.Lock()
		a := s.agent
		if agent != nil {
			a = *agent
		}
		cfg, err := s.boxConfig(user, a)
		if err != nil {
			s.bmu.Unlock()
			return nil, err
		}
		if b := s.boxes[user]; b != nil {
			if !b.isReady() {
				s.bmu.Unlock()
				select {
				case <-b.ready:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				continue
			}
			if b.err == nil && b.alive() && b.cfg.key == cfg.key && b.uid == uid {
				b.calls++
				s.bmu.Unlock()
				return b, nil
			}
			delete(s.boxes, user)
			s.bmu.Unlock()
			b.destroy()
			continue
		}
		var victim *box
		if len(s.boxes) >= cmp.Or(a.MaxBoxes, DefaultMaxBoxes) {
			for _, o := range s.boxes {
				if o.isReady() && o.calls == 0 && (victim == nil || o.used.Before(victim.used)) {
					victim = o
				}
			}
			if victim == nil {
				s.bmu.Unlock()
				return nil, ErrBoxesFull
			}
			delete(s.boxes, victim.user)
		}
		b := &box{user: user, uid: uid, cfg: cfg, ready: make(chan struct{}), dead: make(chan struct{}),
			handlers: map[string]http.Handler{}, calls: 1, used: time.Now()}
		s.boxes[user] = b
		s.bmu.Unlock()
		if victim != nil {
			victim.destroy()
		}
		b.err = s.start(b)
		if b.err != nil {
			s.bmu.Lock()
			if s.boxes[user] == b {
				delete(s.boxes, user)
			}
			s.bmu.Unlock()
			close(b.dead)
		}
		close(b.ready)
		if b.err != nil {
			return nil, b.err
		}
		return b, nil
	}
}

// done 结束一次调用，并把用户目录的 mtime 记作最后使用时间（目录属 root，box 里看不到），boxd 按它删久未使用的目录。
func (s *Sandbox) done(b *box) {
	now := time.Now()
	s.bmu.Lock()
	b.calls--
	b.used = now
	s.bmu.Unlock()
	if err := os.Chtimes(UserDir(s.cfg.Root, b.user), now, now); err != nil {
		s.cfg.Log.Warn("sandbox: mark last use", "user", b.user, "err", err)
	}
}

// start 以 root 建好目录与 passwd，起 box 的 1 号进程，接网、占住 ServeAddr，等它挂载完回报就绪。
func (s *Sandbox) start(b *box) (err error) {
	unavailable := func(step string, err error) error { return fmt.Errorf("%w: %s: %v", ErrUnavailable, step, err) }
	ws, err := s.workspace(b.user, b.uid)
	if err != nil {
		return unavailable("workspace", err)
	}
	spec := boxSpec{UserDir: filepath.Join(ws, "work"), TmpDir: filepath.Join(ws, "tmp"), Binds: b.cfg.binds,
		UID: b.uid, Shared: b.cfg.shared, Hide: s.hide}
	for _, bm := range b.cfg.binds {
		if err := os.MkdirAll(bm.Dst, 0o755); err != nil {
			return unavailable("bind", err)
		}
	}
	for _, h := range s.cfg.Homes {
		d := HomeDir(s.cfg.Root, b.user, h.Name)
		if err := ensureDir(d, b.uid); err != nil {
			return unavailable("workspace", err)
		}
		spec.Homes = append(spec.Homes, bindMount{Src: d, Dst: h.Dst, RW: true})
	}
	if spec.Passwd, spec.Group, err = passwd(b.uid, b.user); err != nil {
		return unavailable("passwd", err)
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return err
	}

	if b.nb, err = s.net.open(b.cfg.net); err != nil {
		return unavailable("net", err)
	}
	if b.cg, err = s.cg.open(b.cfg.limits); err != nil {
		b.nb.close()
		return unavailable("cgroup", err)
	}
	var closers []func()
	defer func() {
		if err != nil {
			for i := len(closers) - 1; i >= 0; i-- {
				closers[i]()
			}
		}
	}()
	closers = append(closers, b.nb.close, func() { closeScope(b.cg) })

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return unavailable("socketpair", err)
	}
	boxCtrl := os.NewFile(uintptr(fds[1]), "ctrl")
	defer boxCtrl.Close()
	if b.ctrl, err = fileConn(os.NewFile(uintptr(fds[0]), "ctrl")); err != nil {
		return unavailable("socketpair", err)
	}
	closers = append(closers, func() { b.ctrl.Close() })
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	defer pr.Close()
	defer pw.Close()

	errBuf := newCapBuf(8<<10, 0)
	cmd := exec.Command(s.self)
	cmd.Env = []string{initEnv + "=" + modeBox, "GOMAXPROCS=2"}
	cmd.ExtraFiles = []*os.File{pr, boxCtrl}
	cmd.Stdout, cmd.Stderr = errBuf, errBuf
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Pdeathsig:  syscall.SIGKILL,
		Setsid:     true,
	}
	cmd.WaitDelay = 2 * time.Second
	if err = s.spawn.start(cmd); err != nil {
		return unavailable("start", err)
	}
	closers = append(closers, func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	pr.Close()
	boxCtrl.Close()
	// 1 号进程读到参数前一直阻塞，接网与占端口都在它挂载之前。
	if err = b.nb.join(cmd.Process.Pid); err != nil {
		return unavailable("net", err)
	}
	l, err := listenIn(cmd.Process.Pid, ServeAddr)
	if err != nil {
		return unavailable("serve", err)
	}
	// 连接记在本进程身上、不算 box 的 cgroup，要限数量与空闲时长。
	b.srv = &http.Server{Handler: b, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	go b.srv.Serve(limitListen(l, maxServeConns))
	closers = append(closers, func() { b.srv.Close() })
	if _, err = pw.Write(payload); err != nil {
		return unavailable("send spec", err)
	}
	pw.Close()
	b.ctrl.SetReadDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 1)
	if n, rerr := b.ctrl.Read(buf); rerr != nil || n != 1 || buf[0] != 'R' {
		cmd.Process.Kill()
		cmd.Wait()
		msg, _ := errBuf.bytes("")
		err = fmt.Errorf("%w: box setup: %s %v", ErrUnavailable, msg, rerr)
		return err
	}
	b.ctrl.SetReadDeadline(time.Time{})
	b.cmd = cmd
	go func() {
		cmd.Wait()
		s.gone(b)
	}()
	s.cfg.Log.Info("sandbox: box started", "user", b.user, "uid", b.uid, "net", b.cfg.net.mode())
	return nil
}

// gone 在 1 号进程退出后清理：box 里的进程已随 pid namespace 销毁。
func (s *Sandbox) gone(b *box) {
	b.srv.Close()
	b.ctrl.Close()
	b.nb.close()
	if !closeScope(b.cg) {
		s.cfg.Log.Warn("sandbox: box confinement not cleaned up", "user", b.user)
	}
	s.bmu.Lock()
	if s.boxes[b.user] == b {
		delete(s.boxes, b.user)
	}
	s.bmu.Unlock()
	close(b.dead)
	s.cfg.Log.Info("sandbox: box stopped", "user", b.user)
}

// SetAgent 换成新的 agent 配置：配置与之不一致的 box（含正在执行的）立即销毁，下次调用按新配置重建；已有用户目录的配额立即改。
func (s *Sandbox) SetAgent(a Agent) error {
	if err := a.Net.Validate(); err != nil {
		return err
	}
	s.bmu.Lock()
	s.agent = a
	var stale []*box
	for u, b := range s.boxes {
		if !b.isReady() {
			continue
		}
		if cfg, err := s.boxConfig(u, a); err != nil || cfg.key != b.cfg.key {
			delete(s.boxes, u)
			stale = append(stale, b)
		}
	}
	s.bmu.Unlock()
	for _, b := range stale {
		b.destroy()
	}
	// 设不上的只记日志：建 box 时还会再设。
	if err := s.quotaUsers(a); err != nil {
		s.cfg.Log.Warn("sandbox: apply user quota", "err", err)
	}
	return nil
}

// Recycle 销毁这些用户（不给即全部）空闲的 box，返回因有调用在执行而没销毁的用户。
func (s *Sandbox) Recycle(users ...string) (busy []string) {
	return s.recycle(func(b *box) bool { return len(users) == 0 || slices.Contains(users, b.user) })
}

func (s *Sandbox) recycle(match func(*box) bool) (busy []string) {
	s.bmu.Lock()
	var kill []*box
	for u, b := range s.boxes {
		if !match(b) {
			continue
		}
		if !b.isReady() || b.calls > 0 {
			busy = append(busy, u)
			continue
		}
		delete(s.boxes, u)
		kill = append(kill, b)
	}
	s.bmu.Unlock()
	for _, b := range kill {
		b.destroy()
	}
	return busy
}

// Close 销毁所有 box（含正在执行的），停掉空闲回收；退出前调用。
func (s *Sandbox) Close() {
	s.once.Do(func() { close(s.quit) })
	s.bmu.Lock()
	all := make([]*box, 0, len(s.boxes))
	for u, b := range s.boxes {
		delete(s.boxes, u)
		all = append(all, b)
	}
	s.bmu.Unlock()
	for _, b := range all {
		<-b.ready
		b.destroy()
	}
}

// upkeep 每分钟回收空闲超过 BoxIdle 的 box，并删掉进程都已退出的调用 cgroup。
func (s *Sandbox) upkeep() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-t.C:
		}
		now := time.Now()
		s.recycle(func(b *box) bool { return now.Sub(b.used) > s.cfg.BoxIdle })
		s.bmu.Lock()
		live := make([]*box, 0, len(s.boxes))
		for _, b := range s.boxes {
			if b.isReady() && b.err == nil {
				live = append(live, b)
			}
		}
		s.bmu.Unlock()
		for _, b := range live {
			b.sweep()
		}
	}
}
