//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func init() {
	Handle("whoami", func(in []byte) (string, error) {
		if string(in) == "bad" {
			return "", UserError("bad input")
		}
		b, err := os.ReadFile("/proc/self/status")
		return string(in) + "|" + string(b), err
	})
	Handle("cat", func([]byte) (string, error) {
		b, err := io.ReadAll(os.Stdin)
		return string(b), err
	})
}

func TestMain(m *testing.M) {
	Init()
	os.Exit(m.Run())
}

// testSandbox 按首次使用的顺序给用户分配 MinUID 起的 uid（真实环境由调用方分配）。
type testSandbox struct {
	*Sandbox
	root string
	mu   sync.Mutex
	uids map[string]int
}

// SetAgent 把 Root/agent 挂到 /agent。
func (s *testSandbox) SetAgent(a Agent) error {
	a.Binds = append(a.Binds, Bind{Src: filepath.Join(s.root, "agent"), Dst: "/agent", MasterRW: true})
	return s.Sandbox.SetAgent(a)
}

func (s *testSandbox) Run(ctx context.Context, req Request) (Result, error) {
	if req.UID == 0 {
		s.mu.Lock()
		if _, ok := s.uids[req.User]; !ok {
			s.uids[req.User] = MinUID + len(s.uids)
		}
		req.UID = s.uids[req.User]
		s.mu.Unlock()
	}
	return s.Sandbox.Run(ctx, req)
}

// 需要 root + CAP_SYS_ADMIN 的容器，见 README"测试"。
func newTest(t *testing.T) (*testSandbox, string) {
	if os.Getenv("AGENTBOX_TEST_SANDBOX") == "" {
		t.Skip("AGENTBOX_TEST_SANDBOX not set")
	}
	root, err := os.MkdirTemp("/srv", "sbx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	return newTestCfg(t, Config{Root: root, MaxConcurrent: 4}), root
}

func newTestCfg(t *testing.T, cfg Config) *testSandbox {
	cfg.Log = slog.Default()
	cfg.SpillDir = testSpill
	cfg.Homes = []Home{{Name: "codex", Dst: "/codex"}, {Name: "claude", Dst: "/claude"}}
	s := New(cfg)
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	t.Cleanup(s.Close)
	ts := &testSandbox{Sandbox: s, root: cfg.Root, uids: map[string]int{}}
	if err := ts.SetAgent(Agent{}); err != nil {
		t.Fatal(err)
	}
	return ts
}

func sh(t *testing.T, s *testSandbox, user, cmd string, timeout time.Duration) Result {
	t.Helper()
	r, err := s.Run(context.Background(), Request{User: user, Argv: []string{"/bin/sh", "-c", cmd},
		Timeout: timeout, Limits: ScriptLimits, OutCap: 64 << 10})
	if err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return r
}

func TestIdentityAndMounts(t *testing.T) {
	s, root := newTest(t)
	os.MkdirAll(filepath.Join(root, "agent"), 0o755)
	os.WriteFile(filepath.Join(root, "agent", "AGENTS.md"), []byte("hi"), 0o644)

	r := sh(t, s, "1001", `id -u; id -un; pwd; echo $HOME; cat /agent/AGENTS.md; echo; ls -A `+root+` | wc -l; echo x > /tmp/f; touch /agent/x 2>/dev/null || echo ro; ps -e | wc -l; env | grep -c MYSQL`, 10*time.Second)
	lines := strings.Split(strings.TrimSpace(string(r.Output)), "\n")
	want := []string{"10000", "u10000", "/work", "/work", "hi", "0", "ro", "4", "0"}
	if len(lines) != len(want) {
		t.Fatalf("output %q", r.Output)
	}
	for i := range want {
		if strings.TrimSpace(lines[i]) != want[i] {
			t.Errorf("line %d: got %q want %q (all %q)", i, lines[i], want[i], r.Output)
		}
	}
	ws := UserDir(root, "1001")
	if b, err := os.ReadFile(filepath.Join(ws, "tmp", "f")); err != nil || string(b) != "x\n" {
		t.Fatalf("tmp file: %q %v", b, err)
	}
	for d, mode := range map[string]os.FileMode{filepath.Join(root, "users"): 0o711, ws: 0o711, filepath.Join(ws, "work"): 0o700, filepath.Join(ws, "tmp"): 0o700} {
		if st, err := os.Stat(d); err != nil || st.Mode().Perm() != mode {
			t.Fatalf("%s mode %v %v", d, st, err)
		}
	}
}

func TestAgentDirMaster(t *testing.T) {
	s, root := newTest(t)
	os.MkdirAll(filepath.Join(root, "agent"), 0o755)
	os.Chmod(filepath.Join(root, "agent"), 0o777)
	run := func(master string) string {
		t.Helper()
		if err := s.SetAgent(Agent{Master: master}); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(sh(t, s, "1001", "touch /agent/x 2>/dev/null && echo rw || echo ro", 10*time.Second).Output))
	}
	if got := run(""); got != "ro" {
		t.Fatalf("user: %s", got)
	}
	if got := run("1001"); got != "rw" {
		t.Fatalf("master: %s", got)
	}
	if got := run("1002"); got != "ro" {
		t.Fatalf("master changed: %s", got)
	}
}

// 共享区：每个人的 HOME 下挂同一份，中间目录归使用者，目录内改名可用；软链或已有文件即建不了 box；配置变了 box 重建。
func TestShared(t *testing.T) {
	s, root := newTest(t)
	sh(t, s, "1003", "ln -s /tmp .cfg", 10*time.Second)
	pub := []Shared{{Name: "pub", Mounts: []Mount{{Src: "cfg", Dst: ".cfg"}, {Src: "k/x", Dst: ".local/share/x"}}}}
	os.MkdirAll(SharedSource(root, "pub"), 0o777)
	os.Chmod(SharedSource(root, "pub"), 0o777)
	if err := s.SetAgent(Agent{Shared: pub}); err != nil {
		t.Fatal(err)
	}
	run := func(user, cmd string) string {
		t.Helper()
		return strings.Join(strings.Fields(string(sh(t, s, user, cmd, 10*time.Second).Output)), " ")
	}
	if got := run("1001", "echo a > ~/.cfg/t; mv ~/.cfg/t ~/.cfg/f && echo b > ~/.local/share/x/g && stat -c %u ~/.local ~/.local/share; touch ~/.local/y && echo ok"); got != "10001 10001 ok" {
		t.Fatalf("user1: %q", got)
	}
	if got := run("1002", "cat ~/.cfg/f ~/.local/share/x/g"); got != "a b" {
		t.Fatalf("user2: %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(SharedSource(root, "pub"), "k", "x", "g")); string(b) != "b\n" {
		t.Fatalf("source: %q", b)
	}
	if _, err := s.Run(context.Background(), Request{User: "1003", Argv: []string{"/bin/true"}, Timeout: 10 * time.Second}); err == nil {
		t.Fatal("mounted over a symlink")
	}
	if err := s.SetAgent(Agent{}); err != nil {
		t.Fatal(err)
	}
	if got := run("1002", "ls -A ~/.cfg | wc -l"); got != "0" {
		t.Fatalf("after removal: %q", got)
	}
}

func TestIsolationBetweenUsers(t *testing.T) {
	s, root := newTest(t)
	sh(t, s, "1001", "echo secret > /work/s; chmod 644 /work/s; nohup sleep 100 >/dev/null 2>&1 &", 10*time.Second)
	r := sh(t, s, "1002", "cat "+filepath.Join(UserDir(root, "1001"), "work", "s")+" 2>&1; id -u; ps -e | grep -c sleep", 10*time.Second)
	if strings.Contains(string(r.Output), "secret") || !strings.Contains(string(r.Output), "10001") || !strings.HasSuffix(strings.TrimSpace(string(r.Output)), "0") {
		t.Fatalf("cross read: %q", r.Output)
	}
	// 根目录只读，/dev/shm、/var/tmp 每个 box 各一份。
	sh(t, s, "1001", "echo a > /dev/shm/x; echo a > /var/tmp/x", 10*time.Second)
	r = sh(t, s, "1002", `ls /dev/shm/x /var/tmp/x 2>/dev/null | wc -l; awk '$5=="/"{split($6,o,",");print o[1]}' /proc/self/mountinfo`, 10*time.Second)
	if strings.Join(strings.Fields(string(r.Output)), " ") != "0 ro" {
		t.Fatalf("shared writable dirs: %q", r.Output)
	}
}

func cgroupsEmpty(t *testing.T, s *testSandbox) {
	t.Helper()
	for _, c := range controllers {
		es, _ := os.ReadDir(s.cg.(*cgroupV1).base[c])
		for _, e := range es {
			if e.IsDir() {
				t.Fatalf("cgroup %s leftover %s", c, e.Name())
			}
		}
	}
}

// 正常结束时留在后台的进程照常运行、之后的调用看得到；超时杀光本次调用起的进程；box 回收后全部不在。
func TestBackgroundAndTimeout(t *testing.T) {
	s, root := newTest(t)
	work := filepath.Join(UserDir(root, "1001"), "work")
	r := sh(t, s, "1001", "setsid nohup sh -c 'sleep 2; echo kept > /work/kept' >/dev/null 2>&1 & echo started", 10*time.Second)
	if strings.TrimSpace(string(r.Output)) != "started" || r.Exit != 0 {
		t.Fatalf("bg: %+v %q", r, r.Output)
	}
	r = sh(t, s, "1001", "sh -c 'sleep 2; echo leaked > /work/leak' & sleep 30", time.Second)
	if !r.TimedOut || r.Duration > 5*time.Second {
		t.Fatalf("timeout: %+v", r)
	}
	// 留在后台的进程拿着输出不放，调用不等它。
	r = sh(t, s, "1001", "echo hi; sleep 30 &", 10*time.Second)
	if strings.TrimSpace(string(r.Output)) != "hi" || r.Duration > 3*time.Second {
		t.Fatalf("held output: %+v %q", r, r.Output)
	}
	time.Sleep(3 * time.Second)
	if b, err := os.ReadFile(filepath.Join(work, "kept")); err != nil || string(b) != "kept\n" {
		t.Fatalf("background process killed: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(work, "leak")); err == nil {
		t.Fatal("process of a timed out call survived")
	}
	sh(t, s, "1001", "echo x > /tmp/shared; nohup sleep 100 >/dev/null 2>&1 &", 10*time.Second)
	if r := sh(t, s, "1001", "cat /tmp/shared; pgrep -x sleep | wc -l", 10*time.Second); strings.Join(strings.Fields(string(r.Output)), " ") != "x 2" {
		t.Fatalf("not shared across calls: %q", r.Output)
	}
	if busy := s.Recycle(); len(busy) != 0 {
		t.Fatalf("busy %v", busy)
	}
	if r := sh(t, s, "1001", "pgrep -x sleep | wc -l", 10*time.Second); strings.TrimSpace(string(r.Output)) != "0" {
		t.Fatalf("processes survived recycle: %q", r.Output)
	}
	s.Recycle()
	cgroupsEmpty(t, s)
}

// 命令自己 exit 125 不是沙箱故障。
func TestExit125(t *testing.T) {
	s, _ := newTest(t)
	if r := sh(t, s, "1001", "echo x; exit 125", 10*time.Second); r.Exit != exitSetup {
		t.Fatalf("%+v", r)
	}
	_, err := s.Run(context.Background(), Request{User: "1001", Argv: []string{"/nonexistent"}, Limits: ScriptLimits, OutCap: 4096})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exec failure: %v", err)
	}
}

func TestLimitListener(t *testing.T) {
	l0, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := limitListen(l0, 2)
	defer l.Close()
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for range 3 {
		c, err := net.Dial("tcp4", l0.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	first := <-accepted
	<-accepted
	select {
	case <-accepted:
		t.Fatal("accepted over the limit")
	case <-time.After(200 * time.Millisecond):
	}
	first.Close()
	first.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("slot not released")
	}
}

// box 满了先回收最久没用的空闲 box，都在忙则拒绝；上限与 box 的限制经 SetAgent 热改，限制变了 box 重建。
func TestMaxBoxes(t *testing.T) {
	s, root := newTest(t)
	if err := s.SetAgent(Agent{MaxBoxes: 1}); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	sh(t, s, "a", "nohup sleep 100 >/dev/null 2>&1 &", 10*time.Second)
	if st, err := os.Stat(UserDir(root, "a")); err != nil || st.ModTime().Before(before) {
		t.Fatalf("last use not marked: %v", err)
	}
	if err := s.SetAgent(Agent{MaxBoxes: 1, BoxLimits: Limits{Memory: 1 << 30, Pids: 512, CPUPercent: 100}}); err != nil {
		t.Fatal(err)
	}
	if r := sh(t, s, "a", "pgrep -x sleep | wc -l", 10*time.Second); strings.TrimSpace(string(r.Output)) != "0" {
		t.Fatalf("box kept after limits changed: %q", r.Output)
	}
	sh(t, s, "a", "nohup sleep 100 >/dev/null 2>&1 &", 10*time.Second)
	sh(t, s, "b", "true", 10*time.Second)
	if r := sh(t, s, "a", "pgrep -x sleep | wc -l", 10*time.Second); strings.TrimSpace(string(r.Output)) != "0" {
		t.Fatalf("evicted box kept processes: %q", r.Output)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(context.Background(), Request{User: "a", Argv: []string{"/bin/sleep", "2"}, Timeout: 10 * time.Second, Limits: ScriptLimits})
	}()
	time.Sleep(500 * time.Millisecond)
	if _, err := s.Run(context.Background(), Request{User: "b", Argv: []string{"/bin/true"}, Limits: ScriptLimits}); !errors.Is(err, ErrBoxesFull) {
		t.Fatalf("full: %v", err)
	}
	<-done
}

func TestLimits(t *testing.T) {
	s, _ := newTest(t)
	r := sh(t, s, "1001", "for i in $(seq 100); do sleep 5 & done; echo spawned", 20*time.Second)
	if !strings.Contains(string(r.Output), "fork") {
		t.Fatalf("pids limit not applied: %+v %q", r, r.Output)
	}
	r = sh(t, s, "1001", "head -c 600m /dev/zero | tail -c 600m > /dev/null; echo $?", 20*time.Second)
	if r.Exit == 0 && strings.TrimSpace(string(r.Output)) == "0" {
		t.Fatalf("memory limit not applied: %q", r.Output)
	}
}

// TestSeccomp：改项目号的 ioctl 被 seccomp 拒绝（EPERM），配额才绕不过去；别的系统调用照常。
func TestSeccomp(t *testing.T) {
	s, _ := newTest(t)
	r := sh(t, s, "1001", `python3 -c "
import fcntl, os
f = os.open('/work/x', os.O_CREAT | os.O_RDWR)
try:
    fcntl.ioctl(f, 0x401c5820, bytearray(28))
except OSError as e:
    print('errno', e.errno)
"; grep Seccomp: /proc/self/status`, 20*time.Second)
	if !strings.Contains(string(r.Output), "errno 1\n") || !strings.Contains(string(r.Output), "Seccomp:\t2") {
		t.Fatalf("seccomp: %+v %q", r, r.Output)
	}
}

func TestOp(t *testing.T) {
	s, _ := newTest(t)
	r, err := s.Run(context.Background(), Request{User: "1001", Op: "whoami", Input: []byte("in"), Limits: ToolLimits, OutCap: 1 << 20})
	if err != nil || r.Exit != 0 || !strings.HasPrefix(string(r.Output), "in|") || !strings.Contains(string(r.Output), "Uid:\t10000\t10000\t10000\t10000") ||
		!strings.Contains(string(r.Output), "CapEff:\t0000000000000000") || !strings.Contains(string(r.Output), "NoNewPrivs:\t1") {
		t.Fatalf("op: %+v %v %s", r, err, r.Output)
	}
	r, err = s.Run(context.Background(), Request{User: "1001", Op: "whoami", Input: []byte("bad"), Limits: ToolLimits, OutCap: 1 << 20})
	if err != nil || r.Exit != ExitUserError || string(r.Output) != "bad input" {
		t.Fatalf("user error: %+v %v", r, err)
	}
	if _, err := s.Run(context.Background(), Request{User: "../x", Op: "whoami"}); err != ErrBadUser {
		t.Fatalf("bad user: %v", err)
	}
	r, err = s.Run(context.Background(), Request{User: "1001", Op: "cat", Stdin: strings.NewReader("piped"), Limits: ToolLimits, OutCap: 4096})
	if err != nil || string(r.Output) != "piped" {
		t.Fatalf("stdin: %+v %v", r, err)
	}
}

func TestUploadSlots(t *testing.T) {
	s, _ := newTest(t)
	pr, pw := io.Pipe()
	defer pw.Close()
	go s.Run(context.Background(), Request{User: "1001", Op: "cat", Stdin: pr, Limits: ToolLimits, OutCap: 4096})
	pw.Write([]byte("x"))
	if _, err := s.Run(context.Background(), Request{User: "1002", Op: "cat", Stdin: strings.NewReader(""), Limits: ToolLimits}); !errors.Is(err, ErrUploadsBusy) {
		t.Fatalf("second upload: %v", err)
	}
	if r := sh(t, s, "1002", "echo ok", 10*time.Second); string(r.Output) != "ok\n" {
		t.Fatalf("foreground blocked by upload: %+v", r)
	}
}

// AGENTBOX_TEST_NET="公网 ip:port|内网 ip:port|平台 ip:port"，如 "223.5.5.5:443|192.168.117.130:22|192.168.117.130:6379"。
// 容器须带 SYS_ADMIN、NET_ADMIN 且已开 ip_forward（docker --sysctl net.ipv4.ip_forward=1），测试自己装平台底线。
func TestNetModes(t *testing.T) {
	spec := os.Getenv("AGENTBOX_TEST_NET")
	if spec == "" {
		t.Skip("AGENTBOX_TEST_NET not set")
	}
	addrs := strings.Split(spec, "|")
	pub, inner, plat := addrs[0], addrs[1], addrs[2]
	platAP := netip.MustParseAddrPort(plat)
	if err := InstallFloor(Floor{Pool: DefaultPool, Deny: []Dest{{Prefix: netip.PrefixFrom(platAP.Addr(), 32), Port: int(platAP.Port())}}}); err != nil {
		t.Fatal(err)
	}
	root, _ := os.MkdirTemp("/srv", "net")
	defer os.RemoveAll(root)
	s := newTestCfg(t, Config{Root: root, MaxConcurrent: 8, DNS: ResolvConfServers(), MustBlock: []string{plat}})
	dest := func(ap string) Dest {
		a := netip.MustParseAddrPort(ap)
		return Dest{Prefix: netip.PrefixFrom(a.Addr(), 32), Port: int(a.Port())}
	}
	setNet := func(n Net) {
		if err := s.SetAgent(Agent{Net: n}); err != nil {
			t.Fatal(err)
		}
	}
	probe := func(n Net) string {
		setNet(n)
		in, _ := json.Marshal([]string{pub, inner, plat})
		r, err := s.Run(context.Background(), Request{User: "1001", Op: "_netcheck", Input: in, Limits: ToolLimits, OutCap: 4096})
		if err != nil || r.Exit != 0 {
			t.Fatalf("%+v: %v %+v", n, err, r)
		}
		return string(r.Output)
	}
	for _, c := range []struct {
		name string
		net  Net
		want string
	}{
		{"none", Net{}, ""},
		{"allow public", Net{Mode: NetAllow, Allow: []Dest{dest(pub)}}, pub},
		{"allow inner", Net{Mode: NetAllow, Allow: []Dest{dest(inner)}}, inner},
		{"public", Net{Mode: NetPublic}, pub + "," + inner},
		{"floor wins", Net{Mode: NetAllow, Allow: []Dest{dest(pub), dest(plat)}}, pub},
	} {
		if got := probe(c.net); got != c.want {
			t.Errorf("%s: reachable %q, want %q", c.name, got, c.want)
		}
	}

	bash := func(n Net, cmd string) string {
		setNet(n)
		r, err := s.Run(context.Background(), Request{User: "1001", Argv: []string{"/bin/sh", "-c", cmd},
			Timeout: 20 * time.Second, Limits: ScriptLimits, OutCap: 64 << 10})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(r.Output))
	}

	// eth0 两端都有 fe80 地址，IPv6 不能绕过规则连到 pod 本机端口。
	bash(Net{Mode: NetPublic}, "true")
	l6, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l6.Close()
	var ll netip.Addr
	links, _ := netlink.LinkList()
	for _, l := range links {
		if strings.HasPrefix(l.Attrs().Name, vethPrefix) {
			as, _ := netlink.AddrList(l, netlink.FAMILY_V6)
			for _, a := range as {
				if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.IsLinkLocalUnicast() {
					ll = ip
				}
			}
		}
	}
	if !ll.IsValid() {
		t.Fatal("no link-local address on the host veth")
	}
	time.Sleep(2 * time.Second) // 等 DAD 结束
	cmd := fmt.Sprintf("timeout 5 bash -c 'exec 3<>/dev/tcp/%s%%eth0/%d' 2>/dev/null && echo open || echo blocked", ll, l6.Addr().(*net.TCPAddr).Port)
	if got := bash(Net{Mode: NetPublic}, cmd); got != "blocked" {
		t.Errorf("ipv6 link-local: %q", got)
	}
	if got := bash(Net{}, "hostname; getent hosts sandbox | wc -l; getent hosts deb.debian.org >/dev/null && echo resolved || echo nodns"); got != "sandbox\n1\nnodns" {
		t.Errorf("none: %q", got)
	}
	if got := bash(Net{Mode: NetPublic}, "getent hosts deb.debian.org >/dev/null && echo resolved"); got != "resolved" {
		t.Errorf("public dns: %q", got)
	}
	if got := bash(Net{Mode: NetAllow}, "getent hosts deb.debian.org >/dev/null && echo resolved || echo nodns"); got != "nodns" {
		t.Errorf("allow without dns: %q", got)
	}
	if got := bash(Net{Mode: NetAllow, DNS: true}, "getent hosts deb.debian.org >/dev/null && echo resolved"); got != "resolved" {
		t.Errorf("allow dns: %q", got)
	}

	// 多个用户的 box 并发，看每次调用的开销；销毁后不留 veth。
	for _, n := range []Net{{}, {Mode: NetPublic}} {
		setNet(n)
		start := time.Now()
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Go(func() {
				if _, err := s.Run(context.Background(), Request{User: fmt.Sprintf("p%d", i%4), Argv: []string{"/bin/true"}, Limits: ScriptLimits}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		t.Logf("mode %q: 16 calls of 4 users (8 concurrent) in %v", n.mode(), time.Since(start))
		start = time.Now()
		for range 20 {
			bash(n, "true")
		}
		t.Logf("mode %q: %v per sequential call", n.mode(), time.Since(start)/20)
	}
	s.Close()
	time.Sleep(500 * time.Millisecond)
	links, _ = netlink.LinkList()
	for _, l := range links {
		if strings.HasPrefix(l.Attrs().Name, vethPrefix) {
			t.Errorf("leftover link %s", l.Attrs().Name)
		}
	}
}

// coderOverlay 与 builtin 给编码 agent 的 overlay 同形。
func coderOverlay(coder string, master bool) *Overlay {
	dir, cfg, skills, memory := "/etc/codex", "/etc/codex/managed_config.toml", "/etc/codex/skills", "/codex/AGENTS.md"
	if coder == "claude" {
		dir, cfg, skills, memory = "/etc/claude-code", "/etc/claude-code/managed-settings.json", "/etc/claude-code/.claude/skills", "/etc/claude-code/CLAUDE.md"
	}
	mem := Link{Path: memory, Old: "/agent/MEMORY.md", Need: "file"}
	if master {
		mem.Target = mem.Old
	}
	return &Overlay{Dir: dir, Files: []File{{Path: cfg, Data: []byte("{}")}},
		Links: []Link{{Path: skills, Target: "/agent/skills", Need: "dir"}, mem}}
}

func TestCoderMemory(t *testing.T) {
	s, root := newTest(t)
	mem := filepath.Join(root, "agent", "MEMORY.md")
	os.MkdirAll(filepath.Dir(mem), 0o755)
	os.WriteFile(mem, []byte("remember"), 0o644)
	master := false
	run := func(user, coder, cmd string) string {
		t.Helper()
		r, err := s.Run(context.Background(), Request{User: user, Argv: []string{"/bin/sh", "-c", cmd}, Long: true, Overlay: coderOverlay(coder, master),
			Timeout: 10 * time.Second, Limits: ScriptLimits, OutCap: 64 << 10})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(r.Output)), " ")
	}
	if err := s.SetAgent(Agent{Master: "1001"}); err != nil {
		t.Fatal(err)
	}
	master = true
	if got := run("1002", "claude", "readlink /etc/claude-code/CLAUDE.md; cat /etc/claude-code/CLAUDE.md; echo; ls -A /etc/claude-code/.claude 2>/dev/null | wc -l"); got != "/agent/MEMORY.md remember 0" {
		t.Fatalf("claude: %q", got)
	}
	if got := run("1002", "codex", "readlink /codex/AGENTS.md; cat /codex/AGENTS.md"); got != "/agent/MEMORY.md remember" {
		t.Fatalf("codex: %q", got)
	}
	os.MkdirAll(filepath.Join(root, "agent", "skills"), 0o755)
	if got := run("1002", "claude", "readlink /etc/claude-code/.claude/skills; readlink /etc/codex/skills || echo none"); got != "/agent/skills none" {
		t.Fatalf("skills: %q", got)
	}
	os.Remove(mem)
	if got := run("1002", "codex", "ls -A /codex | grep -c AGENTS; echo mine > /codex/AGENTS.md"); got != "0" {
		t.Fatalf("stale link kept: %q", got)
	}
	os.WriteFile(mem, []byte("remember"), 0o644)
	if got := run("1002", "codex", "cat /codex/AGENTS.md"); got != "mine" {
		t.Fatalf("user file replaced: %q", got)
	}
	if err := s.SetAgent(Agent{}); err != nil {
		t.Fatal(err)
	}
	master = false
	if got := run("1003", "claude", "ls -A /etc/claude-code 2>/dev/null | grep -c CLAUDE; ls -A /codex 2>/dev/null | grep -c AGENTS"); got != "0 0" {
		t.Fatalf("readonly agent: %q", got)
	}
}

func TestSpill(t *testing.T) {
	s, root := newTest(t)
	run := func(cmd string) Result {
		r, err := s.Run(context.Background(), Request{User: "1001", Argv: []string{"/bin/sh", "-c", cmd},
			Timeout: 10 * time.Second, Limits: ScriptLimits, OutCap: 1024, Spill: true})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run("seq 10"); r.Spill != "" || r.Truncated {
		t.Fatalf("short output spilled: %+v", r)
	}
	r := run("seq 1000; echo err >&2")
	if !r.Truncated || !strings.HasPrefix(r.Spill, "/work/"+testSpill+"/") || !strings.Contains(string(r.Output), "lines truncated, full output: "+r.Spill) {
		t.Fatalf("spill %q output %q", r.Spill, r.Output)
	}
	// 模型在沙箱里能读到完整输出。
	if got := run("wc -l < " + r.Spill + "; tail -1 " + r.Spill); strings.Fields(string(got.Output))[0] != "1001" || !strings.HasSuffix(strings.TrimSpace(string(got.Output)), "err") {
		t.Fatalf("read spill: %q", got.Output)
	}
	host := filepath.Join(UserDir(root, "1001"), "work", testSpill, filepath.Base(r.Spill))
	st, err := os.Stat(host)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("spill file: %v %v", st, err)
	}
	if n, err := CleanSpill(root, testSpill, time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("clean: %d %v", n, err)
	}
}

// Serve 在 none 模式下也能从沙箱里连上（只走 lo），按令牌分给各次调用，结束即注销；同一用户的并发调用各用各的。
func TestServe(t *testing.T) {
	s, _ := newTest(t)
	var hits sync.Map
	h := func(tag string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Store(tag, r.Header.Get("X-Api-Key"))
			w.Write([]byte("pong-" + tag))
		})
	}
	get := func(token string) string {
		return "exec 3<>/dev/tcp/127.0.0.1/41641 && printf 'GET / HTTP/1.0\\r\\nX-Api-Key: " + token + "\\r\\n\\r\\n' >&3 && cat <&3"
	}
	var wg sync.WaitGroup
	for _, c := range []struct{ user, tag string }{{"u-a", "a"}, {"u-b", "b"}, {"u-a", "c"}} {
		wg.Go(func() {
			r, err := s.Run(context.Background(), Request{User: c.user, Argv: []string{"/bin/bash", "-c", "sleep 0.5; " + get("k"+c.tag)},
				Serve: h(c.tag), ServeToken: "k" + c.tag, Timeout: 10 * time.Second, Limits: ScriptLimits, OutCap: 4096})
			if err != nil || r.Exit != 0 || !strings.HasSuffix(string(r.Output), "pong-"+c.tag) {
				t.Errorf("%s: %v exit %d %q", c.tag, err, r.Exit, r.Output)
			}
		})
	}
	wg.Wait()
	if v, _ := hits.Load("a"); v != "ka" {
		t.Errorf("handler a got %v", v)
	}
	if r, err := s.Run(context.Background(), Request{User: "u-a", Argv: []string{"/bin/bash", "-c", get("ka")}, Timeout: 5 * time.Second,
		Limits: ScriptLimits, OutCap: 4096}); err != nil || !strings.Contains(string(r.Output), "401") {
		t.Errorf("token after the call: %q", r.Output)
	}
}

// TestQuota：使用者配额经 SetAgent 热改（box 不重建），主人不限；AGENTBOX_TEST_QUOTA_ROOT 是挂了 prjquota 的 xfs 上的目录。
func TestQuota(t *testing.T) {
	base := os.Getenv("AGENTBOX_TEST_QUOTA_ROOT")
	if os.Getenv("AGENTBOX_TEST_SANDBOX") == "" || base == "" {
		t.Skip("AGENTBOX_TEST_SANDBOX or AGENTBOX_TEST_QUOTA_ROOT not set")
	}
	root, err := os.MkdirTemp(base, "sbx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	s := newTestCfg(t, Config{Root: root, MaxConcurrent: 4, Quota: true})
	set := func(q Quota) {
		if err := s.SetAgent(Agent{Master: "boss", UserQuota: q}); err != nil {
			t.Fatal(err)
		}
	}
	write := "head -c 16m /dev/zero > /work/f && echo ok; rm -f /work/f"
	set(Quota{Bytes: 8 << 20, Files: 1000})
	if r := sh(t, s, "u1", "nohup sleep 100 >/dev/null 2>&1 & "+write, 20*time.Second); strings.Contains(string(r.Output), "ok") {
		t.Fatalf("bytes limit not applied: %q", r.Output)
	}
	if r := sh(t, s, "boss", write, 20*time.Second); !strings.Contains(string(r.Output), "ok") {
		t.Fatalf("master limited: %q", r.Output)
	}
	set(Quota{Bytes: 64 << 20, Files: 20})
	if r := sh(t, s, "u1", "pgrep -x sleep | wc -l; "+write, 20*time.Second); string(r.Output) != "1\nok\n" {
		t.Fatalf("raised limit: %q", r.Output)
	}
	if r := sh(t, s, "u1", "for i in $(seq 50); do touch /work/n$i 2>/dev/null || break; done; ls /work | wc -l", 20*time.Second); strings.TrimSpace(string(r.Output)) == "50" {
		t.Fatalf("files limit not applied: %q", r.Output)
	}
}
