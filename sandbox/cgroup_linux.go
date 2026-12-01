//go:build linux

package sandbox

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const cfsPeriod = 100000

var controllers = []string{"memory", "pids", "cpu"}

type cgroupV1 struct {
	base map[string]string // controller → <本容器 scope>/agentbox
	seq  atomic.Uint64
}

// setupCgroupV1 定位本进程所在的 v1 scope（挂载点 + /proc/self/cgroup 路径减去挂载 root），
// 只读则 remount,bind,rw，然后在其下建 agentbox/ 并清掉上次崩溃的残留。
func setupCgroupV1() (*cgroupV1, error) {
	self, err := selfCgroups()
	if err != nil {
		return nil, err
	}
	mounts, err := cgroupMounts()
	if err != nil {
		return nil, err
	}
	cg := &cgroupV1{base: map[string]string{}}
	for _, c := range controllers {
		m, ok := mounts[c]
		if !ok {
			return nil, fmt.Errorf("cgroup v1 controller %s not mounted", c)
		}
		rel, ok := self[c]
		if !ok {
			return nil, fmt.Errorf("cgroup v1 controller %s missing in /proc/self/cgroup", c)
		}
		if m.readOnly {
			if err := syscall.Mount("", m.point, "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
				return nil, fmt.Errorf("remount %s rw: %w", m.point, err)
			}
		}
		scope := filepath.Join(m.point, strings.TrimPrefix(rel, m.root))
		if m.root != "/" && !strings.HasPrefix(rel, m.root) {
			return nil, fmt.Errorf("cgroup %s: self path %s outside mount root %s", c, rel, m.root)
		}
		dir := filepath.Join(scope, "agentbox")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		if c == "memory" {
			if err := capMemory(scope, dir); err != nil {
				return nil, err
			}
		}
		cg.base[c] = dir
	}
	cg.reap()
	return cg, nil
}

// reserve 是留给本进程（不在 agentbox/ 下）的内存：所有 box 合计不超过容器上限减去它，OOM 只在沙箱里发生。
const reserve = 192 << 20

func capMemory(scope, dir string) error {
	b, err := os.ReadFile(filepath.Join(scope, "memory.limit_in_bytes"))
	if err != nil {
		return err
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || limit >= 1<<62 {
		return nil
	}
	if limit <= 2*reserve {
		return fmt.Errorf("container memory limit %d too small for the sandbox", limit)
	}
	if err := hierarchical(dir); err != nil {
		return err
	}
	return write(dir, "memory.limit_in_bytes", limit-reserve)
}

type cgMount struct {
	point, root string
	readOnly    bool
}

func cgroupMounts() (map[string]cgMount, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]cgMount{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		a, b := strings.Fields(pre), strings.Fields(post)
		if len(a) < 6 || len(b) < 3 || b[0] != "cgroup" {
			continue
		}
		m := cgMount{point: a[4], root: a[3], readOnly: hasOpt(a[5], "ro")}
		for _, o := range strings.Split(b[2], ",") {
			out[o] = m
		}
	}
	return out, sc.Err()
}

func selfCgroups() (map[string]string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		p := strings.SplitN(line, ":", 3)
		if len(p) != 3 {
			continue
		}
		for _, c := range strings.Split(p[1], ",") {
			out[c] = p[2]
		}
	}
	return out, nil
}

func hasOpt(opts, o string) bool {
	for _, x := range strings.Split(opts, ",") {
		if x == o {
			return true
		}
	}
	return false
}

type v1Scope struct {
	dirs []string // 与 controllers 同序
	seq  *atomic.Uint64
}

func (cg *cgroupV1) describe() string { return "cgroup v1 under " + cg.base["memory"] }

func (cg *cgroupV1) open(l Limits) (confinement, error) {
	parents := make([]string, len(controllers))
	for i, c := range controllers {
		parents[i] = cg.base[c]
	}
	return newV1Scope(parents, fmt.Sprintf("%d-%d", os.Getpid(), cg.seq.Add(1)), l, &cg.seq)
}

func (s *v1Scope) open(l Limits) (confinement, error) {
	return newV1Scope(s.dirs, strconv.FormatUint(s.seq.Add(1), 10), l, s.seq)
}

func newV1Scope(parents []string, name string, l Limits, seq *atomic.Uint64) (*v1Scope, error) {
	s := &v1Scope{seq: seq}
	fail := func(err error) (*v1Scope, error) {
		s.remove()
		return nil, err
	}
	for i, c := range controllers {
		d := filepath.Join(parents[i], name)
		if err := os.Mkdir(d, 0o755); err != nil {
			return fail(err)
		}
		s.dirs = append(s.dirs, d)
		var err error
		switch c {
		case "memory":
			// 下级调用的用量要算进 box：v1 的 memory 默认可能不分层。
			if err = hierarchical(d); err != nil {
				break
			}
			err = write(d, "memory.limit_in_bytes", l.Memory)
			if err == nil {
				// 没开 swap 记账时文件不存在。
				if werr := write(d, "memory.memsw.limit_in_bytes", l.Memory); werr != nil && !errors.Is(werr, os.ErrNotExist) {
					err = werr
				}
			}
		case "pids":
			err = write(d, "pids.max", l.Pids)
		case "cpu":
			if err = write(d, "cpu.cfs_period_us", cfsPeriod); err == nil {
				err = write(d, "cpu.cfs_quota_us", cfsPeriod*l.CPUPercent/100)
			}
		}
		if err != nil {
			return fail(err)
		}
	}
	return s, nil
}

func hierarchical(d string) error {
	f := filepath.Join(d, "memory.use_hierarchy")
	if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	if err := write(d, "memory.use_hierarchy", 1); err != nil {
		return fmt.Errorf("memory.use_hierarchy: %w", err)
	}
	return nil
}

func write(dir, file string, v any) error {
	return os.WriteFile(filepath.Join(dir, file), fmt.Append(nil, v), 0)
}

func (s *v1Scope) procs() []string {
	out := make([]string, len(s.dirs))
	for i, d := range s.dirs {
		out[i] = filepath.Join(d, "cgroup.procs")
	}
	return out
}

func (s *v1Scope) pidsDir() string {
	for i, c := range controllers {
		if c == "pids" && i < len(s.dirs) {
			return s.dirs[i]
		}
	}
	return ""
}

// kill 反复杀到 pids 层级（含下级）里没有进程。
func (s *v1Scope) kill() bool {
	dir := s.pidsDir()
	deadline := time.Now().Add(3 * time.Second)
	for {
		left := members(dir)
		if len(left) == 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		for _, p := range left {
			syscall.Kill(p, syscall.SIGKILL)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *v1Scope) remove() bool {
	ok := true
	for _, d := range s.dirs {
		if !removeTree(d) {
			ok = false
		}
	}
	return ok
}

// removeTree 先删下级再删自己；刚杀掉的进程退出有延迟，EBUSY 时稍等重试。
func removeTree(d string) bool {
	es, _ := os.ReadDir(d)
	ok := true
	for _, e := range es {
		if e.IsDir() && !removeTree(filepath.Join(d, e.Name())) {
			ok = false
		}
	}
	if !ok {
		return false
	}
	for range 10 {
		err := syscall.Rmdir(d)
		if err == nil || errors.Is(err, syscall.ENOENT) {
			return true
		}
		if !errors.Is(err, syscall.EBUSY) {
			return false
		}
		if len(members(d)) > 0 {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// members 是 dir 及其下级 cgroup 里的进程（以本进程的 pid namespace 计）。
func members(dir string) []int {
	if dir == "" {
		return nil
	}
	b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if p, err := strconv.Atoi(f); err == nil {
			out = append(out, p)
		}
	}
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if e.IsDir() {
			out = append(out, members(filepath.Join(dir, e.Name()))...)
		}
	}
	return out
}

func (cg *cgroupV1) reap() {
	names := map[string]bool{}
	for _, c := range controllers {
		es, _ := os.ReadDir(cg.base[c])
		for _, e := range es {
			if e.IsDir() {
				names[e.Name()] = true
			}
		}
	}
	for n := range names {
		s := &v1Scope{}
		for _, c := range controllers {
			s.dirs = append(s.dirs, filepath.Join(cg.base[c], n))
		}
		closeScope(s)
	}
}
