//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	prSetPdeathsig  = 1
	prSetNoNewPrivs = 38
	bindFlags       = syscall.MS_NOSUID | syscall.MS_NODEV
	hideFlags       = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_RDONLY
)

// Init 必须是 main（及测试的 TestMain）里的第一件事：本进程若是 box 的 1 号进程或其中的一次调用，执行完直接退出。
func Init() {
	switch os.Getenv(initEnv) {
	case modeBox:
		os.Exit(boxMain())
	case modeCall:
		os.Exit(callMain())
	}
}

// boxMain 挂好 box 级的目录后留作 supervisor，不降权。
func boxMain() int {
	f := os.NewFile(3, "spec")
	var spec boxSpec
	if err := json.NewDecoder(f).Decode(&spec); err != nil {
		return setupFail("read spec", err)
	}
	f.Close()
	if err := mountAll(spec); err != nil {
		return setupFail("mount", err)
	}
	if err := syscall.Sethostname([]byte("sandbox")); err != nil {
		return setupFail("hostname", err)
	}
	if err := os.Chdir(WorkDir); err != nil {
		return setupFail("chdir", err)
	}
	if err := supervise(os.NewFile(4, "ctrl")); err != nil {
		return setupFail("supervise", err)
	}
	return 0
}

// callMain 是一次调用：supervisor 把它写进本次的 cgroup 后才发来参数。
func callMain() int {
	// prctl 只作用于当前线程，exec 也必须在同一线程上。
	runtime.LockOSThread()
	f := os.NewFile(3, "spec")
	var spec callSpec
	if err := json.NewDecoder(f).Decode(&spec); err != nil {
		return setupFail("read spec", err)
	}
	f.Close()
	if o := spec.Overlay; o != nil {
		// supervisor 起本进程时已 unshare 出私有的 mount namespace，overlay 只在本次调用里可见。
		if err := mountOverlay(o); err != nil {
			return setupFail("mount", err)
		}
	}
	if err := os.Chdir(WorkDir); err != nil {
		return setupFail("chdir", err)
	}
	// pod 级 OOM 时先杀用户的进程。
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0); err != nil {
		return setupFail("oom_score_adj", err)
	}
	if err := drop(spec.UID); err != nil {
		return setupFail("drop privileges", err)
	}
	if spec.Op != "" {
		return runOp(spec)
	}
	if len(spec.Argv) == 0 {
		return setupFail("exec", errors.New("empty argv"))
	}
	return setupFail("exec", syscall.Exec(spec.Argv[0], spec.Argv, spec.Env))
}

func setupFail(step string, err error) int {
	fmt.Fprintf(os.Stderr, "%s%s: %v\n", setupPrefix, step, err)
	return exitSetup
}

func mountAll(s boxSpec) error {
	steps := []func() error{
		func() error { return mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "") },
		func() error {
			return mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "hidepid=2")
		},
		// 老内核里 pid namespace 的 proc 超级块在 1 号进程出生时就建好了，mount 带的选项不生效，要 remount 才能藏起 supervisor。
		func() error {
			return mount("proc", "/proc", "proc", syscall.MS_REMOUNT|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "hidepid=2")
		},
		func() error { return bind(s.UserDir, WorkDir, bindFlags) },
		func() error { return bind(s.TmpDir, "/tmp", bindFlags) },
		func() error { return bind(s.TmpDir, "/var/tmp", bindFlags) },
		func() error {
			return mount("tmpfs", "/dev/shm", "tmpfs", bindFlags, "size=64m,nr_inodes=8192,mode=1777")
		},
		func() error { return bind(s.Passwd, "/etc/passwd", bindFlags|syscall.MS_RDONLY) },
		func() error { return bind(s.Group, "/etc/group", bindFlags|syscall.MS_RDONLY) },
		func() error { return bind(hostsFile, "/etc/hosts", bindFlags|syscall.MS_RDONLY) },
	}
	for _, m := range append(slices.Clip(s.Binds), s.Homes...) {
		flags := uintptr(bindFlags | syscall.MS_RDONLY)
		if m.RW {
			flags = bindFlags
		}
		steps = append(steps, func() error { return bind(m.Src, m.Dst, flags) })
	}
	for _, m := range s.Shared {
		steps = append(steps, func() error { return mountShared(m, s.UID) })
	}
	// 盖住数据根与 passwd 目录必须在 bind 之后：bind 已经拿到了源目录。
	for _, h := range s.Hide {
		steps = append(steps, func() error { return mount("tmpfs", h, "tmpfs", hideFlags, "size=4k,mode=755") })
	}
	// 容器根目录各 box 共用，只读后用户之间没有共享的可写处，也写不满节点的磁盘。
	steps = append(steps, func() error { return mount("", "/", "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY, "") })
	for _, f := range steps {
		if err := f(); err != nil {
			return err
		}
	}
	return nil
}

// mountShared 两端都逐级 openat + O_NOFOLLOW、缺的建上，经 /proc/self/fd 挂载，软链与已有的非目录一律报错。
// 共享区里建的归 root、0777（WatchShared 也会放开），工作目录里建的归使用者。
func mountShared(m sharedMount, uid int) error {
	src, err := openDir(m.Root, m.Src, 0, 0o777)
	if err != nil {
		return fmt.Errorf("shared %s: %w", m.Src, err)
	}
	defer unix.Close(src)
	dst, err := openDir(WorkDir, m.Dst, uid, 0o755)
	if err != nil {
		return fmt.Errorf("~/%s: %w", m.Dst, err)
	}
	err = mount(fdPath(src), fdPath(dst), "", syscall.MS_BIND, "")
	unix.Close(dst)
	if err != nil {
		return err
	}
	// 挂上后重新打开才是新挂载的根，remount 的选项才落在它上面。
	if dst, err = openDir(WorkDir, m.Dst, uid, 0o755); err != nil {
		return fmt.Errorf("~/%s: %w", m.Dst, err)
	}
	defer unix.Close(dst)
	return mount("", fdPath(dst), "", syscall.MS_REMOUNT|syscall.MS_BIND|bindFlags, "")
}

func openDir(root, rel string, uid int, mode uint32) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(root, flags, 0)
	if err != nil {
		return -1, err
	}
	for _, name := range strings.Split(rel, "/") {
		if name == "." {
			continue
		}
		next, err := unix.Openat(fd, name, flags, 0)
		if errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, name, 0o700); err == nil {
				if next, err = unix.Openat(fd, name, flags, 0); err == nil {
					err = errors.Join(unix.Fchown(next, uid, uid), unix.Fchmod(next, mode))
				}
			}
		}
		unix.Close(fd)
		if err != nil {
			if next > 0 {
				unix.Close(next)
			}
			return -1, fmt.Errorf("%s: %w", name, err)
		}
		fd = next
	}
	return fd, nil
}

func fdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

func mountOverlay(o *Overlay) error {
	if err := mount("tmpfs", o.Dir, "tmpfs", bindFlags|syscall.MS_NOEXEC, "size=64k,mode=755"); err != nil {
		return err
	}
	for _, f := range o.Files {
		if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f.Path, f.Data, 0o644); err != nil {
			return err
		}
	}
	for _, l := range o.Links {
		if !linkReady(l) {
			l.Target = ""
		}
		if err := placeLink(l, strings.HasPrefix(l.Path, o.Dir+"/")); err != nil {
			return err
		}
	}
	return mount("", o.Dir, "", syscall.MS_REMOUNT|bindFlags|syscall.MS_NOEXEC|syscall.MS_RDONLY, "")
}

// linkReady 看 Target 是否满足 Need（不跟随软链）。
func linkReady(l Link) bool {
	if l.Need == "" || l.Target == "" {
		return true
	}
	st, err := os.Lstat(l.Target)
	if err != nil {
		return false
	}
	if l.Need == "dir" {
		return st.IsDir()
	}
	return st.Mode().IsRegular()
}

// placeLink 在 overlay 的 tmpfs 里直接建；在其外的只替换或删掉自己以前建的软链，不跟随、不碰用户的文件。
func placeLink(l Link, managed bool) error {
	if managed {
		if l.Target == "" {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(l.Path), 0o755); err != nil {
			return err
		}
		return os.Symlink(l.Target, l.Path)
	}
	st, err := os.Lstat(l.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case st.Mode()&fs.ModeSymlink == 0:
		return nil
	default:
		if t, _ := os.Readlink(l.Path); t != l.Old {
			return nil
		}
		if err := os.Remove(l.Path); err != nil {
			return err
		}
	}
	if l.Target == "" {
		return nil
	}
	return os.Symlink(l.Target, l.Path)
}

func mount(src, dst, fstype string, flags uintptr, data string) error {
	if err := syscall.Mount(src, dst, fstype, flags, data); err != nil {
		return fmt.Errorf("%s on %s: %w", src, dst, err)
	}
	return nil
}

func bind(src, dst string, flags uintptr) error {
	if err := mount(src, dst, "", syscall.MS_BIND, ""); err != nil {
		return err
	}
	return mount("", dst, "", syscall.MS_REMOUNT|syscall.MS_BIND|flags, "")
}

// drop 降权后 root 的能力集随之清空；no_new_privs 让 setuid 程序也提不了权，seccomp 挡住改项目号（配额）。
func drop(uid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setresgid(uid, uid, uid); err != nil {
		return err
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return err
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return e
	}
	if err := denyProjectChange(); err != nil {
		return err
	}
	// 改凭据会清掉 pdeathsig，重新设上。
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetPdeathsig, uintptr(syscall.SIGKILL), 0); e != 0 {
		return e
	}
	return nil
}

func runOp(s callSpec) int {
	// Op 按 cwd 与 HOME 解析路径，和命令看到的一致。
	os.Setenv("HOME", WorkDir)
	return RunOp(s.Op, s.Input)
}
