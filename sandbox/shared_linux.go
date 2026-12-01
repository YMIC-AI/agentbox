//go:build linux

package sandbox

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	sharedEvents   = unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_ATTRIB | unix.IN_ONLYDIR
	sharedMaxDepth = 64
	// sharedRescan 是没有事件时也整棵扫一遍的间隔，兜住监听没加上的目录（如 inotify 名额用完）。
	sharedRescan = time.Minute
)

// WatchShared 把 dir 整棵树放开到人人可读写，之后有变化就再放开一遍，直到 ctx 结束。
// 共享区很小，每批事件都整棵重扫，不按事件逐个处理（也就不怕队列溢出与目录改名）。
func WatchShared(ctx context.Context, dir string, log *slog.Logger) error {
	ino, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	defer unix.Close(ino)
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		if n, err := fixShared(dir, ino); err != nil {
			log.Warn("workdir: fix shared", "dir", dir, "changed", n, "err", err)
		} else if n > 0 {
			log.Debug("workdir: fixed shared", "dir", dir, "changed", n)
		}
		deadline := time.Now().Add(sharedRescan)
		for ctx.Err() == nil {
			fds := []unix.PollFd{{Fd: int32(ino), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, 1000)
			if err != nil && !errors.Is(err, unix.EINTR) {
				return err
			}
			if n > 0 || time.Now().After(deadline) {
				break
			}
		}
		for {
			if _, err := unix.Read(ino, buf); err != nil {
				break
			}
		}
	}
	return nil
}

// fixShared 目录改成 0777，普通文件 0666（有执行位的 0777），setuid 等其余位清掉；每级 openat + O_NOFOLLOW 后对 fd 改，
// 软链与其他类型跳过，root 不会被软链引到共享区以外。ino 非负时把每个目录加入监听。
func fixShared(dir string, ino int) (changed int, err error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	var errs []error
	fixDir(fd, ino, 0, &changed, &errs)
	return changed, errors.Join(errs...)
}

// fixDir 接管 fd。
func fixDir(fd, ino, depth int, changed *int, errs *[]error) {
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		*errs = append(*errs, err)
		return
	}
	setMode(fd, &st, 0o777, changed, errs)
	if ino >= 0 {
		// 经 /proc/self/fd 加监听，不按路径重新解析；加不上的靠定时重扫。
		unix.InotifyAddWatch(ino, "/proc/self/fd/"+strconv.Itoa(fd), sharedEvents)
	}
	if depth >= sharedMaxDepth {
		return
	}
	names, err := readNames(fd)
	if err != nil {
		*errs = append(*errs, err)
		return
	}
	for _, name := range names {
		cfd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			continue // 软链（ELOOP）、已被删掉、设备与 socket 等
		}
		if err := unix.Fstat(cfd, &st); err != nil {
			unix.Close(cfd)
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			fixDir(cfd, ino, depth+1, changed, errs)
			continue
		case unix.S_IFREG:
			want := uint32(0o666)
			if st.Mode&0o111 != 0 {
				want = 0o777
			}
			setMode(cfd, &st, want, changed, errs)
		}
		unix.Close(cfd)
	}
}

func setMode(fd int, st *unix.Stat_t, want uint32, changed *int, errs *[]error) {
	if st.Mode&0o7777 == want {
		return
	}
	if err := unix.Fchmod(fd, want); err != nil {
		*errs = append(*errs, err)
		return
	}
	*changed++
}

func readNames(fd int) ([]string, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), "shared")
	defer f.Close()
	return f.Readdirnames(-1)
}
