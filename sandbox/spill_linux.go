//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"syscall"
	"time"
)

const maxSpill = 64 << 20

// spillFile 先在内存里攒，输出超过 limit 字节或 lines 行才在用户目录下建文件并写入全量（上限 maxSpill）。
// Write 从不返回错误，落盘失败只是不给路径，不影响命令本身。
// 工作目录归用户所有，建目录、建文件都在它的 os.Root 里，软链逃不出去。
type spillFile struct {
	userDir string
	dir     string // Config.SpillDir
	uid     int
	limit   int
	lines   int
	buf     []byte
	root    *os.Root
	f       *os.File
	name    string
	n       int64
	err     error
}

func (s *spillFile) Write(p []byte) (int, error) {
	n := len(p)
	if s.err != nil || s.n >= maxSpill {
		return n, nil
	}
	if s.f == nil {
		s.buf = append(s.buf, p...)
		if len(s.buf) <= s.limit && (s.lines <= 0 || bytes.Count(s.buf, []byte{'\n'}) < s.lines) {
			return n, nil
		}
		if s.err = s.create(); s.err != nil {
			s.buf = nil
			return n, nil
		}
		p, s.buf = s.buf, nil
	}
	if k := maxSpill - s.n; int64(len(p)) > k {
		p = p[:k]
	}
	w, err := s.f.Write(p)
	s.n += int64(w)
	s.err = err
	return n, nil
}

func (s *spillFile) create() error {
	r, err := os.OpenRoot(s.userDir)
	if err != nil {
		return err
	}
	if err := ownedDirs(r, s.dir, s.uid); err != nil {
		r.Close()
		return err
	}
	var rnd [4]byte
	rand.Read(rnd[:])
	name := path.Join(s.dir, time.Now().Format("20060102-150405-")+hex.EncodeToString(rnd[:])+".txt")
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		r.Close()
		return err
	}
	if err := f.Chown(s.uid, s.uid); err != nil {
		f.Close()
		r.Remove(name)
		r.Close()
		return err
	}
	s.root, s.f, s.name = r, f, name
	return nil
}

// ownedDirs 在 r 里建好 dir 的各级目录，不属 uid 的改过去。
func ownedDirs(r *os.Root, dir string, uid int) error {
	if err := r.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for d := dir; d != "."; d = path.Dir(d) {
		info, err := r.Lstat(d)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", d)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && (int(st.Uid) != uid || int(st.Gid) != uid) {
			if err := r.Lchown(d, uid, uid); err != nil {
				return err
			}
		}
	}
	return nil
}

// close 返回完整输出在沙箱里的路径；没落盘或写失败返回空。
func (s *spillFile) close() string {
	if s.f == nil {
		return ""
	}
	defer s.root.Close()
	if err := errors.Join(s.err, s.f.Close()); err != nil {
		s.root.Remove(s.name)
		return ""
	}
	return path.Join(WorkDir, s.name)
}

// Spill 把 text 存进 user 工作目录的 Config.SpillDir（与 bash 的完整输出同一处、同样清理），返回沙箱里的路径；不用起 box。
func (s *Sandbox) Spill(ctx context.Context, user string, uid int, text string) (string, error) {
	if s.err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, s.err)
	}
	if !validID(user) || !validUID(uid) {
		return "", ErrBadUser
	}
	if err := s.enter(ctx, user); err != nil {
		return "", err
	}
	defer s.leave(user)
	ws, err := s.workspace(user, uid)
	if err != nil {
		return "", err
	}
	f := &spillFile{userDir: filepath.Join(ws, "work"), dir: s.cfg.SpillDir, uid: uid}
	f.Write([]byte(text))
	if f.err != nil {
		f.close()
		return "", f.err
	}
	if p := f.close(); p != "" {
		return p, nil
	}
	return "", errors.New("sandbox: spill failed")
}
