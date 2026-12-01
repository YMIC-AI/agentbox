package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// RemoveUser 删掉整个用户目录（经 os.Root 限定在 users/ 内，不跟随软链）；不存在不算错。
// 用户可能正在调用时用 Sandbox.Hold 包住。
func RemoveUser(root, id string) error {
	if !ValidUser(id) {
		return fmt.Errorf("sandbox: bad user id %q", id)
	}
	r, err := os.OpenRoot(filepath.Join(root, "users"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer r.Close()
	return r.RemoveAll(id)
}

// Users 列出 users/ 下合法的用户 id。
func Users(root string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(root, "users"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && ValidUser(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Idle 列出 before 之前就没再用过的使用者（用户目录的 mtime 即最后使用时间），主人除外。
func Idle(root, master string, before time.Time) ([]string, error) {
	users, err := Users(root)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range users {
		st, err := os.Lstat(UserDir(root, u))
		if err == nil && u != master && st.ModTime().Before(before) {
			out = append(out, u)
		}
	}
	return out, nil
}

// EnsureShared 建好共享区目录，归 root、0777（里面的由 WatchShared 放开）。
// 上级 shared/ 只有 root 能进，目录本身不会被使用者换成软链。
func EnsureShared(root, name string) error {
	dir := SharedSource(root, name)
	if err := os.MkdirAll(filepath.Dir(dir), 0o711); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Lchown(dir, 0, 0); err != nil {
		return err
	}
	return os.Chmod(dir, 0o777)
}
