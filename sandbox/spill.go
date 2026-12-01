package sandbox

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"
)

// CleanSpill 删除各工作区 dir（Config.SpillDir）下修改时间早于 before 的文件，返回删除数。
// 工作目录归用户所有，里面的一切都可能是软链：只在 os.Root 里操作，逃不出该用户的工作目录。
func CleanSpill(root, dir string, before time.Time) (int, error) {
	users, err := filepath.Glob(UserDir(root, "*"))
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, u := range users {
		k, err := cleanSpill(filepath.Join(u, "work"), dir, before)
		n += k
		errs = append(errs, err)
	}
	return n, errors.Join(errs...)
}

func cleanSpill(work, dir string, before time.Time) (int, error) {
	// 打不开（不存在、被用户换成软链）就没有可清的。
	r, err := os.OpenRoot(work)
	if err != nil {
		return 0, nil
	}
	defer r.Close()
	d, err := r.Open(dir)
	if err != nil {
		return 0, nil
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, name := range names {
		p := path.Join(dir, name)
		info, err := r.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || !info.ModTime().Before(before) {
			continue
		}
		if err := r.Remove(p); err == nil {
			n++
		} else if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return n, errors.Join(errs...)
}
