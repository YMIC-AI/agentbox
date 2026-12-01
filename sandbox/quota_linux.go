//go:build linux

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// 内核头文件里的 xfs 配额常量（x/sys 没有）。
const (
	fsIOCGetXattr = 0x801c581f // FS_IOC_FSGETXATTR
	fsIOCSetXattr = 0x401c5820 // FS_IOC_FSSETXATTR
	projInherit   = 0x200      // FS_XFLAG_PROJINHERIT
	prjQuota      = 2
	qXSetQLim     = 0x5804
	qXGetQStat    = 0x5805
	pdqAcct       = 1 << 4
	pdqEnfd       = 1 << 5
	fsProjQuota   = 2
	dqLimits      = 1 | 2 | 4 | 8 // FS_DQ_ISOFT | IHARD | BSOFT | BHARD
)

type fsxattr struct {
	Xflags, Extsize, Nextents, Projid, Cowextsize uint32
	_                                             [8]byte
}

// diskQuota 是 struct fs_disk_quota（112 字节），块以 512 字节计。
type diskQuota struct {
	Version   int8
	Flags     int8
	Fieldmask uint16
	ID        uint32
	BHard     uint64
	BSoft     uint64
	IHard     uint64
	ISoft     uint64
	_         [112 - 40]byte
}

// quota 是 Root 所在文件系统的项目配额：每个用户目录一个项目，项目号即 uid；共享区的见 sharedProjects。
// quotactl 要块设备路径，按 Root 的设备号建在 runDir 里（只要 CAP_MKNOD，内核不打开它）。
type quota struct {
	dev string
}

func openQuota(root string) (*quota, error) {
	var st unix.Stat_t
	if err := unix.Stat(root, &st); err != nil {
		return nil, err
	}
	dev := filepath.Join(runDir, "quota-dev")
	if err := os.Remove(dev); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := unix.Mknod(dev, unix.S_IFBLK|0o600, int(st.Dev)); err != nil {
		return nil, fmt.Errorf("mknod: %w", err)
	}
	q := &quota{dev: dev}
	var stat [128]byte // struct fs_quota_stat，只看 qs_flags
	if err := q.ctl(qXGetQStat, 0, unsafe.Pointer(&stat)); err != nil {
		return nil, fmt.Errorf("project quota is not available on %s (needs an xfs volume mounted with prjquota): %w", root, err)
	}
	if f := binary.NativeEndian.Uint16(stat[2:]); f&(pdqAcct|pdqEnfd) != pdqAcct|pdqEnfd {
		return nil, fmt.Errorf("project quota is not enforced on %s (needs an xfs volume mounted with prjquota)", root)
	}
	return q, nil
}

func (q *quota) ctl(cmd int, id uint32, addr unsafe.Pointer) error {
	p, err := unix.BytePtrFromString(q.dev)
	if err != nil {
		return err
	}
	_, _, e := unix.Syscall6(unix.SYS_QUOTACTL, uintptr(cmd<<8|prjQuota), uintptr(unsafe.Pointer(p)), uintptr(id), uintptr(addr), 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

// apply 让 dir 整棵树属于项目 id 并设上限，limit 为零即清掉上限。
func (q *quota) apply(dir string, id uint32, limit Quota) error {
	if err := setProject(dir, id); err != nil {
		return fmt.Errorf("quota: project of %s: %w", dir, err)
	}
	return q.limit(id, limit)
}

func (q *quota) limit(id uint32, limit Quota) error {
	d := diskQuota{Version: 1, Flags: fsProjQuota, Fieldmask: dqLimits, ID: id}
	d.BHard, d.IHard = uint64(limit.Bytes+511)/512, uint64(limit.Files)
	if err := q.ctl(qXSetQLim, id, unsafe.Pointer(&d)); err != nil {
		return fmt.Errorf("quota: set limit of %d: %w", id, err)
	}
	return nil
}

// setProject 只在 dir 本身不对时遍历整棵树（新目录只有几个叶子，之后建的经 PROJINHERIT 继承）。
// 经 os.Root 打开，不会被软链带出 dir；软链、管道等打不开的跳过。
func setProject(dir string, id uint32) error {
	if x, err := xattrOf(dir); err != nil {
		return err
	} else if x.Projid == id && x.Xflags&projInherit != 0 {
		return nil
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		f, err := r.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		return chproj(f, id, d.IsDir())
	})
}

func xattrOf(path string) (fsxattr, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return fsxattr{}, err
	}
	defer f.Close()
	var x fsxattr
	return x, ioctl(f, fsIOCGetXattr, &x)
}

func chproj(f *os.File, id uint32, dir bool) error {
	var x fsxattr
	if err := ioctl(f, fsIOCGetXattr, &x); err != nil {
		return err
	}
	inherit := !dir || x.Xflags&projInherit != 0
	if x.Projid == id && inherit {
		return nil
	}
	x.Projid = id
	if dir {
		x.Xflags |= projInherit
	}
	return ioctl(f, fsIOCSetXattr, &x)
}

func ioctl(f *os.File, req uintptr, x *fsxattr) error {
	_, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), req, uintptr(unsafe.Pointer(x)))
	if e != 0 {
		return e
	}
	return nil
}

// QuotaShared 给每个共享区（目录须已建好）一个项目并设上限；没开配额时什么都不做。
func (s *Sandbox) QuotaShared(shared []Shared) error {
	if s.quota == nil || len(shared) == 0 {
		return nil
	}
	base := filepath.Join(s.cfg.Root, "shared")
	ents, err := os.ReadDir(base)
	if err != nil {
		return err
	}
	onDisk := map[string]uint32{}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		x, err := xattrOf(filepath.Join(base, e.Name()))
		if err != nil {
			return fmt.Errorf("quota: shared %s: %w", e.Name(), err)
		}
		onDisk[e.Name()] = x.Projid
	}
	names := make([]string, len(shared))
	for i, sh := range shared {
		names[i] = sh.Name
	}
	ids, err := sharedProjects(onDisk, names)
	if err != nil {
		return err
	}
	for _, sh := range shared {
		if err := s.quota.apply(SharedSource(s.cfg.Root, sh.Name), ids[sh.Name], sh.Quota); err != nil {
			return err
		}
	}
	return nil
}

// quotaUsers 把 a.UserQuota 设到 users/ 下已有的目录上（主人不限）；还没设过项目的跳过，建 box 时再设。
func (s *Sandbox) quotaUsers(a Agent) error {
	if s.quota == nil {
		return nil
	}
	base := filepath.Join(s.cfg.Root, "users")
	ents, err := os.ReadDir(base)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		x, err := xattrOf(filepath.Join(base, e.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("quota: user %s: %w", e.Name(), err))
			continue
		}
		if !validUID(int(x.Projid)) {
			continue
		}
		limit := a.UserQuota
		if e.Name() == a.Master {
			limit = Quota{}
		}
		errs = append(errs, s.quota.limit(x.Projid, limit))
	}
	return errors.Join(errs...)
}
