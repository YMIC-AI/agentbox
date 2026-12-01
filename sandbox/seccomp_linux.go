//go:build linux

package sandbox

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// denyProjectChange 装一个 seccomp 过滤器（同步到本进程所有线程，随 exec 继承）：FS_IOC_FSSETXATTR 报 EPERM，
// 否则文件属主能自己把项目号改掉、绕过配额；非本机架构的系统调用（32 位、x32）一律 ENOSYS，免得换个入口绕过。
// 须在 no_new_privs 之后调用。
func denyProjectChange() error {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return fmt.Errorf("seccomp: unsupported arch %s", runtime.GOARCH)
	}
	const (
		ld  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret = unix.BPF_RET | unix.BPF_K
	)
	// seccomp_data：nr 在 0，arch 在 4，args[1]（ioctl 的 cmd，只看低 32 位）在 24。
	prog := []unix.SockFilter{
		{Code: ld, K: 4},
		{Code: jeq, K: arch, Jf: 7},
		{Code: ld, K: 0},
		{Code: jge, K: 0x40000000, Jt: 5}, // x32
		{Code: jeq, K: uint32(unix.SYS_IOCTL), Jf: 3},
		{Code: ld, K: 24},
		{Code: jeq, K: fsIOCSetXattr, Jf: 1},
		{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(syscall.EPERM)},
		{Code: ret, K: unix.SECCOMP_RET_ALLOW},
		{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(syscall.ENOSYS)},
	}
	fp := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	r, _, e := syscall.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fp)))
	runtime.KeepAlive(prog)
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d could not be synchronized", r)
	}
	return nil
}
