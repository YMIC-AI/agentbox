//go:build linux

package sandbox

import (
	"errors"
	"os"
)

// confiner 是资源约束与回收，按内核的 cgroup 形态选实现。
// uid、挂载、网络与 cgroup 版本无关，不在这一层。
type confiner interface {
	open(Limits) (confinement, error)
	describe() string
}

// confinement 是一组约束：box 一组，其下每次调用一组（open）。procs 是 supervisor 写入子进程 pid 的文件（在 box 里按它的 pid namespace 解释）；
// kill 杀光组内（含下级）进程，remove 删掉空的组（含下级），有进程则返回 false。
type confinement interface {
	open(Limits) (confinement, error)
	procs() []string
	kill() bool
	remove() bool
}

func newConfiner() (confiner, error) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		return nil, errors.New("cgroup v2 is not supported yet")
	}
	return setupCgroupV1()
}

// closeScope 杀光再删除。
func closeScope(c confinement) bool { return c.kill() && c.remove() }
