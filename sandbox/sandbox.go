// Package sandbox 在本机以用户自己的 uid 执行命令与文件操作，概要见 README。
//
// 每个用户一个常驻 box（首次调用时建）：自身二进制以新的 mount、pid、net、ipc、uts namespace 起作 box 的 1 号进程，
// 按 agent 的网络策略接线（netjail），挂好 /work、/tmp、Agent.Binds、Config.Homes、共享区、passwd 并盖住数据根后，以 root 留作 supervisor。
// 每次调用经控制 socket 交给 supervisor：它起一个子进程，写进本次调用的 cgroup（box 的 cgroup 之下），降权后 exec 命令或执行文件操作。
// 同一用户的调用共享进程、网络与 /tmp；box 销毁即 pid namespace 销毁，留下的进程一并被杀。
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ymic-ai/agentloop/fstool"
)

const (
	// WorkDir 是命令里看到的工作目录（HOME 与 cwd）。
	WorkDir = "/work"
	// ServeAddr 是 Request.Serve 在沙箱 lo 上的监听地址。
	ServeAddr = "127.0.0.1:41641"
	// maxServeConns 是每个 box 同时连 ServeAddr 的上限。
	maxServeConns = 64

	// ExitUserError 是文件操作的"参数或目标有问题"，stdout 是给模型看的错误。
	ExitUserError = 2
	// exitSetup 是 init 在降权前失败，属于环境问题；命令自己也可能 exit 125，Argv 另须输出以 setupPrefix 开头。
	exitSetup   = 125
	setupPrefix = "sandbox init: "
)

// 沙箱 uid 从 MinUID 起发、不超过 MaxUID（有的软件把 uid 当有符号 32 位）。
const (
	MinUID = 10000
	MaxUID = 1<<31 - 1
)

var validID = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`).MatchString

// ValidUser 是沙箱认的用户 id。
func ValidUser(id string) bool { return validID(id) }

func validUID(uid int) bool { return uid >= MinUID && uid <= MaxUID }

var (
	ErrUnavailable = errors.New("sandbox: unavailable")
	ErrBadUser     = errors.New("sandbox: invalid user id")
	ErrLongBusy    = errors.New("sandbox: too many long tasks running")
	ErrJobsBusy    = errors.New("sandbox: too many background jobs running")
	ErrUploadsBusy = errors.New("sandbox: too many uploads in progress")
	ErrBoxesFull   = errors.New("sandbox: too many users have an active environment")
	ErrBusy        = errors.New("sandbox: this user has a command running right now; try again later")
	ErrNoAgent     = errors.New("sandbox: agent not configured yet")
	// ErrManaged 是非托管的执行器（如在用户自己机器上执行的）收到了只有托管沙箱才能做的请求（见 Request.IsManaged）。
	ErrManaged = errors.New("sandbox: managed request is not supported here")
)

// Errors 是跨进程要保持身份的错误，经 boxd 传回后 errors.Is 照常可用；顺序即线上编号，只往后加。
var Errors = []error{ErrUnavailable, ErrBadUser, ErrLongBusy, ErrJobsBusy, ErrUploadsBusy, ErrBoxesFull, ErrBusy, ErrNoAgent, ErrManaged}

// Executor 是调用方眼里的一个沙箱：本进程的 Sandbox、远端的 boxd.Client，或别的实现。
type Executor interface {
	// Run 返回的 error 是环境问题（拒绝执行、启动失败）；命令自己失败看 Result.Exit。
	Run(ctx context.Context, req Request) (Result, error)
	// Spill 把 text 存进 user 工作目录的 SpillDir，返回沙箱里的路径。
	Spill(ctx context.Context, user, text string) (string, error)
}

type Limits struct {
	Memory     int64
	Pids       int
	CPUPercent int // 100 = 一个核
}

var (
	ScriptLimits = Limits{Memory: 512 << 20, Pids: 64, CPUPercent: 100}
	// ToolLimits 给文件操作：init 是 Go 程序，pids 要容下运行时线程。
	ToolLimits = Limits{Memory: 256 << 20, Pids: 32, CPUPercent: 100}
	// BoxLimits 是一个用户的 box 合计（各次调用及其留下的进程），单次调用另受 Request.Limits 约束。
	BoxLimits = Limits{Memory: 2 << 30, Pids: 1024, CPUPercent: 200}
)

const (
	DefaultMaxBoxes = 8
	// MaxBoxesLimit 是 Agent.MaxBoxes 的上限，也是 veth 槽位数。
	MaxBoxesLimit        = 64
	DefaultBoxIdle       = 30 * time.Minute
	DefaultRetentionDays = 1
	MaxRetentionDays     = 14
)

var DefaultUserQuota = Quota{Bytes: 1 << 30, Files: 100000}

type Config struct {
	// Root 是数据根：users/<userId> 放该用户的目录（见 UserDir），shared/ 放共享区。
	Root          string
	MaxConcurrent int
	// MaxLong 是同时运行的长任务调用数（Request.Long），与 MaxConcurrent 分开算；满了直接拒绝（ErrLongBusy），不排队。
	MaxLong int
	// MaxBackground 是同时运行的后台调用数（Request.Background 与经 Detacher 转入的），与 MaxConcurrent 分开算；满了直接拒绝（ErrJobsBusy）。
	MaxBackground int
	// MaxUploads 是同时进行的带 Stdin 的调用数（附件上传，耗时取决于对端网速），与 MaxConcurrent 分开算；满了直接拒绝（ErrUploadsBusy）。
	MaxUploads int
	// BoxIdle 是 box 没有调用多久后回收。
	BoxIdle time.Duration
	// MustBlock 是沙箱即使在 public 模式下也必须连不上的地址（MySQL、Redis 等）；启动时实测，连得上即拒绝执行。
	MustBlock []string
	// NetPool 是 veth 地址池（须与 netinit 一致），零值用 DefaultPool；DNS 是放行 53 端口的解析器。
	NetPool netip.Prefix
	DNS     []netip.Addr
	// Quota 为真时每个用户目录是一个项目配额（项目号即 uid），上限见 Agent.UserQuota；Root 须在开了 prjquota 的 xfs 上，否则拒绝执行。
	Quota bool
	// Homes 是每个用户的常驻目录（UserDir 下的 Name），挂到 box 里的 Dst，所有调用都看得到。
	Homes []Home
	// SpillDir 是工作目录下存放超长输出的目录（相对路径），由 CleanSpill 清理；必填。
	SpillDir string
	Log      *slog.Logger
}

type Home struct{ Name, Dst string }

// Quota 是一个用户目录的空间（字节）与文件数上限，0 即该项不限。
type Quota struct{ Bytes, Files int64 }

// Agent 是 agent 的沙箱配置，所有 box 照它建。Binds 挂进所有 box。
// MasterUID 是主人的 uid（没有主人为 0），由调用方维护目录属主时用。
// MaxBoxes 是同时存在的 box 数，满了先回收最久没用的空闲 box，都在忙则拒绝（ErrBoxesFull）；BoxLimits 是每个 box 的合计。
// UserQuota 是主人以外每个用户目录的上限（主人不限），改了立即作用于已有目录；Retention 天没用的使用者由 boxd 删掉其目录。
// 零值的 MaxBoxes、BoxLimits 取默认（启动自检用），其余由调用方填好。
type Agent struct {
	Master    string
	MasterUID int
	Binds     []Bind
	Net       Net // 零值即不给网络
	Shared    []Shared
	MaxBoxes  int
	BoxLimits Limits
	UserQuota Quota
	Retention int
}

// Bind 把 Src 挂到 box 里的 Dst（都是绝对路径），MasterRW 为真时主人读写、其余只读，否则都只读；Src 不是目录时不挂。
type Bind struct {
	Src, Dst string
	MasterRW bool
}

// Shared 是共享区，数据在 SharedSource，WatchShared 把权限放开到人人可读写；Mounts 挂进所有 box。
type Shared struct {
	Name   string
	Mounts []Mount
	Quota  Quota // 整个共享区的上限，所有使用者共用一份
}

// Mount 把共享区里的目录 Src 挂到 WorkDir 下的 Dst（读写），都是不含 .. 的相对路径。
type Mount struct{ Src, Dst string }

const maxMounts = 16

// CheckShared 检查共享区：名字是单级目录名且不重复，每个至少挂一处，Dst 之间互不嵌套，不落在 reserved 里（相对 WorkDir）。
func CheckShared(shared []Shared, reserved ...string) error {
	names := map[string]bool{}
	var dsts []string
	for _, sh := range shared {
		if !localPath(sh.Name) || strings.Contains(sh.Name, "/") || sh.Name == "." || names[sh.Name] {
			return fmt.Errorf("bad or duplicate shared name %q", sh.Name)
		}
		names[sh.Name] = true
		if len(sh.Mounts) == 0 || len(sh.Mounts) > maxMounts {
			return fmt.Errorf("shared %s: needs 1 to %d mounts", sh.Name, maxMounts)
		}
		for _, m := range sh.Mounts {
			if !localPath(m.Src) {
				return fmt.Errorf("shared %s: bad src %q", sh.Name, m.Src)
			}
			if !localPath(m.Dst) || m.Dst == "." || slices.ContainsFunc(reserved, func(r string) bool { return under(m.Dst, r) }) {
				return fmt.Errorf("shared %s: bad dst %q", sh.Name, m.Dst)
			}
			for _, d := range dsts {
				if under(m.Dst, d) || under(d, m.Dst) {
					return fmt.Errorf("shared %s: dst %q overlaps %q", sh.Name, m.Dst, d)
				}
			}
			dsts = append(dsts, m.Dst)
		}
	}
	return nil
}

// localPath 是规整的相对路径（/ 分隔），不含 ..。
func localPath(p string) bool {
	return p != "" && path.Clean(p) == p && !path.IsAbs(p) && p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsRune(p, 0)
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// SharedSource 是共享区在数据根上的目录，在 users/ 之外，不随使用者清理、按自己的 Quota 单独计配额。
func SharedSource(root, name string) string { return filepath.Join(root, "shared", name) }

// sharedProjects 给共享区分项目号（1 到 MinUID-1，避开 0 与使用者的 uid）：
// onDisk 是 shared/ 下每个目录现在的项目号（不在范围内的不算），同名的沿用，其余取没人占的最小号；
// 从 spec 去掉的目录还占着号，不会被别的共享区接手、混进它的用量。
func sharedProjects(onDisk map[string]uint32, names []string) (map[string]uint32, error) {
	owner := map[uint32]string{}
	for name, id := range onDisk {
		if id > 0 && id < MinUID {
			if o, ok := owner[id]; !ok || name < o {
				owner[id] = name
			}
		}
	}
	out := map[string]uint32{}
	for _, n := range names {
		if id := onDisk[n]; id > 0 && owner[id] == n {
			out[n] = id
		}
	}
	next := uint32(1)
	for _, n := range names {
		if out[n] != 0 {
			continue
		}
		for ; owner[next] != ""; next++ {
		}
		if next >= MinUID {
			return nil, errors.New("shared: no free project id")
		}
		owner[next], out[n] = n, next
	}
	return out, nil
}

// Request 的 Command、Argv 与 Op 三选一：Command 用沙箱的默认 shell 执行（见 Shell）；Argv 降权后 exec；
// Op 是 Handle 注册的文件操作，在降权后的子进程里直接执行。
// UID、Argv、Limits、Long、Overlay、Serve 只有托管沙箱认，非托管的执行器收到 IsManaged 的请求报 ErrManaged，其余忽略。
type Request struct {
	User    string
	UID     int // 由 Executor 申领后填
	Command string
	Argv    []string
	Op      string
	Input   []byte
	// Stdin 仅 Op：子进程的标准输入，大块数据走这里而不进 Input；占上传名额。
	// Executor.Run 返回后不再读它；Sandbox.Run 返回时可能还卡在一次 Read 上，调用方须随即关掉它。
	Stdin io.Reader
	Env   map[string]string
	// Timeout 到了或 ctx 取消时杀掉本次调用起的全部进程；正常结束时留在后台的进程照常运行，随 box 销毁。
	Timeout time.Duration
	Limits  Limits
	// OutCap 是输出留存上限（字节），OutLines 非零时另限行数，超出保留首尾各一半。
	OutCap   int
	OutLines int
	// Spill 为真时（仅 Command 与 Argv），超出 OutCap 的完整输出写进工作目录的 SpillDir，截断提示里给出路径。
	Spill bool
	// Long 为真时占长任务名额（Config.MaxLong）。
	Long bool
	// Overlay 非空时（仅 Argv）只在本次调用里可见。
	Overlay *Overlay
	// Stream 非空时实时收到输出（与 Output 同源，不截断）。
	Stream io.Writer
	// Serve 非空时（仅 Argv）在本次调用期间处理 box 里发往 ServeAddr、带 ServeToken 的请求（见 ServeTokenOf）；
	// 监听在 box 的 lo 上、由父进程建 box 时占住，给编码 agent 的模型代理用：真 key 留在父进程，不进沙箱。
	Serve      http.Handler
	ServeToken string
	// Background 为真时占后台名额。Detach 非空时（前台调用）可经它中途改占后台名额。
	Background bool
	Detach     *Detacher
}

// Overlay 在 Dir 上盖一层本次调用私有的 tmpfs，写入 Files（须在 Dir 下）后只读；Links 在其后建好。
type Overlay struct {
	Dir   string
	Files []File
	Links []Link
}

type File struct {
	Path string
	Data []byte
}

// Link 在 Path 建指向 Target 的软链。Path 在 Dir 之外的只替换或删掉指向 Old 的软链（以前建的），别的文件不动；
// Need 为 "dir"、"file" 时 Target 在 box 里须是该类型（不跟随软链），否则按 Target 为空处理；Target 为空即只删。
type Link struct {
	Path, Target, Old, Need string
}

func (o *Overlay) check() error {
	if !absPath(o.Dir) || o.Dir == "/" {
		return fmt.Errorf("sandbox: bad overlay dir %q", o.Dir)
	}
	for _, f := range o.Files {
		if !absPath(f.Path) || !under(f.Path, o.Dir) || f.Path == o.Dir {
			return fmt.Errorf("sandbox: bad overlay file %q", f.Path)
		}
	}
	for _, l := range o.Links {
		if !absPath(l.Path) || l.Path == o.Dir || (l.Need != "" && l.Need != "dir" && l.Need != "file") {
			return fmt.Errorf("sandbox: bad overlay link %q", l.Path)
		}
	}
	return nil
}

func absPath(p string) bool {
	return path.IsAbs(p) && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}

// Detacher 让进行中的前台调用改占后台名额，释放前台名额。
type Detacher struct {
	mu sync.Mutex
	fn func() bool
}

// Detach 成功返回 true；调用还没拿到名额、已结束或后台已满返回 false，调用不受影响。
func (d *Detacher) Detach() bool {
	d.mu.Lock()
	fn := d.fn
	d.mu.Unlock()
	return fn != nil && fn()
}

// Bind 由执行方在调用拿到名额后设上转后台的办法。
func (d *Detacher) Bind(fn func() bool) {
	d.mu.Lock()
	d.fn = fn
	d.mu.Unlock()
}

// UserDir 是用户在 root 下的目录，其中 work、tmp 挂到 WorkDir 与 /tmp，另有 Config.Homes。
// 叶子之上每一层都属 root，用户换不掉它们，bind 不会被软链带走。
func UserDir(root, user string) string { return filepath.Join(root, "users", user) }

func HomeDir(root, user, name string) string { return filepath.Join(UserDir(root, user), name) }

// ServeTokenOf 取请求带的令牌：x-api-key，或 Bearer。
func ServeTokenOf(r *http.Request) string {
	if t := r.Header.Get("X-Api-Key"); t != "" {
		return t
	}
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return t
}

type Result struct {
	Exit      int
	Output    []byte // Command、Argv 为 stdout+stderr 合并；Op 为 stdout
	Truncated bool
	Spill     string // 完整输出在沙箱里的路径，见 Request.Spill
	TimedOut  bool
	Duration  time.Duration
}

var ops = map[string]func(input []byte) (string, error){}

// UserError 是文件操作里该告诉模型的错误（不存在、匹配不唯一等），不是环境问题。
type UserError = fstool.UserError

// Handle 注册文件操作；必须在 init() 里调用，子进程靠同一份注册表找到它。
func Handle(op string, fn func(input []byte) (string, error)) { ops[op] = fn }

// RunOp 在本进程执行文件操作：结果写 stdout，UserError 以 ExitUserError 退出，其余错误写 stderr；返回退出码。
func RunOp(op string, input []byte) int {
	fn := ops[op]
	if fn == nil {
		fmt.Fprintf(os.Stderr, "unknown op %q\n", op)
		return 1
	}
	out, err := fn(input)
	var ue UserError
	switch {
	case errors.As(err, &ue):
		os.Stdout.WriteString(ue.Error())
		return ExitUserError
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	os.Stdout.WriteString(out)
	return 0
}

// IsManaged 是只有托管沙箱（本包的 Sandbox）才能做的请求。
func (r Request) IsManaged() bool {
	return len(r.Argv) > 0 || r.Long || r.Overlay != nil || r.Serve != nil
}

// Shell 是 Sandbox 里 Command 的解释器。
var Shell = []string{"/bin/bash", "-c"}
