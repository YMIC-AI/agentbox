//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	modeBox  = "box"
	modeCall = "call"
)

// callSpec 是一次调用的子进程的参数。
type callSpec struct {
	UID     int      `json:"uid"`
	Env     []string `json:"env"`
	Argv    []string `json:"argv,omitempty"`
	Op      string   `json:"op,omitempty"`
	Input   []byte   `json:"input,omitempty"`
	Overlay *Overlay `json:"overlay,omitempty"`
}

// callRequest 经调用 socket 发给 supervisor：子进程先写进 Procs（本次调用的 cgroup），再收到 Spec。
type callRequest struct {
	Procs []string `json:"procs"`
	Spec  callSpec `json:"spec"`
}

type callReply struct {
	Exit  int    `json:"exit"`
	Error string `json:"error,omitempty"`
}

// supervise 是 box 的 1 号进程：先回就绪，之后每条控制消息带 4 个 fd（调用 socket、stdin、stdout、stderr），起一次调用。
// 父进程关掉控制 socket 即返回，1 号进程退出，整个 box 随之销毁。
func supervise(ctrl *os.File) error {
	c, err := net.FileConn(ctrl)
	ctrl.Close()
	if err != nil {
		return err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("control socket is not a unix socket")
	}
	r := newReaper()
	if _, err := uc.Write([]byte{'R'}); err != nil {
		return err
	}
	buf := make([]byte, 16)
	oob := make([]byte, unix.CmsgSpace(4*4))
	for {
		n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
		if err != nil || (n == 0 && oobn == 0) {
			return nil
		}
		fds := rights(oob[:oobn])
		if len(fds) != 4 {
			for _, fd := range fds {
				unix.Close(fd)
			}
			continue
		}
		go r.call(os.NewFile(uintptr(fds[0]), "call"), os.NewFile(uintptr(fds[1]), "stdin"),
			os.NewFile(uintptr(fds[2]), "stdout"), os.NewFile(uintptr(fds[3]), "stderr"))
	}
}

func rights(oob []byte) []int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var out []int
	for _, m := range msgs {
		if fds, err := unix.ParseUnixRights(&m); err == nil {
			out = append(out, fds...)
		}
	}
	return out
}

// reaper 是 1 号进程的 wait：起子进程与 wait4 都持锁，登记之前不会被收走；没登记的是过继来的孤儿，收掉即可。
type reaper struct {
	mu   sync.Mutex
	wait map[int]chan syscall.WaitStatus
}

func newReaper() *reaper {
	r := &reaper{wait: map[int]chan syscall.WaitStatus{}}
	ch := make(chan os.Signal, 16)
	signal.Notify(ch, syscall.SIGCHLD)
	go func() {
		for range ch {
			r.reap()
		}
	}()
	return r
}

func (r *reaper) reap() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if err != nil || pid <= 0 {
			return
		}
		if c := r.wait[pid]; c != nil {
			c <- ws
			delete(r.wait, pid)
		}
	}
}

func (r *reaper) call(conn, stdin, stdout, stderr *os.File) {
	defer conn.Close()
	reply := func(rep callReply) { json.NewEncoder(conn).Encode(rep) }
	var req callRequest
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		stdin.Close()
		stdout.Close()
		stderr.Close()
		return
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		stdin.Close()
		stdout.Close()
		stderr.Close()
		reply(callReply{Error: err.Error()})
		return
	}
	defer pw.Close()
	sys := &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	if req.Spec.Overlay != nil {
		sys.Unshareflags = syscall.CLONE_NEWNS
	}
	attr := &os.ProcAttr{Dir: "/", Env: []string{initEnv + "=" + modeCall, "GOMAXPROCS=2"},
		Files: []*os.File{stdin, stdout, stderr, pr}, Sys: sys}
	exit := make(chan syscall.WaitStatus, 1)
	r.mu.Lock()
	p, err := os.StartProcess("/proc/self/exe", []string{"sandbox-call"}, attr)
	if err == nil {
		r.wait[p.Pid] = exit
	}
	r.mu.Unlock()
	pr.Close()
	stdin.Close()
	stdout.Close()
	stderr.Close()
	if err != nil {
		reply(callReply{Error: "start: " + err.Error()})
		return
	}
	defer p.Release()
	// 子进程读到参数前一直阻塞，入组先于它 fork 任何东西。
	for _, f := range req.Procs {
		if err := os.WriteFile(f, []byte(strconv.Itoa(p.Pid)), 0); err != nil {
			p.Kill()
			<-exit
			reply(callReply{Error: fmt.Sprintf("join cgroup: %v", err)})
			return
		}
	}
	json.NewEncoder(pw).Encode(req.Spec)
	pw.Close()
	ws := <-exit
	rep := callReply{Exit: ws.ExitStatus()}
	if ws.Signaled() {
		rep.Exit = -1
	}
	reply(rep)
}
