//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// netjail 是每个 box 的网络隔离后端。box 的 1 号进程以 CLONE_NEWNET 起来、读到参数前，join 在它的网络命名空间里接线并写规则；
// 换后端（iptables-legacy、出口代理）只换这一层，策略与规则表不动。
type netjail interface {
	open(Net) (netBinding, error)
	// ready 为 nil 才能用 allow / public；none 总是可用。
	ready() error
	describe() string
}

type netBinding interface {
	join(pid int) error
	close()
}

// vethJail：none 只开 lo；allow / public 从 Pool 切一个 /30，veth 一端放进沙箱作 eth0 并设默认路由，
// 沙箱内的 OUTPUT 链写 agent 策略，出 pod 时再过 Floor（FORWARD）并 MASQUERADE。
// 沙箱进程能力全无，改不了自己命名空间里的规则；命名空间随 box 销毁，veth 一并删除。
type vethJail struct {
	pool  netip.Prefix
	dns   []netip.Addr
	slots chan int
	err   error // 底线没装好：none 照常，allow / public 拒绝
}

const vethPrefix = "apsb"

func newVethJail(pool netip.Prefix, dns []netip.Addr, n int) (*vethJail, error) {
	if !pool.IsValid() {
		pool = DefaultPool
	}
	if err := (Floor{Pool: pool}).Validate(); err != nil {
		return nil, err
	}
	if 1<<(32-pool.Bits())/4 < n {
		return nil, fmt.Errorf("net pool %v too small for %d boxes", pool, n)
	}
	j := &vethJail{pool: pool.Masked(), dns: dns, slots: make(chan int, n)}
	for i := range n {
		j.slots <- i
	}
	j.err = checkFloor()
	return j, nil
}

func (j *vethJail) ready() error { return j.err }

func (j *vethJail) describe() string {
	s := "veth+nftables pool " + j.pool.String()
	if j.err != nil {
		s += " (network modes disabled: " + j.err.Error() + ")"
	}
	return s
}

func (j *vethJail) open(n Net) (netBinding, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	b := &vethBinding{j: j, net: n, slot: -1}
	if n.mode() == NetNone {
		return b, nil
	}
	if j.err != nil {
		return nil, j.err
	}
	select {
	case b.slot = <-j.slots:
	default:
		return nil, errors.New("no free network slot")
	}
	return b, nil
}

type vethBinding struct {
	j    *vethJail
	net  Net
	slot int
}

func (b *vethBinding) host() string { return vethPrefix + strconv.Itoa(b.slot) }

// addrs 返回本槽位 /30 的 pod 侧与沙箱侧地址。
func (b *vethBinding) addrs() (hostIP, peerIP netip.Addr) {
	base := b.j.pool.Addr().As4()
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	v += uint32(b.slot) * 4
	mk := func(x uint32) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})
	}
	return mk(v + 1), mk(v + 2)
}

func ipnet(a netip.Addr, bits int) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(bits, 32)}}
}

func (b *vethBinding) join(pid int) error {
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return fmt.Errorf("open netns: %w", err)
	}
	defer ns.Close()
	in, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer in.Close()
	lo, err := in.LinkByName("lo")
	if err == nil {
		err = in.LinkSetUp(lo)
	}
	if err != nil || b.slot < 0 {
		return err
	}

	hostIP, peerIP := b.addrs()
	b.removeHost()
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: b.host()}, PeerName: "eth0", PeerNamespace: netlink.NsFd(int(ns))}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("add veth: %w", err)
	}
	if err := netlink.AddrAdd(veth, ipnet(hostIP, 30)); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(veth); err != nil {
		return err
	}
	eth, err := in.LinkByName("eth0")
	if err != nil {
		return err
	}
	if err := in.AddrAdd(eth, ipnet(peerIP, 30)); err != nil {
		return err
	}
	if err := in.LinkSetUp(eth); err != nil {
		return err
	}
	if err := in.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Gw: hostIP.AsSlice()}); err != nil {
		return fmt.Errorf("default route: %w", err)
	}
	return writeJail(int(ns), b.net, b.j.dns)
}

// removeHost 删掉本槽位残留的 veth（上次的命名空间可能还没被内核回收完）。
func (b *vethBinding) removeHost() {
	if l, err := netlink.LinkByName(b.host()); err == nil {
		netlink.LinkDel(l)
	}
}

func (b *vethBinding) close() {
	if b.slot < 0 {
		return
	}
	b.removeHost()
	b.j.slots <- b.slot
	b.slot = -1
}

// listenIn 在 pid 的网络命名空间里监听：socket 归属创建时所在的命名空间，之后在哪个线程上 accept 都一样。
func listenIn(pid int, addr string) (net.Listener, error) {
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	defer orig.Close()
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	defer ns.Close()
	if err := netns.Set(ns); err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	l, lerr := net.Listen("tcp4", addr)
	if err := netns.Set(orig); err != nil {
		// 切不回来就不解锁，goroutine 结束时 runtime 会丢掉这个线程。
		if l != nil {
			l.Close()
		}
		return nil, err
	}
	runtime.UnlockOSThread()
	return l, lerr
}

// limitListener 限制同时打开的连接数：满了就不 Accept，新连接留在内核队列里。
type limitListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func limitListen(l net.Listener, n int) net.Listener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
