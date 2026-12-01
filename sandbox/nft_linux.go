//go:build linux

package sandbox

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// nft 后端：把 rule 编成 nftables 表达式。规则只用 ip 族（沙箱只有 IPv4），不需要 nfproto 判断；
// box 里另有一张 ip6 表只放行 lo，免得 eth0 两端的 fe80 地址绕过 IPv4 规则。

const (
	floorTable       = "agentbox" // pod 网络命名空间里的平台底线
	jailTable        = "sandbox"  // 每个 box 的网络命名空间里的 agent 策略
	icmpPortUnreach  = 3
	icmp6PortUnreach = 4
)

func ifname(s string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, s)
	return b
}

func matchPrefix(p netip.Prefix, offset uint32) []expr.Any {
	if !p.IsValid() || p.Bits() == 0 {
		return nil
	}
	es := []expr.Any{&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4}}
	if p.Bits() < 32 {
		mask := binary.BigEndian.AppendUint32(nil, ^uint32(0)<<(32-p.Bits()))
		es = append(es, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: make([]byte, 4)})
	}
	a := p.Addr().As4()
	return append(es, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: a[:]})
}

func ruleExprs(r rule) []expr.Any {
	var es []expr.Any
	es = append(es, matchPrefix(r.Src, 12)...)
	es = append(es, matchPrefix(r.Dst, 16)...)
	if r.Proto != 0 {
		es = append(es,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{r.Proto}})
	}
	if r.Port != 0 {
		es = append(es,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, r.Port)})
	}
	switch r.Verdict {
	case vAccept:
		es = append(es, &expr.Verdict{Kind: expr.VerdictAccept})
	case vReject:
		// connect 立即得到 ECONNREFUSED，不用等超时。
		es = append(es, &expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: icmpPortUnreach})
	case vDrop:
		es = append(es, &expr.Verdict{Kind: expr.VerdictDrop})
	}
	return es
}

func establishedAccept() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binary.NativeEndian.AppendUint32(nil, expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// addTable 整表重建：先删同名表再建，调用方 Flush 时同一批次提交，原子生效。
func addTable(c *nftables.Conn, family nftables.TableFamily, name string) *nftables.Table {
	t := &nftables.Table{Name: name, Family: family}
	if old, err := c.ListTableOfFamily(name, family); err == nil && old != nil {
		c.DelTable(old)
	}
	return c.AddTable(t)
}

func outputDrop(c *nftables.Conn, t *nftables.Table) *nftables.Chain {
	policy := nftables.ChainPolicyDrop
	return c.AddChain(&nftables.Chain{Name: "output", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &policy})
}

func addRules(c *nftables.Conn, ch *nftables.Chain, pre [][]expr.Any, rs []rule, post ...[]expr.Any) {
	for _, es := range pre {
		c.AddRule(&nftables.Rule{Table: ch.Table, Chain: ch, Exprs: es})
	}
	for _, r := range rs {
		c.AddRule(&nftables.Rule{Table: ch.Table, Chain: ch, Exprs: ruleExprs(r)})
	}
	for _, es := range post {
		c.AddRule(&nftables.Rule{Table: ch.Table, Chain: ch, Exprs: es})
	}
}

// writeJail 在沙箱网络命名空间（fd）里写 OUTPUT 链：lo 与已建连接放行 → n.rules → 其余拒绝；IPv6 只放行 lo。
func writeJail(fd int, n Net, dns []netip.Addr) error {
	c, err := nftables.New(nftables.WithNetNSFd(fd))
	if err != nil {
		return err
	}
	lo := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname("lo")},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
	ch := outputDrop(c, addTable(c, nftables.TableFamilyIPv4, jailTable))
	addRules(c, ch, [][]expr.Any{lo, establishedAccept()}, n.rules(dns), ruleExprs(rule{Verdict: vReject}))
	ch6 := outputDrop(c, addTable(c, nftables.TableFamilyIPv6, jailTable))
	addRules(c, ch6, [][]expr.Any{lo}, nil, []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: icmp6PortUnreach}})
	return c.Flush()
}

// InstallFloor 在 pod 网络命名空间写平台底线并打开转发；由 privileged initContainer 执行。
// FORWARD：已建连接放行 → forwardRules → 其余放行；INPUT：来自 Pool 的一律丢弃（沙箱碰不到 pod 本机端口）；
// POSTROUTING：Pool 出 pod 做 MASQUERADE。
func InstallFloor(f Floor) error {
	if err := f.Validate(); err != nil {
		return err
	}
	if err := enableForward(); err != nil {
		return err
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t := addTable(c, nftables.TableFamilyIPv4, floorTable)
	accept := nftables.ChainPolicyAccept
	fwd := c.AddChain(&nftables.Chain{Name: "forward", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	// 外面主动连进 Pool 的丢弃（本来也路由不到，兜底）。
	addRules(c, fwd, [][]expr.Any{establishedAccept()}, append(f.forwardRules(), rule{Dst: f.Pool, Verdict: vDrop}))
	in := c.AddChain(&nftables.Chain{Name: "input", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	addRules(c, in, nil, []rule{{Src: f.Pool, Verdict: vDrop}})
	nat := c.AddChain(&nftables.Chain{Name: "postrouting", Table: t, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource})
	c.AddRule(&nftables.Rule{Table: t, Chain: nat, Exprs: append(matchPrefix(f.Pool, 12), &expr.Masq{})})
	return c.Flush()
}

const forwardSysctl = "/proc/sys/net/ipv4/ip_forward"

// enableForward 已是 1 就不写：只读 /proc/sys 的环境（docker --sysctl、pod sysctls）也能过。
func enableForward() error {
	if b, err := os.ReadFile(forwardSysctl); err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	if err := os.WriteFile(forwardSysctl, []byte("1"), 0o644); err != nil {
		return fmt.Errorf("enable ip_forward: %w", err)
	}
	return nil
}

// checkFloor 是Sandbox 启动时的检查：转发与底线表都在才允许 allow / public。
func checkFloor() error {
	if b, err := os.ReadFile(forwardSysctl); err != nil || strings.TrimSpace(string(b)) != "1" {
		return fmt.Errorf("ip_forward is not enabled (run InstallFloor in a privileged initContainer)")
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	if t, err := c.ListTableOfFamily(floorTable, nftables.TableFamilyIPv4); err != nil || t == nil {
		return fmt.Errorf("nftables table ip %s missing (run InstallFloor): %v", floorTable, err)
	}
	return nil
}
