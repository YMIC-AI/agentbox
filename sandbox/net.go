package sandbox

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// 网络分三层：Net / Floor 是策略（纯数据），rules 把策略翻译成与后端无关的有序规则表，
// 后端（现为 veth + nftables，见 netjail_linux.go）只负责把规则表写进内核。

type NetMode string

const (
	NetNone   NetMode = "none"   // 只有 lo
	NetAllow  NetMode = "allow"  // 只能访问 Allow（DNS 另开）
	NetPublic NetMode = "public" // 全放（只受平台底线约束）
)

// Net 是 box 的出口策略，来自 agent spec；零值即 NetNone。只支持 IPv4。
type Net struct {
	Mode  NetMode
	DNS   bool // 只用于 allow
	Allow []Dest
}

// Dest 的 Port 为 0 表示所有协议与端口，否则只匹配 tcp 该端口。
type Dest struct {
	Prefix netip.Prefix
	Port   int
}

// Floor 是 pod 层的平台底线：沙箱流量经转发出 pod 时生效，任何 agent 配置都覆盖不了。
type Floor struct {
	Pool     netip.Prefix // 每个 box 的 veth 地址从这里按 /30 切
	Platform []netip.Addr // 平台自己的 MySQL、Redis 等
	Deny     []Dest       // 调用方的额外拒绝规则，见 ParseNetRules
}

// DefaultPool 取自 RFC 2544 测试网段 198.18.0.0/15，真实网络里基本不会出现。
var DefaultPool = netip.MustParsePrefix("198.18.0.0/16")

func (n Net) mode() NetMode {
	if n.Mode == "" {
		return NetNone
	}
	return n.Mode
}

func (n Net) Validate() error {
	switch n.mode() {
	case NetNone, NetPublic:
		if len(n.Allow) > 0 || n.DNS {
			return fmt.Errorf("sandbox: network mode %s takes no allow or dns", n.mode())
		}
	case NetAllow:
	default:
		return fmt.Errorf("sandbox: bad network mode %q", n.Mode)
	}
	for _, d := range n.Allow {
		if err := d.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (d Dest) validate() error {
	if !d.Prefix.IsValid() || !d.Prefix.Addr().Is4() || d.Port < 0 || d.Port > 65535 {
		return fmt.Errorf("sandbox: bad destination %v:%d (ipv4 only)", d.Prefix, d.Port)
	}
	return nil
}

func (f Floor) Validate() error {
	if !f.Pool.IsValid() || !f.Pool.Addr().Is4() || f.Pool.Bits() > 28 {
		return fmt.Errorf("sandbox: bad net pool %v", f.Pool)
	}
	for _, d := range f.Deny {
		if err := d.validate(); err != nil {
			return err
		}
	}
	return nil
}

type verdict uint8

const (
	vAccept verdict = iota
	vReject
	vDrop
)

const (
	protoTCP = 6
	protoUDP = 17
)

// rule 是后端无关的一条规则：零值的 Src / Dst / Proto / Port 表示不限。
type rule struct {
	Src, Dst netip.Prefix
	Proto    uint8
	Port     uint16
	Verdict  verdict
}

func destRule(d Dest, v verdict) rule {
	r := rule{Dst: d.Prefix.Masked(), Verdict: v}
	if d.Port > 0 {
		r.Proto, r.Port = protoTCP, uint16(d.Port)
	}
	return r
}

// rules 是沙箱内 OUTPUT 链在"lo 放行、已建连接放行"之后的部分，链默认拒绝。
func (n Net) rules(dns []netip.Addr) []rule {
	if n.mode() == NetPublic {
		return []rule{{Verdict: vAccept}}
	}
	var out []rule
	if n.DNS {
		for _, a := range dns {
			if a = a.Unmap(); a.Is4() {
				p := netip.PrefixFrom(a, 32)
				out = append(out, rule{Dst: p, Proto: protoUDP, Port: 53}, rule{Dst: p, Proto: protoTCP, Port: 53})
			}
		}
	}
	for _, d := range n.Allow {
		out = append(out, destRule(d, vAccept))
	}
	return out
}

// forwardRules 是 pod 层 FORWARD 链里源为 Pool 的新连接要过的规则，之后放行。
func (f Floor) forwardRules() []rule {
	var out []rule
	seen := map[netip.Addr]bool{}
	for _, a := range f.Platform {
		if a = a.Unmap(); a.Is4() && !seen[a] {
			seen[a] = true
			out = append(out, rule{Src: f.Pool, Dst: netip.PrefixFrom(a, 32), Verdict: vReject})
		}
	}
	for _, d := range f.Deny {
		r := destRule(d, vReject)
		r.Src = f.Pool
		out = append(out, r)
	}
	// 沙箱之间互不可达。
	return append(out, rule{Src: f.Pool, Dst: f.Pool, Verdict: vReject})
}

// NetRule 是 ParseNetRules 的 JSON 数组里的一条；CIDR 可以是单个 IP。
type NetRule struct {
	Action string `json:"action"` // 只有 deny：放行按 agent 配
	CIDR   string `json:"cidr"`
	Port   int    `json:"port,omitempty"`
	Note   string `json:"note,omitempty"`
}

// ParseNetRules 解析 pod 层额外拒绝的地址；任一条非法即报错，让 pod 起不来。空串即没有规则。
func ParseNetRules(raw string) ([]Dest, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var rules []NetRule
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rules); err != nil {
		return nil, fmt.Errorf("sandbox: net rules: %w", err)
	}
	var deny []Dest
	for i, r := range rules {
		if r.Action != "deny" {
			return nil, fmt.Errorf("sandbox: net rule %d: action %q (only deny; allow is per agent)", i, r.Action)
		}
		d, err := ParseDest(r.CIDR, r.Port)
		if err != nil {
			return nil, fmt.Errorf("sandbox: net rule %d: %w", i, err)
		}
		deny = append(deny, d)
	}
	return deny, nil
}

// ParseDest 接受 CIDR 或单个 IPv4。
func ParseDest(cidr string, port int) (Dest, error) {
	var p netip.Prefix
	var err error
	if strings.Contains(cidr, "/") {
		p, err = netip.ParsePrefix(cidr)
	} else {
		var a netip.Addr
		if a, err = netip.ParseAddr(cidr); err == nil {
			p = netip.PrefixFrom(a, a.BitLen())
		}
	}
	if err != nil {
		return Dest{}, fmt.Errorf("bad cidr %q", cidr)
	}
	d := Dest{Prefix: p.Masked(), Port: port}
	return d, d.validate()
}

// ResolvConfServers 读 /etc/resolv.conf 的 nameserver，作 DNS 放行的默认值。
func ResolvConfServers() []netip.Addr {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}
