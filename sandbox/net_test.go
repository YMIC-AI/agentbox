package sandbox

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func fmtRules(rs []rule) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "%v>%v/%d:%d=%d\n", r.Src, r.Dst, r.Proto, r.Port, r.Verdict)
	}
	return b.String()
}

func TestNetRules(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("10.96.0.10"), netip.MustParseAddr("fd00::a")}
	allow := []Dest{{Prefix: netip.MustParsePrefix("10.1.2.0/24"), Port: 443}, {Prefix: netip.MustParsePrefix("1.2.3.4/32")}}

	if rs := (Net{}).rules(dns); len(rs) != 0 {
		t.Fatalf("none: %s", fmtRules(rs))
	}
	got := fmtRules(Net{Mode: NetAllow, Allow: allow}.rules(dns))
	if got != "invalid Prefix>10.1.2.0/24/6:443=0\ninvalid Prefix>1.2.3.4/32/0:0=0\n" {
		t.Fatalf("allow without dns:\n%s", got)
	}
	got = fmtRules(Net{Mode: NetAllow, DNS: true}.rules(dns))
	if got != "invalid Prefix>10.96.0.10/32/17:53=0\ninvalid Prefix>10.96.0.10/32/6:53=0\n" {
		t.Fatalf("allow dns:\n%s", got)
	}
	if got = fmtRules(Net{Mode: NetPublic}.rules(dns)); got != "invalid Prefix>invalid Prefix/0:0=0\n" {
		t.Fatalf("public:\n%s", got)
	}
}

func TestFloorRules(t *testing.T) {
	f := Floor{Pool: DefaultPool, Platform: []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.5"), netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fd00::1")},
		Deny: []Dest{{Prefix: netip.MustParsePrefix("10.2.0.0/16"), Port: 22}}}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	got := fmtRules(f.forwardRules())
	want := "198.18.0.0/16>10.0.0.5/32/0:0=1\n198.18.0.0/16>10.2.0.0/16/6:22=1\n198.18.0.0/16>198.18.0.0/16/0:0=1\n"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
	for _, bad := range []Floor{{}, {Pool: netip.MustParsePrefix("10.0.0.0/30")}, {Pool: netip.MustParsePrefix("fd00::/64")}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestNetValidate(t *testing.T) {
	v6 := Dest{Prefix: netip.MustParsePrefix("fd00::/8")}
	for _, bad := range []Net{{Mode: "open"}, {DNS: true}, {Allow: []Dest{{Prefix: DefaultPool}}}, {Mode: NetAllow, Allow: []Dest{v6}},
		{Mode: NetAllow, Allow: []Dest{{Prefix: DefaultPool, Port: 70000}}}, {Mode: NetPublic, DNS: true},
		{Mode: NetPublic, Allow: []Dest{{Prefix: DefaultPool}}}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, ok := range []Net{{}, {Mode: NetNone}, {Mode: NetAllow}, {Mode: NetAllow, DNS: true}, {Mode: NetPublic}} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}

func TestParseNetRules(t *testing.T) {
	deny, err := ParseNetRules(`[{"action":"deny","cidr":"10.1.2.99/24","port":443,"note":"内网 git"},{"action":"deny","cidr":"47.93.1.2"}]`)
	if err != nil || len(deny) != 2 || deny[0].Prefix.String() != "10.1.2.0/24" || deny[0].Port != 443 || deny[1].Prefix.String() != "47.93.1.2/32" {
		t.Fatalf("%+v %v", deny, err)
	}
	if d, err := ParseNetRules(" "); err != nil || d != nil {
		t.Fatalf("empty: %v %v", d, err)
	}
	for _, bad := range []string{`[{"action":"allow","cidr":"1.1.1.1"}]`, `[{"action":"deny","cidr":"x"}]`,
		`[{"action":"deny","cidr":"fd00::1"}]`, `[{"action":"deny","cidr":"1.1.1.1","port":-1}]`, `[{"action":"deny","cidr":"1.1.1.1","x":1}]`, `{}`} {
		if _, err := ParseNetRules(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
