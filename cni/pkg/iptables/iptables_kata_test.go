//go:build linux

// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package iptables

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	// Create a new network namespace. This will have the 'lo' interface ready but nothing else.
	_ "github.com/howardjohn/unshare-go/netns"
	_ "github.com/howardjohn/unshare-go/userns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"istio.io/istio/cni/pkg/config"
	"istio.io/istio/cni/pkg/scopes"
	"istio.io/istio/pkg/slices"
	"istio.io/istio/pkg/test/util/assert"
	dep "istio.io/istio/tools/istio-iptables/pkg/dependencies"
)

func TestSelectDefaultRoute(t *testing.T) {
	links := map[int]string{2: "eth0", 3: "v4if0"}
	linkName := func(index int) (string, error) {
		if name, ok := links[index]; ok {
			return name, nil
		}
		return "", fmt.Errorf("no link with index %d", index)
	}
	cidr := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	cases := []struct {
		name   string
		routes []netlink.Route
		want   defaultRoute
	}{
		{
			name: "no routes",
			want: defaultRoute{},
		},
		{
			name:   "IPv4 default route",
			routes: []netlink.Route{{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2}},
			want:   defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name:   "IPv6 default route",
			routes: []netlink.Route{{Gw: net.ParseIP("fe80::1"), LinkIndex: 2}},
			want:   defaultRoute{gateway: netip.MustParseAddr("fe80::1"), iface: "eth0"},
		},
		{
			name:   "zero-length destination is a default route",
			routes: []netlink.Route{{Dst: cidr("0.0.0.0/0"), Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2}},
			want:   defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name: "routes to a network are skipped",
			routes: []netlink.Route{
				{Dst: cidr("10.1.0.0/16"), Gw: net.ParseIP("10.0.0.2"), LinkIndex: 3},
				{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},
			},
			want: defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name: "IPv4 split route is not a default route",
			routes: []netlink.Route{
				{Dst: cidr("0.0.0.0/1"), Gw: net.ParseIP("10.0.0.2"), LinkIndex: 3},
				{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},
			},
			want: defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name: "IPv6 split route is not a default route",
			routes: []netlink.Route{
				{Dst: cidr("::/1"), Gw: net.ParseIP("fe80::2"), LinkIndex: 3},
				{Dst: cidr("::/0"), Gw: net.ParseIP("fe80::1"), LinkIndex: 2},
			},
			want: defaultRoute{gateway: netip.MustParseAddr("fe80::1"), iface: "eth0"},
		},
		{
			name: "default routes without a gateway are skipped",
			routes: []netlink.Route{
				{LinkIndex: 3},
				{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},
			},
			want: defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name: "gateways that are not addresses are skipped",
			routes: []netlink.Route{
				{Gw: net.IP{10, 0}, LinkIndex: 3},
				{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},
			},
			want: defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name: "first default route wins",
			routes: []netlink.Route{
				{Gw: net.ParseIP("169.254.172.1"), LinkIndex: 3},
				{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},
			},
			want: defaultRoute{gateway: netip.MustParseAddr("169.254.172.1"), iface: "v4if0"},
		},
		{
			name:   "IPv4-mapped gateway is unmapped",
			routes: []netlink.Route{{Gw: net.ParseIP("::ffff:10.0.0.1"), LinkIndex: 2}},
			want:   defaultRoute{gateway: netip.MustParseAddr("10.0.0.1"), iface: "eth0"},
		},
		{
			name:   "unresolvable interface leaves it empty",
			routes: []netlink.Route{{Gw: net.ParseIP("10.0.0.1"), LinkIndex: 9}},
			want:   defaultRoute{gateway: netip.MustParseAddr("10.0.0.1")},
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := selectDefaultRoute(tt.routes, linkName); got != tt.want {
				t.Fatalf("got %s, want %s", formatRoute(got), formatRoute(tt.want))
			}
		})
	}
}

// TestDiscoverDefaultRoutePerFamily reproduces the AWS VPC CNI in IPv6 mode: the IPv6
// default route leaves through eth0, the IPv4 one through the egress-only v4if0.
func TestDiscoverDefaultRoutePerFamily(t *testing.T) {
	eth0 := addDummyLink(t, "eth0")
	v4if0 := addDummyLink(t, "v4if0")

	assert.NoError(t, netlink.RouteAdd(&netlink.Route{
		LinkIndex: eth0.Attrs().Index,
		Gw:        net.ParseIP("fe80::1"),
		Flags:     int(netlink.FLAG_ONLINK),
	}))
	assert.NoError(t, netlink.RouteAdd(&netlink.Route{
		LinkIndex: v4if0.Attrs().Index,
		Gw:        net.ParseIP("169.254.172.1"),
		Flags:     int(netlink.FLAG_ONLINK),
	}))

	if got, want := discoverDefaultRoute(unix.AF_INET6),
		(defaultRoute{gateway: netip.MustParseAddr("fe80::1"), iface: "eth0"}); got != want {
		t.Errorf("IPv6: got %s, want %s", formatRoute(got), formatRoute(want))
	}
	if got, want := discoverDefaultRoute(unix.AF_INET),
		(defaultRoute{gateway: netip.MustParseAddr("169.254.172.1"), iface: "v4if0"}); got != want {
		t.Errorf("IPv4: got %s, want %s", formatRoute(got), formatRoute(want))
	}
}

// TestDiscoverDefaultRouteIgnoresSplitRoutes checks that a route to the lower half of the
// address space, which the kernel lists before the default route, is not taken for it.
func TestDiscoverDefaultRouteIgnoresSplitRoutes(t *testing.T) {
	eth0 := addDummyLink(t, "eth0")
	for _, gw := range []string{"fe80::1", "169.254.1.1"} {
		assert.NoError(t, netlink.RouteAdd(&netlink.Route{
			LinkIndex: eth0.Attrs().Index,
			Gw:        net.ParseIP(gw),
			Flags:     int(netlink.FLAG_ONLINK),
		}))
	}
	for _, split := range []struct{ dst, gw string }{{"::/1", "fe80::2"}, {"0.0.0.0/1", "169.254.1.2"}} {
		_, dst, err := net.ParseCIDR(split.dst)
		assert.NoError(t, err)
		assert.NoError(t, netlink.RouteAdd(&netlink.Route{
			LinkIndex: eth0.Attrs().Index,
			Dst:       dst,
			Gw:        net.ParseIP(split.gw),
			Flags:     int(netlink.FLAG_ONLINK),
		}))
	}

	if got, want := discoverDefaultRoute(unix.AF_INET6),
		(defaultRoute{gateway: netip.MustParseAddr("fe80::1"), iface: "eth0"}); got != want {
		t.Errorf("IPv6: got %s, want %s", formatRoute(got), formatRoute(want))
	}
	if got, want := discoverDefaultRoute(unix.AF_INET),
		(defaultRoute{gateway: netip.MustParseAddr("169.254.1.1"), iface: "eth0"}); got != want {
		t.Errorf("IPv4: got %s, want %s", formatRoute(got), formatRoute(want))
	}
}

func TestCreateInpodRulesKataRequiresDefaultGateway(t *testing.T) {
	if route := discoverDefaultRoute(unix.AF_INET); route != (defaultRoute{}) {
		t.Fatalf("test netns already has an IPv4 default route: %+v", route)
	}
	cfg := constructTestConfig()
	ext := &dep.DependenciesStub{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, EmptyNlDeps())
	assert.NoError(t, err)

	err = iptConfigurator.CreateInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true})
	assert.Error(t, err)
	if !strings.Contains(err.Error(), "requires a default gateway") {
		t.Fatalf("unexpected error: %v", err)
	}
	assert.Equal(t, len(ext.ExecutedAll), 0)
}

// TestKataInpodRulesIPv4 records the rules Kata mode writes for an IPv4 pod whose default
// route leaves through eth0.
func TestKataInpodRulesIPv4(t *testing.T) {
	cases := []struct {
		name         string
		podOverrides config.PodLevelOverrides
	}{
		{name: "kata", podOverrides: config.PodLevelOverrides{Kata: true}},
		{name: "kata_dns", podOverrides: config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled}},
		{name: "kata_ingress", podOverrides: config.PodLevelOverrides{Kata: true, IngressMode: true}},
	}
	for _, tt := range cases {
		// An IPv4 pod gets the same rules whether or not IPv6 is enabled.
		for _, enableIPv6 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/enableIPv6=%v", tt.name, enableIPv6), func(t *testing.T) {
				eth0 := addDummyLink(t, "eth0")
				addAddr(t, eth0, "10.244.0.5/24")
				addDefaultRoute(t, eth0, "10.244.0.1")
				assert.NoError(t, writeSysctl(routeLocalnet, "0"))

				cfg := constructTestConfig()
				cfg.EnableIPv6 = enableIPv6
				compareToGolden(t, false, tt.name, createKataRules(t, cfg, tt.podOverrides))
				// The IPv4 DNS capture and Kata's port-forward NAT need route_localnet.
				assertRouteLocalnet(t, "1")
			})
		}
	}
}

const routeLocalnet = "/proc/sys/net/ipv4/conf/all/route_localnet"

// vpcCNIIPv6Pod reproduces a pod of the AWS VPC CNI in IPv6 mode: the pod address
// and the IPv6 default route on eth0, IPv4 egress through v4if0. With sandboxStarted,
// the pod address has been moved to lo and tap0_kata exists, as Kata's l3forwarding
// model leaves the netns once the sandbox runs.
func vpcCNIIPv6Pod(t *testing.T, sandboxStarted bool) {
	t.Helper()
	eth0 := addDummyLink(t, "eth0")
	v4if0 := addDummyLink(t, "v4if0")
	addAddr(t, v4if0, "169.254.172.3/22")
	addDefaultRoute(t, v4if0, "169.254.172.1")
	addDefaultRoute(t, eth0, "fe80::1")
	if !sandboxStarted {
		addAddr(t, eth0, "2001:db8:1::5/128")
		return
	}
	lo, err := netlink.LinkByName("lo")
	assert.NoError(t, err)
	addAddr(t, lo, "2001:db8:1::5/128")
	addAddr(t, addDummyLink(t, "tap0_kata"), "fe80::a9fe:1/128")
	addAddr(t, addDummyLink(t, "tap1_kata"), "169.254.0.1/32")
}

func TestKataInpodRulesIPv6(t *testing.T) {
	cases := []struct {
		name         string
		podOverrides config.PodLevelOverrides
	}{
		{name: "kata_ipv6", podOverrides: config.PodLevelOverrides{Kata: true}},
		{name: "kata_ipv6_dns", podOverrides: config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled}},
		{name: "kata_ipv6_ingress", podOverrides: config.PodLevelOverrides{Kata: true, IngressMode: true}},
	}
	for _, tt := range cases {
		// The rules are the same when they are written at CNI ADD, before the Kata
		// sandbox starts, and when they are reconciled later.
		for _, sandboxStarted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/sandboxStarted=%v", tt.name, sandboxStarted), func(t *testing.T) {
				vpcCNIIPv6Pod(t, sandboxStarted)
				assert.NoError(t, writeSysctl(routeLocalnet, "0"))
				cfg := constructTestConfig()
				cfg.EnableIPv6 = true
				compareToGolden(t, false, tt.name, createKataRules(t, cfg, tt.podOverrides))
				// The IPv4 egress rules need route_localnet for Kata's port-forward NAT.
				assertRouteLocalnet(t, "1")
			})
		}
	}
}

// TestKataInpodRulesIPv6WithoutIPv4Route checks that an IPv6 pod without an IPv4 default
// route gets the IPv6 rules only.
func TestKataInpodRulesIPv6WithoutIPv4Route(t *testing.T) {
	eth0 := addDummyLink(t, "eth0")
	addAddr(t, eth0, "2001:db8:1::5/128")
	addDefaultRoute(t, eth0, "fe80::1")
	assert.NoError(t, writeSysctl(routeLocalnet, "0"))

	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	compareToGolden(t, false, "kata_ipv6_only", createKataRules(t, cfg, config.PodLevelOverrides{Kata: true}))
	assertRouteLocalnet(t, "0")
}

// TestKataInpodRulesTapNamedCNIInterface checks that a CNI interface whose name begins
// with "tap" is treated as a pod interface: its traffic goes to ztunnel's inbound
// port, not to the outbound port meant for the guest's traffic.
func TestKataInpodRulesTapNamedCNIInterface(t *testing.T) {
	uplink := addDummyLink(t, "tapuplink")
	addAddr(t, uplink, "10.244.0.5/24")
	addDefaultRoute(t, uplink, "10.244.0.1")

	rules := strings.Join(createKataRules(t, constructTestConfig(), config.PodLevelOverrides{Kata: true}), "\n")
	for _, rule := range []string{
		"-A ISTIO_PRERT -i tap0_kata -p tcp -j REDIRECT --to-ports 15001",
		"-A ISTIO_PRERT -i tapuplink -p tcp -j MARK --set-xmark 0x111/0xfff",
		"-A ISTIO_OUTPUT -d 10.244.0.5/32 -p tcp --dport 15008 -j MARK --set-xmark 0x111/0xfff",
	} {
		if !strings.Contains(rules, rule) {
			t.Errorf("rule %q missing:\n%s", rule, rules)
		}
	}
	if strings.Contains(rules, "-i tapuplink -p tcp -j REDIRECT") {
		t.Errorf("tapuplink traffic redirected to ztunnel's outbound port:\n%s", rules)
	}
}

func TestIsKataTap(t *testing.T) {
	for name, want := range map[string]bool{
		"tap0_kata":  true,
		"tap17_kata": true,
		"tapuplink":  false,
		"tap_kata":   false,
		"tapX_kata":  false,
		"tap0_kata0": false,
		"tap0kata":   false,
		"eth0":       false,
	} {
		if got := isKataTap(name); got != want {
			t.Errorf("isKataTap(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestDiscoverKataTaps(t *testing.T) {
	t.Run("one tap per CNI interface with an address", func(t *testing.T) {
		addAddr(t, addDummyLink(t, "eth0"), "2001:db8:1::5/128")
		addAddr(t, addDummyLink(t, "tapuplink"), "169.254.172.3/22")
		// Down, so without even a link-local address: Kata skips it.
		unconfigured := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "unconfigured"}}
		assert.NoError(t, netlink.LinkAdd(unconfigured))
		t.Cleanup(func() { _ = netlink.LinkDel(unconfigured) })
		assert.Equal(t, discoverKataTaps(), []string{"tap0_kata", "tap1_kata"})
	})
	t.Run("existing taps are kept", func(t *testing.T) {
		// After the sandbox started, with addr_gen_mode none: eth0 has no address left.
		eth0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}
		assert.NoError(t, netlink.LinkAdd(eth0))
		t.Cleanup(func() { _ = netlink.LinkDel(eth0) })
		assert.NoError(t, writeSysctl("/proc/sys/net/ipv6/conf/eth0/addr_gen_mode", "1"))
		assert.NoError(t, netlink.LinkSetUp(eth0))
		addAddr(t, addDummyLink(t, "v4if0"), "169.254.172.3/22")
		addAddr(t, addDummyLink(t, "tap0_kata"), "fe80::a9fe:1/128")
		addAddr(t, addDummyLink(t, "tap1_kata"), "169.254.0.1/32")
		assert.Equal(t, discoverKataTaps(), []string{"tap0_kata", "tap1_kata"})
	})
}

func assertRouteLocalnet(t *testing.T, want string) {
	t.Helper()
	value, err := ReadSysctl(routeLocalnet)
	assert.NoError(t, err)
	assert.Equal(t, value, want)
}

func TestKataInpodRulesDualStack(t *testing.T) {
	// DNS capture is disabled for dual-stack pods, so enabling it changes nothing.
	for name, dnsProxy := range map[string]config.PodDNSOverride{"dns-unset": config.PodDNSUnset, "dns-enabled": config.PodDNSEnabled} {
		t.Run(name, func(t *testing.T) {
			eth0 := addDummyLink(t, "eth0")
			addAddr(t, eth0, "10.244.0.5/24")
			addAddr(t, eth0, "fd00:10:244::5/64")
			addDefaultRoute(t, eth0, "10.244.0.1")
			addDefaultRoute(t, eth0, "fd00:10:244::1")

			cfg := constructTestConfig()
			cfg.EnableIPv6 = true
			podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: dnsProxy}
			compareToGolden(t, false, "kata_dual", createKataRules(t, cfg, podOverrides))
		})
	}
}

func TestCreateInpodRulesKataIPv6Errors(t *testing.T) {
	t.Run("IPv6 disabled", func(t *testing.T) {
		vpcCNIIPv6Pod(t, false)
		cfg := constructTestConfig()
		assertKataError(t, cfg, "requires IPv6 to be enabled")
	})
	t.Run("no IPv6 default route", func(t *testing.T) {
		addAddr(t, addDummyLink(t, "eth0"), "2001:db8:1::5/128")
		cfg := constructTestConfig()
		cfg.EnableIPv6 = true
		assertKataError(t, cfg, "requires an IPv6 default route")
	})
}

func TestDiscoverPodIPs(t *testing.T) {
	eth0 := addDummyLink(t, "eth0")
	addAddr(t, eth0, "10.244.0.5/24")
	addAddr(t, eth0, "fe80::5/64")
	lo, err := netlink.LinkByName("lo")
	assert.NoError(t, err)
	addAddr(t, lo, "192.0.2.9/32")
	addAddr(t, lo, "2001:db8:1::5/128")
	addAddr(t, addDummyLink(t, "tap0_kata"), "2001:db8:2::5/128")
	addAddr(t, addDummyLink(t, "tapuplink"), "10.244.1.5/24")

	v4, v6 := discoverPodIPs()
	// lo's IPv4 addresses are not pod addresses; the test setup may add 240.240.240.240 there.
	if want := []netip.Addr{netip.MustParseAddr("10.244.0.5"), netip.MustParseAddr("10.244.1.5")}; !slices.EqualUnordered(v4, want) {
		t.Errorf("IPv4: got %v, want %v", v4, want)
	}
	if want := []netip.Addr{netip.MustParseAddr("2001:db8:1::5")}; !slices.Equal(v6, want) {
		t.Errorf("IPv6: got %v, want %v", v6, want)
	}
}

// TestKataInpodRulesIPv6RoundTrip applies the rules with the real ip6tables, then
// deletes them, and checks that nothing is left behind.
func TestKataInpodRulesIPv6RoundTrip(t *testing.T) {
	setup(t)
	vpcCNIIPv6Pod(t, true)
	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, EmptyNlDeps())
	assert.NoError(t, err)
	podOverrides := config.PodLevelOverrides{Kata: true}

	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
	for command, rules := range map[string][]string{
		"ip6tables-save": {
			"-A ISTIO_PRERT -i eth0 -p tcp -j MARK --set-xmark 0x111/0xfff",
			"-A ISTIO_PRERT -i tap0_kata -p tcp -j REDIRECT --to-ports 15001",
			"-A ISTIO_PRERT -i tap1_kata -p tcp -j REDIRECT --to-ports 15001",
			"-A ISTIO_OUTPUT -d 2001:db8:1::5/128 -p tcp -m tcp --dport 15008 -j MARK --set-xmark 0x111/0xfff",
		},
		// IPv4 egress through v4if0.
		"iptables-save": {
			"-A ISTIO_PRERT -i v4if0 -p tcp -j MARK --set-xmark 0x111/0xfff",
			"-A ISTIO_PRERT -i tap1_kata -p tcp -j REDIRECT --to-ports 15001",
		},
	} {
		saved := iptablesSave(t, command)
		for _, rule := range rules {
			if !strings.Contains(saved, rule) {
				t.Errorf("%s: rule %q not applied:\n%s", command, rule, saved)
			}
		}
	}

	assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides))
	for _, command := range []string{"iptables-save", "ip6tables-save"} {
		if saved := iptablesSave(t, command); strings.Contains(saved, "ISTIO") {
			t.Errorf("%s: rules left behind:\n%s", command, saved)
		}
	}
}

func iptablesSave(t *testing.T, command string) string {
	t.Helper()
	out, err := exec.Command(command).CombinedOutput()
	assert.NoError(t, err)
	return string(out)
}

func createKataRules(t *testing.T, cfg *config.AmbientConfig, podOverrides config.PodLevelOverrides) []string {
	t.Helper()
	ext := &dep.DependenciesStub{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, EmptyNlDeps())
	assert.NoError(t, err)
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
	return ext.ExecutedAll
}

func assertKataError(t *testing.T, cfg *config.AmbientConfig, want string) {
	t.Helper()
	ext := &dep.DependenciesStub{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, EmptyNlDeps())
	assert.NoError(t, err)
	err = iptConfigurator.CreateInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got error %v, want one containing %q", err, want)
	}
	assert.Equal(t, len(ext.ExecutedAll), 0)
}

func addAddr(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	assert.NoError(t, err)
	addr.Flags = unix.IFA_F_NODAD
	assert.NoError(t, netlink.AddrAdd(link, addr))
	t.Cleanup(func() { _ = netlink.AddrDel(link, addr) })
}

func addDefaultRoute(t *testing.T, link netlink.Link, gateway string) {
	t.Helper()
	assert.NoError(t, netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Gw:        net.ParseIP(gateway),
		Flags:     int(netlink.FLAG_ONLINK),
	}))
}

// addDummyLink adds an up dummy link to the test netns and deletes it when the test ends.
func addDummyLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	assert.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}))
	link, err := netlink.LinkByName(name)
	assert.NoError(t, err)
	t.Cleanup(func() { _ = netlink.LinkDel(link) })
	assert.NoError(t, netlink.LinkSetUp(link))
	return link
}

func formatRoute(r defaultRoute) string {
	return fmt.Sprintf("via %v dev %q", r.gateway, r.iface)
}

// TestKataHairpinIPv6 reproduces ztunnel's connection to the pod's own HBONE port in the
// netns Kata's IPv6 l3forwarding model leaves behind, with the real rules and routes.
func TestKataHairpinIPv6(t *testing.T) {
	setup(t)
	const podAddr = "2001:db8:1::5"
	addDefaultRoute(t, addDummyLink(t, "eth0"), "fe80::1")
	tap0 := addDummyLink(t, "tap0_kata")
	addAddr(t, tap0, "fe80::a9fe:1/128")
	// The pod address is on lo without a local route, and routes into the guest through
	// the tap, with the tap's address as preferred source.
	lo, err := netlink.LinkByName("lo")
	assert.NoError(t, err)
	addr, err := netlink.ParseAddr(podAddr + "/128")
	assert.NoError(t, err)
	addr.Flags = unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE
	assert.NoError(t, netlink.AddrAdd(lo, addr))
	t.Cleanup(func() { _ = netlink.AddrDel(lo, addr) })
	deleteLocalRoute(t, addr.IPNet)
	assert.NoError(t, netlink.RouteAdd(&netlink.Route{
		LinkIndex: tap0.Attrs().Index,
		Dst:       addr.IPNet,
		Src:       net.ParseIP("fe80::a9fe:1"),
	}))

	listener, err := net.Listen("tcp6", "[::]:15008")
	assert.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	podOverrides := config.PodLevelOverrides{Kata: true}
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
	t.Cleanup(func() { assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides)) })

	assert.NoError(t, dialAsZtunnel(podAddr))

	// Without the hairpin rule, the replies find no route.
	assert.NoError(t, DelKataHairpinIPRule())
	if err := dialAsZtunnel(podAddr); err == nil {
		t.Fatal("connected without the hairpin rule: the test no longer reproduces the failure")
	}
}

func TestKataHairpinIPRule(t *testing.T) {
	for range 2 {
		assert.NoError(t, AddKataHairpinIPRule())
	}
	rules, err := netlink.RuleListFiltered(netlink.FAMILY_V6, &netlink.Rule{Priority: 32763}, netlink.RT_FILTER_PRIORITY)
	assert.NoError(t, err)
	assert.Equal(t, len(rules), 1)
	assert.Equal(t, rules[0].OifName, "lo")
	assert.Equal(t, rules[0].Table, 100)

	for range 2 {
		assert.NoError(t, DelKataHairpinIPRule())
	}
	rules, err = netlink.RuleListFiltered(netlink.FAMILY_V6, &netlink.Rule{Priority: 32763}, netlink.RT_FILTER_PRIORITY)
	assert.NoError(t, err)
	assert.Equal(t, len(rules), 0)
}

// TestKataHairpinIPRuleOnlyForIPv6 checks that the hairpin rule is added for pods with
// IPv6 addresses only, and deleted for every Kata pod.
func TestKataHairpinIPRuleOnlyForIPv6(t *testing.T) {
	cases := []struct {
		name    string
		pod     func(t *testing.T)
		wantAdd int
	}{
		{name: "IPv6", pod: func(t *testing.T) { vpcCNIIPv6Pod(t, false) }, wantAdd: 1},
		{name: "IPv4", pod: func(t *testing.T) {
			eth0 := addDummyLink(t, "eth0")
			addAddr(t, eth0, "10.244.0.5/24")
			addDefaultRoute(t, eth0, "10.244.0.1")
		}, wantAdd: 0},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			tt.pod(t)
			cfg := constructTestConfig()
			cfg.EnableIPv6 = true
			ext := &dep.DependenciesStub{}
			nlDeps := &recordingNlDeps{}
			_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, nlDeps)
			assert.NoError(t, err)
			podOverrides := config.PodLevelOverrides{Kata: true}
			assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
			assert.Equal(t, nlDeps.addKataHairpin, tt.wantAdd)
			assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides))
			assert.Equal(t, nlDeps.delKataHairpin, 1)
		})
	}
}

type recordingNlDeps struct {
	emptyDeps
	addKataHairpin int
	delKataHairpin int
}

func (r *recordingNlDeps) AddKataHairpinIPRule() error {
	r.addKataHairpin++
	return nil
}

func (r *recordingNlDeps) DelKataHairpinIPRule() error {
	r.delKataHairpin++
	return nil
}

// dialAsZtunnel connects to addr's HBONE port with ztunnel's socket mark.
func dialAsZtunnel(addr string) error {
	dialer := net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(_, _ string, raw syscall.RawConn) error {
			var markErr error
			if err := raw.Control(func(fd uintptr) {
				markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, config.InpodMark)
			}); err != nil {
				return err
			}
			return markErr
		},
	}
	conn, err := dialer.Dial("tcp6", net.JoinHostPort(addr, "15008"))
	if conn != nil {
		_ = conn.Close()
	}
	return err
}

// deleteLocalRoute deletes the local route the kernel installs for a new address, which
// Kata's l3forwarding model removes. The kernel installs it asynchronously.
func deleteLocalRoute(t *testing.T, dst *net.IPNet) {
	t.Helper()
	filter := &netlink.Route{Table: unix.RT_TABLE_LOCAL, Dst: dst}
	for range 100 {
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
		assert.NoError(t, err)
		if len(routes) > 0 {
			assert.NoError(t, netlink.RouteDel(&routes[0]))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no local route for %v", dst)
}

func TestIgnoreAbsentRule(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want error
	}{
		{err: nil, want: nil},
		{err: unix.ENOENT, want: nil},
		{err: unix.EAFNOSUPPORT, want: nil},
		{err: fmt.Errorf("delete rule: %w", unix.EAFNOSUPPORT), want: nil},
		{err: unix.EPERM, want: unix.EPERM},
	} {
		if got := ignoreAbsentRule(tt.err); !errors.Is(got, tt.want) || (got == nil) != (tt.want == nil) {
			t.Errorf("ignoreAbsentRule(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}
