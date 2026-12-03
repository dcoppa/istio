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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	// Create a new network namespace. This will have the 'lo' interface ready but nothing else.
	_ "github.com/howardjohn/unshare-go/netns"
	_ "github.com/howardjohn/unshare-go/userns"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"istio.io/istio/cni/pkg/config"
	"istio.io/istio/cni/pkg/scopes"
	istiolog "istio.io/istio/pkg/log"
	"istio.io/istio/pkg/slices"
	"istio.io/istio/pkg/test/util/assert"
	iptablesconstants "istio.io/istio/tools/istio-iptables/pkg/constants"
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
	for golden, dnsProxy := range map[string]config.PodDNSOverride{"kata_dual": config.PodDNSUnset, "kata_dual_dns": config.PodDNSEnabled} {
		t.Run(golden, func(t *testing.T) {
			eth0 := addDummyLink(t, "eth0")
			addAddr(t, eth0, "10.244.0.5/24")
			addAddr(t, eth0, "fd00:10:244::5/64")
			addDefaultRoute(t, eth0, "10.244.0.1")
			addDefaultRoute(t, eth0, "fd00:10:244::1")

			cfg := constructTestConfig()
			cfg.EnableIPv6 = true
			podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: dnsProxy}
			compareToGolden(t, false, golden, createKataRules(t, cfg, podOverrides))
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
	// The DNS capture addresses are on lo too, but they are not the pod's.
	assert.NoError(t, AddKataDNSCaptureAddresses(true, true))
	t.Cleanup(func() { assert.NoError(t, DelKataDNSCaptureAddresses()) })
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

	// ext records the restores, to tell whether the DNS capture address changed before or
	// after them.
	ext                     *natStub
	hasDNSCaptureAddress    bool
	hasDNSCaptureAddressV6  bool
	hasDNSCaptureAddressErr error
	// addedFamilies and passThroughFamilies record the families of the last assignment of
	// the DNS capture addresses, and of the last expiry of the connections that pass through.
	addedFamilies           [2]bool
	passThroughFamilies     [2]bool
	addDNSCaptureAddressErr error
	delDNSCaptureAddressErr error
	addDNSCaptureAddress    int
	delDNSCaptureAddress    int
	restoresAtAdd           int
	restoresAtDel           int
	expireGuestDNS          int
	restoresAtExpire        int
	expirePassThrough       int
	restoresAtPassThrough   int
	expirePassThroughErr    error
}

func (r *recordingNlDeps) ExpireKataGuestDNSConnections() error {
	r.expireGuestDNS++
	if r.ext != nil {
		r.restoresAtExpire = len(r.ext.restores)
	}
	return nil
}

func (r *recordingNlDeps) ExpireKataPassThroughDNSConnections(ipv4, ipv6 bool) error {
	r.expirePassThrough++
	r.passThroughFamilies = [2]bool{ipv4, ipv6}
	if r.ext != nil {
		r.restoresAtPassThrough = len(r.ext.restores)
	}
	return r.expirePassThroughErr
}

func (r *recordingNlDeps) HasKataDNSCaptureAddresses() (bool, bool, error) {
	return r.hasDNSCaptureAddress, r.hasDNSCaptureAddressV6, r.hasDNSCaptureAddressErr
}

func (r *recordingNlDeps) AddKataDNSCaptureAddresses(ipv4, ipv6 bool) error {
	r.addDNSCaptureAddress++
	r.addedFamilies = [2]bool{ipv4, ipv6}
	if r.ext != nil {
		r.restoresAtAdd = len(r.ext.restores)
	}
	return r.addDNSCaptureAddressErr
}

func (r *recordingNlDeps) DelKataDNSCaptureAddresses() error {
	r.delDNSCaptureAddress++
	if r.ext != nil {
		r.restoresAtDel = len(r.ext.restores)
	}
	return r.delDNSCaptureAddressErr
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

// natStub reports nat as the saved nat table, records the input of each iptables-restore,
// and fails saves or restores when asked to.
type natStub struct {
	*dep.DependenciesStub
	nat      string
	failSave bool
	// failRestoreAfter fails the restores after the first failRestoreAfter ones if it is
	// positive, and all of them if it is negative.
	failRestoreAfter int
	restores         []string
	// restoreBinaries are the binaries of the restores, iptables-restore or ip6tables-restore.
	restoreBinaries []string
}

func (s *natStub) Run(log *istiolog.Scope, quiet bool, cmd iptablesconstants.IptablesCmd, iptVer *dep.IptablesVersion,
	stdin io.ReadSeeker, args ...string,
) (*bytes.Buffer, error) {
	if cmd == iptablesconstants.IPTablesRestore {
		input, err := io.ReadAll(stdin)
		if err != nil {
			return nil, err
		}
		s.restores = append(s.restores, strings.TrimSpace(string(input)))
		s.restoreBinaries = append(s.restoreBinaries, iptVer.DetectedRestoreBinary)
		if s.failRestoreAfter < 0 || (s.failRestoreAfter > 0 && len(s.restores) > s.failRestoreAfter) {
			return nil, errors.New("iptables-restore failure")
		}
		return &bytes.Buffer{}, nil
	}
	if cmd == iptablesconstants.IPTablesSave && slices.Equal(args, []string{"-t", "nat"}) {
		if s.failSave {
			return nil, errors.New("iptables-save failure")
		}
		return bytes.NewBufferString(s.nat), nil
	}
	return s.DependenciesStub.Run(log, quiet, cmd, iptVer, stdin, args...)
}

// rulesOf returns the restores of binary that do not switch the DNS redirection.
func (s *natStub) rulesOf(binary string) string {
	var rules []string
	for i, restore := range s.restores {
		if s.restoreBinaries[i] == binary && !strings.HasPrefix(restore, "*nat\n:"+ChainKataDNS) {
			rules = append(rules, restore)
		}
	}
	return strings.Join(rules, "\n")
}

// switches returns the restores that switch the DNS redirection, and rules the others.
func (s *natStub) switches() (switches, rules []string) {
	for _, restore := range s.restores {
		if strings.HasPrefix(restore, "*nat\n:"+ChainKataDNS) {
			switches = append(switches, restore)
		} else {
			rules = append(rules, restore)
		}
	}
	return switches, rules
}

// installedKataDNS is ChainKataDNS as iptables-save prints it, DNATing to dnsProxy.
func savedKataDNS(dnsProxy string) string {
	return ":" + ChainKataDNS + " - [0:0]\n" + kataDNSRule("udp", dnsProxy) + "\n" + kataDNSRule("tcp", dnsProxy) + "\n"
}

// TestKataDNSCaptureAddressRules checks the DNAT of a Kata pod's DNS queries and its DNS
// capture address when its rules are created: the rules keep the DNAT that is installed, and
// the address is assigned, before the rules, when the pod's ztunnel serves it.
func TestKataDNSCaptureAddressRules(t *testing.T) {
	installedCapture := savedKataDNS(kataDNSProxyCapture)
	// bypassed is ChainKataDNS when DNS capture is bypassed: empty.
	bypassed := ":" + ChainKataDNS + " - [0:0]\n"
	const bypass, passThrough = "bypass", "pass-through"
	ipv6Pod := func(t *testing.T) { vpcCNIIPv6Pod(t, true) }
	ipv6OnlyPod := func(t *testing.T) {
		eth0 := addDummyLink(t, "eth0")
		addAddr(t, eth0, "2001:db8:1::5/128")
		addDefaultRoute(t, eth0, "fe80::1")
	}
	ipv4Pod := func(t *testing.T) {
		eth0 := addDummyLink(t, "eth0")
		addAddr(t, eth0, "10.244.0.5/24")
		addDefaultRoute(t, eth0, "10.244.0.1")
	}
	cases := []struct {
		name   string
		pod    func(t *testing.T)
		dns    config.PodDNSOverride
		assign bool
		// disabled is true when the pod's ztunnel announced that its DNS proxy is disabled.
		disabled  bool
		installed string
		// taps is the number of Kata taps, 1 if unset.
		taps int
		// ipv6 is true for a pod with IPv6 addresses, noIPv4 for one without IPv4, and split
		// when its DNS ports are already split.
		ipv6, noIPv4, split bool
		// wantV6Capture is true when the IPv6 DNS queries are DNATed to the IPv6 DNS capture
		// address.
		wantV6Capture bool
		// The DNAT target of the rules, bypass or none, and what happens to the address.
		want                string
		wantAdd, wantRemove bool
	}{
		{name: "assign", pod: ipv4Pod, dns: config.PodDNSEnabled, assign: true, want: kataDNSProxyLoopback, wantAdd: true},
		{
			name: "assign when redirected", pod: ipv4Pod, dns: config.PodDNSEnabled, assign: true,
			installed: installedCapture, want: kataDNSProxyCapture, wantAdd: true,
		},
		{name: "keep", pod: ipv4Pod, dns: config.PodDNSEnabled, want: kataDNSProxyLoopback},
		{name: "keep when redirected", pod: ipv4Pod, dns: config.PodDNSEnabled, installed: installedCapture, want: kataDNSProxyCapture},
		{name: "DNS disabled", pod: ipv4Pod, dns: config.PodDNSDisabled, assign: true, wantRemove: true},
		// A pod that is not redirected yet bypasses DNS capture, one that is keeps it.
		{name: "DNS proxy disabled", pod: ipv4Pod, dns: config.PodDNSEnabled, disabled: true, want: bypass, wantRemove: true},
		// A bypass is kept: when the node agent rebuilds the rules before any ztunnel has said
		// hello, and when the pod is sent to a ztunnel whatever it serves.
		{name: "bypassed", pod: ipv4Pod, dns: config.PodDNSEnabled, installed: bypassed, want: bypass, wantRemove: true},
		{
			name: "bypassed, DNS proxy disabled", pod: ipv4Pod, dns: config.PodDNSEnabled, disabled: true,
			installed: bypassed, want: bypass, wantRemove: true,
		},
		{
			name: "bypassed, address served", pod: ipv4Pod, dns: config.PodDNSEnabled, assign: true,
			installed: bypassed, want: bypass, wantRemove: true,
		},
		{
			name: "DNS proxy disabled when redirected", pod: ipv4Pod, dns: config.PodDNSEnabled, disabled: true,
			installed: savedKataDNS(kataDNSProxyLoopback), want: kataDNSProxyLoopback,
		},
		{
			name: "DNS proxy disabled when redirected to the address", pod: ipv4Pod, dns: config.PodDNSEnabled, disabled: true,
			installed: installedCapture, want: kataDNSProxyCapture,
		},
		// The IPv4 queries of a pod with IPv6 addresses, from its two taps, pass through until
		// they are redirected to the DNS capture address, also with a DNS proxy disabled.
		{name: "IPv6", ipv6: true, pod: ipv6Pod, dns: config.PodDNSEnabled, assign: true, taps: 2, want: passThrough, wantAdd: true},
		{name: "IPv6 redirected", ipv6: true, pod: ipv6Pod, dns: config.PodDNSEnabled, installed: installedCapture, taps: 2, want: kataDNSProxyCapture},
		// The IPv6 queries are redirected to the IPv6 DNS capture address once it is installed.
		{
			name: "IPv6 redirected to the IPv6 address", ipv6: true, pod: ipv6Pod, dns: config.PodDNSEnabled,
			installed: savedKataDNS(kataDNSProxyCaptureV6), taps: 2, want: passThrough, wantV6Capture: true,
		},
		// The guest's DNS connections are expired once, when its DNS ports are split.
		{
			name: "IPv6, ports split", ipv6: true, pod: ipv6Pod, dns: config.PodDNSEnabled, taps: 2, want: passThrough,
			installed: ":" + ChainKataDNS + " - [0:0]\n-A ISTIO_POSTRT -p udp -m mark --mark 0x539/0xfff -m udp --dport 53 -j SNAT --to-source :32768-65535\n",
			split:     true,
		},
		{name: "IPv6, DNS proxy disabled", ipv6: true, pod: ipv6Pod, dns: config.PodDNSEnabled, disabled: true, taps: 2, want: passThrough},
		{name: "IPv6, DNS disabled", ipv6: true, pod: ipv6Pod, dns: config.PodDNSDisabled, wantRemove: true},
		// A pod without IPv4 gets the IPv6 capture address alone.
		{name: "IPv6 only", ipv6: true, noIPv4: true, pod: ipv6OnlyPod, dns: config.PodDNSEnabled, assign: true, wantAdd: true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			tt.pod(t)
			cfg := constructTestConfig()
			cfg.EnableIPv6 = true
			ext := &natStub{DependenciesStub: &dep.DependenciesStub{}, nat: tt.installed}
			nlDeps := &recordingNlDeps{ext: ext}
			_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, nlDeps)
			assert.NoError(t, err)
			podOverrides := config.PodLevelOverrides{
				Kata: true, DNSProxy: tt.dns, AssignKataDNSCaptureAddress: tt.assign, KataDNSProxyDisabled: tt.disabled,
			}
			assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))

			switches, _ := ext.switches()
			assert.Equal(t, len(switches), 0)
			rules := []string{ext.rulesOf("iptables-restore")}
			v6Rules := ext.rulesOf("ip6tables-restore")
			jumps := 2 * max(tt.taps, 1) // UDP and TCP from each tap
			switch tt.want {
			case "":
				// No DNS capture: nothing DNATs DNS queries or claims the replies to them.
				for _, rule := range []string{ChainKataDNS, "--sport 53", "--zone"} {
					assert.Equal(t, strings.Contains(rules[0], rule), false)
				}
			case bypass:
				// The queries jump to an empty chain, which records the bypass, and nothing
				// DNATs them or claims the replies to them.
				assert.Equal(t, strings.Count(rules[0], "-j "+ChainKataDNS), jumps)
				for _, rule := range []string{"-A " + ChainKataDNS, "--sport 53", "--zone"} {
					assert.Equal(t, strings.Contains(rules[0], rule), false)
				}
			case passThrough:
				assert.Equal(t, strings.Count(rules[0], "-j "+ChainKataDNS), jumps)
				assert.Equal(t, strings.Contains(rules[0], "-A "+ChainKataDNS), false)
			default:
				assert.Equal(t, strings.Count(rules[0], "-j "+ChainKataDNS), jumps)
				assert.Equal(t, strings.Count(rules[0], "-j DNAT --to-destination "+tt.want), 2)
			}
			// A pod with IPv6 addresses keeps the guest's DNS queries and ztunnel's apart by
			// their source ports, instead of marking every reply for ztunnel.
			if tt.ipv6 && tt.want != "" {
				for rule, want := range map[string]bool{
					"--to-source :1024-32767":                   true,
					"--to-source :32768-65535":                  true,
					"--dport 32768:65535 -j CT --zone 1":        true,
					"--sport 53 -m connmark --mark 0x111/0xfff": true,
					"--sport 53 -j MARK":                        false,
				} {
					assert.Equal(t, strings.Contains(rules[0], rule), want)
				}
			}
			// The IPv6 queries jump to ChainKataDNS, which DNATs them to the IPv6 DNS capture
			// address or lets them pass through, with the guest's and ztunnel's source ports
			// split.
			if tt.ipv6 && tt.dns == config.PodDNSEnabled {
				assert.Equal(t, strings.Count(v6Rules, "-j "+ChainKataDNS), jumps)
				assert.Equal(t, strings.Count(v6Rules, "-j DNAT --to-destination "+kataDNSProxyCaptureV6), 2*btoi(tt.wantV6Capture))
				for rule, want := range map[string]bool{
					"--to-source :1024-32767":                   true,
					"--to-source :32768-65535":                  true,
					"--dport 32768:65535 -j CT --zone 1":        true,
					"--sport 53 -m connmark --mark 0x111/0xfff": true,
				} {
					assert.Equal(t, strings.Contains(v6Rules, rule), want)
				}
			}
			assert.Equal(t, nlDeps.addDNSCaptureAddress, btoi(tt.wantAdd))
			if tt.wantAdd {
				// The address of each family of the pod.
				assert.Equal(t, nlDeps.addedFamilies, [2]bool{!tt.noIPv4, tt.ipv6})
			}
			assert.Equal(t, nlDeps.delDNSCaptureAddress, btoi(tt.wantRemove))
			if tt.wantAdd {
				// Assigned before the rules use it.
				assert.Equal(t, nlDeps.restoresAtAdd, 0)
			}
			// When the DNS ports of a pod with IPv6 addresses are split, after the rules.
			assert.Equal(t, nlDeps.expireGuestDNS, btoi(tt.ipv6 && tt.dns == config.PodDNSEnabled && !tt.split))
			if nlDeps.expireGuestDNS > 0 {
				assert.Equal(t, nlDeps.restoresAtExpire, len(ext.restores))
			}

			deletes := nlDeps.delDNSCaptureAddress
			assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides))
			assert.Equal(t, nlDeps.delDNSCaptureAddress, deletes+1)
		})
	}
}

// TestSwitchKataDNS checks the DNS switch that follows ztunnel's acknowledgment of a Kata pod:
// to the DNS capture address when the pod has it, and otherwise back to 127.0.0.1 before the
// address is removed.
func TestSwitchKataDNS(t *testing.T) {
	installedCapture := savedKataDNS(kataDNSProxyCapture)
	ipv6Pod := func(t *testing.T) { vpcCNIIPv6Pod(t, true) }
	// A switch is a restore of ChainKataDNS with binary, DNATing to dnsProxy, or emptying it.
	type dnsSwitch struct{ Binary, DNSProxy string }
	cases := []struct {
		name             string
		pod              func(t *testing.T)
		toCaptureAddress bool
		assigned         [2]bool
		installed        string
		wantSwitches     []dnsSwitch
		wantRemove       bool
	}{
		{
			name: "to the address", toCaptureAddress: true, assigned: [2]bool{true, false},
			wantSwitches: []dnsSwitch{{"iptables-restore", kataDNSProxyCapture}},
		},
		{
			name: "to the IPv6 address", toCaptureAddress: true, assigned: [2]bool{false, true},
			wantSwitches: []dnsSwitch{{"ip6tables-restore", kataDNSProxyCaptureV6}},
		},
		{
			name: "to both addresses", toCaptureAddress: true, assigned: [2]bool{true, true},
			wantSwitches: []dnsSwitch{{"iptables-restore", kataDNSProxyCapture}, {"ip6tables-restore", kataDNSProxyCaptureV6}},
		},
		{name: "to an address the pod does not have", toCaptureAddress: true},
		{
			name: "back from the address", installed: installedCapture,
			wantSwitches: []dnsSwitch{{"iptables-restore", kataDNSProxyLoopback}}, wantRemove: true,
		},
		// A pod with IPv6 addresses goes back to passing its queries through, in both families.
		{
			name: "back from the address with IPv6", pod: ipv6Pod, installed: installedCapture,
			wantSwitches: []dnsSwitch{{"iptables-restore", ""}}, wantRemove: true,
		},
		{
			name: "back from the IPv6 address", pod: ipv6Pod, installed: savedKataDNS(kataDNSProxyCaptureV6),
			wantSwitches: []dnsSwitch{{"ip6tables-restore", ""}}, wantRemove: true,
		},
		{name: "back from 127.0.0.1", installed: savedKataDNS(kataDNSProxyLoopback), wantRemove: true},
		// A pod that bypasses DNS capture has no address, and keeps bypassing it.
		{name: "to the address when bypassed", toCaptureAddress: true, installed: ":" + ChainKataDNS + " - [0:0]\n"},
		{name: "back when bypassed", installed: ":" + ChainKataDNS + " - [0:0]\n", wantRemove: true},
		{name: "not redirected", wantRemove: true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if tt.pod != nil {
				tt.pod(t)
			}
			ext := &natStub{DependenciesStub: &dep.DependenciesStub{}, nat: tt.installed}
			nlDeps := &recordingNlDeps{ext: ext, hasDNSCaptureAddress: tt.assigned[0], hasDNSCaptureAddressV6: tt.assigned[1]}
			cfg := constructTestConfig()
			cfg.EnableIPv6 = true
			_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, nlDeps)
			assert.NoError(t, err)
			assert.NoError(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, tt.toCaptureAddress))

			var switches []dnsSwitch
			for i, restore := range ext.restores {
				lines := []string{"*nat", ":ISTIO_KATA_DNS - [0:0]"}
				dnsProxy := ""
				if _, rest, found := strings.Cut(restore, "--to-destination "); found {
					dnsProxy, _, _ = strings.Cut(rest, "\n")
					lines = append(lines, kataDNSRule("udp", dnsProxy), kataDNSRule("tcp", dnsProxy))
				}
				assert.Equal(t, restore, strings.Join(append(lines, "COMMIT"), "\n"))
				switches = append(switches, dnsSwitch{ext.restoreBinaries[i], dnsProxy})
			}
			assert.Equal(t, switches, tt.wantSwitches)
			assert.Equal(t, nlDeps.addDNSCaptureAddress, 0)
			assert.Equal(t, nlDeps.delDNSCaptureAddress, btoi(tt.wantRemove))
			// Switched to the addresses, the connections of their families that pass through
			// are expired after the DNAT is in place.
			toAddress := tt.toCaptureAddress && len(tt.wantSwitches) > 0
			assert.Equal(t, nlDeps.expirePassThrough, btoi(toAddress))
			if toAddress {
				assert.Equal(t, nlDeps.passThroughFamilies, tt.assigned)
				assert.Equal(t, nlDeps.restoresAtPassThrough, len(tt.wantSwitches))
			}
			if tt.wantRemove {
				// Removed once no rule uses them.
				assert.Equal(t, nlDeps.restoresAtDel, len(ext.restores))
			}
		})
	}
}

func TestKataDNSCaptureAddressErrors(t *testing.T) {
	failure := errors.New("netlink failure")
	installedCapture := savedKataDNS(kataDNSProxyCapture)
	cases := []struct {
		name   string
		ext    natStub
		nlDeps recordingNlDeps
		// run is CreateInpodRules, or the switch to the address or back from it.
		run          string
		wantRestores int
		wantRemove   int
	}{
		{name: "read", ext: natStub{failSave: true}, run: "create"},
		{name: "assign", nlDeps: recordingNlDeps{addDNSCaptureAddressErr: failure}, run: "create"},
		{name: "remove without DNS", nlDeps: recordingNlDeps{delDNSCaptureAddressErr: failure}, run: "create without DNS", wantRestores: 1, wantRemove: 1},
		{name: "look up", nlDeps: recordingNlDeps{hasDNSCaptureAddressErr: failure}, run: "to"},
		{name: "expire", nlDeps: recordingNlDeps{hasDNSCaptureAddress: true, expirePassThroughErr: failure}, run: "to", wantRestores: 1},
		{name: "read back", ext: natStub{failSave: true}, run: "back"},
		// The address is not removed while a rule may still use it.
		{name: "switch back", ext: natStub{nat: installedCapture, failRestoreAfter: -1}, run: "back", wantRestores: 1},
		{name: "remove", nlDeps: recordingNlDeps{delDNSCaptureAddressErr: failure}, run: "back", wantRemove: 1},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			eth0 := addDummyLink(t, "eth0")
			addAddr(t, eth0, "10.244.0.5/24")
			addDefaultRoute(t, eth0, "10.244.0.1")
			ext := tt.ext
			ext.DependenciesStub = &dep.DependenciesStub{}
			nlDeps := tt.nlDeps
			nlDeps.ext = &ext
			cfg := constructTestConfig()
			_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, &ext, &ext, &nlDeps)
			assert.NoError(t, err)
			switch tt.run {
			case "create":
				podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled, AssignKataDNSCaptureAddress: true}
				assert.Error(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
			case "create without DNS":
				podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSDisabled}
				assert.Error(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
			case "to":
				assert.Error(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, true))
			case "back":
				assert.Error(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, false))
			}
			assert.Equal(t, len(ext.restores), tt.wantRestores)
			assert.Equal(t, nlDeps.delDNSCaptureAddress, tt.wantRemove)
		})
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestKataDNSCaptureAddress(t *testing.T) {
	lo, err := netlink.LinkByName("lo")
	assert.NoError(t, err)
	for _, families := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		for range 2 {
			assert.NoError(t, AddKataDNSCaptureAddresses(families[0], families[1]))
		}
		ipv4, ipv6, err := HasKataDNSCaptureAddresses()
		assert.NoError(t, err)
		assert.Equal(t, [2]bool{ipv4, ipv6}, families)
		addrs, err := netlink.AddrList(lo, netlink.FAMILY_ALL)
		assert.NoError(t, err)
		for _, addr := range addrs {
			switch addr.IPNet.String() {
			case "169.254.7.53/32":
				assert.Equal(t, families[0], true)
			case "fd16:9254:7127:1337:ffff:ffff:ffff:53/128":
				assert.Equal(t, families[1], true)
				// Deprecated, so that it is never the source of other connections, without
				// duplicate address detection or prefix route.
				assert.Equal(t, addr.PreferedLft, 0)
				assert.Equal(t, addr.Flags&unix.IFA_F_DEPRECATED != 0, true)
				assert.Equal(t, addr.Flags&unix.IFA_F_NODAD != 0, true)
				assert.Equal(t, addr.Flags&unix.IFA_F_NOPREFIXROUTE != 0, true)
			}
		}

		for range 2 {
			assert.NoError(t, DelKataDNSCaptureAddresses())
		}
		ipv4, ipv6, err = HasKataDNSCaptureAddresses()
		assert.NoError(t, err)
		assert.Equal(t, ipv4 || ipv6, false)
	}
}

// TestKataDNSCaptureReply takes a Kata pod's DNS redirection through its life with the real
// rules: to 127.0.0.1 until ztunnel acknowledges the pod, to the DNS capture address then,
// unchanged when the rules are rebuilt, and back to 127.0.0.1 for a ztunnel that does not
// serve the address. Its DNS proxies reply with sendto, as ztunnel's does. A proxy bound to
// the DNS capture address replies from it, so conntrack reverses the DNAT and the guest gets
// the reply from the resolver it asked. A proxy bound to the unspecified address replies from
// another source, which conntrack does not translate back.
func TestKataDNSCaptureReply(t *testing.T) {
	setup(t)
	const resolver = "10.96.0.10:53"
	eth0 := addDummyLink(t, "eth0")
	addAddr(t, eth0, "10.244.0.5/24")
	addDefaultRoute(t, eth0, "10.244.0.1")
	guest := addGuest(t)

	cfg := constructTestConfig()
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	podOverrides := func(assign bool) config.PodLevelOverrides {
		return config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled, AssignKataDNSCaptureAddress: assign}
	}
	// Deleting the rules removes them all, and the DNS capture address.
	t.Cleanup(func() {
		has, _, err := HasKataDNSCaptureAddresses()
		assert.NoError(t, err)
		assert.Equal(t, has, false)
		if saved := iptablesSave(t, "iptables-save"); strings.Contains(saved, "ISTIO") {
			t.Errorf("rules left behind:\n%s", saved)
		}
	})
	t.Cleanup(func() { assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides(false))) })
	assertRedirectedTo := func(dnsProxy string) {
		t.Helper()
		saved := iptablesSave(t, "iptables-save")
		for _, protocol := range []string{"udp", "tcp"} {
			if !strings.Contains(saved, kataDNSRule(protocol, dnsProxy)) {
				t.Fatalf("%s DNS is not redirected to %s:\n%s", protocol, dnsProxy, saved)
			}
		}
	}

	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides(true)))
	assertRedirectedTo(kataDNSProxyLoopback)
	has, _, err := HasKataDNSCaptureAddresses()
	assert.NoError(t, err)
	assert.Equal(t, has, true)
	assert.NoError(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, true))
	assertRedirectedTo(kataDNSProxyCapture)
	// TCP DNS reaches ztunnel's DNS proxy, not its outbound port.
	stopOutbound := taggedTCPResponder(t, fmt.Sprintf("0.0.0.0:%d", config.ZtunnelOutboundPort), "outbound")
	stopDNS := taggedTCPResponder(t, kataDNSProxyCapture, "dns")
	assert.Equal(t, guestTCPQuery(t, guest, resolver), "dns")
	stopOutbound()
	stopDNS()

	for _, tt := range []struct {
		listen       string
		fromResolver bool
	}{
		{listen: kataDNSProxyCapture, fromResolver: true},
		{listen: "0.0.0.0:15053", fromResolver: false},
	} {
		t.Run(tt.listen, func(t *testing.T) {
			closeProxy := dnsProxy(t, tt.listen)
			defer closeProxy()
			from, err := guestQuery(t, guestSocket(t, guest), resolver)
			if tt.fromResolver {
				assert.NoError(t, err)
				assert.Equal(t, from, resolver)
			} else if err == nil && from == resolver {
				t.Fatal("a proxy on the unspecified address replied from the resolver: the test no longer reproduces the failure")
			}
			t.Logf("reply from %q, error %v", from, err)
		})
	}

	// Rebuilding the rules, as the node agent does when it starts, finds them as they should
	// be: with reconciliation off, a difference would fail to apply.
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides(false)))
	assertRedirectedTo(kataDNSProxyCapture)

	// Back to 127.0.0.1. The guest keeps using its UDP socket, whose connection was DNATed to
	// the DNS capture address, and gets its replies from the resolver it asked.
	socket := guestSocket(t, guest)
	closeCaptureProxy := dnsProxy(t, kataDNSProxyCapture)
	from, err := guestQuery(t, socket, resolver)
	assert.NoError(t, err)
	assert.Equal(t, from, resolver)
	closeLoopbackProxy := dnsProxy(t, kataDNSProxyLoopback)
	defer closeLoopbackProxy()
	assert.NoError(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, false))
	closeCaptureProxy()
	assertRedirectedTo(kataDNSProxyLoopback)
	has, _, err = HasKataDNSCaptureAddresses()
	assert.NoError(t, err)
	assert.Equal(t, has, false)
	from, err = guestQuery(t, socket, resolver)
	assert.NoError(t, err)
	assert.Equal(t, from, resolver)
}

// dnsProxy starts a DNS proxy on listen that answers each query with sendto, from a socket
// with ztunnel's mark, and returns a function that stops it.
func dnsProxy(t *testing.T, listen string) func() {
	t.Helper()
	listenConfig := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var markErr error
		if err := raw.Control(func(fd uintptr) {
			markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, config.InpodMark)
		}); err != nil {
			return err
		}
		return markErr
	}}
	proxy, err := listenConfig.ListenPacket(context.Background(), "udp4", listen)
	assert.NoError(t, err)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := proxy.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = proxy.WriteTo(buf[:n], from)
		}
	}()
	return func() { _ = proxy.Close() }
}

// addGuest adds a network namespace that stands in for a Kata guest at 192.0.2.10, behind
// tap0_kata, whose address is the guest's gateway as in Kata's l3forwarding model.
func addGuest(t *testing.T) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	podNs, err := netns.Get()
	assert.NoError(t, err)
	defer podNs.Close()
	guest, err := netns.New()
	assert.NoError(t, err)
	assert.NoError(t, netns.Set(podNs))
	t.Cleanup(func() { _ = guest.Close() })

	assert.NoError(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "tap0_kata"}, PeerName: "guest0"}))
	tap, err := netlink.LinkByName("tap0_kata")
	assert.NoError(t, err)
	t.Cleanup(func() { _ = netlink.LinkDel(tap) })
	guestLink, err := netlink.LinkByName("guest0")
	assert.NoError(t, err)
	assert.NoError(t, netlink.LinkSetNsFd(guestLink, int(guest)))
	addAddr(t, tap, "169.254.0.1/32")
	assert.NoError(t, netlink.LinkSetUp(tap))
	assert.NoError(t, netlink.RouteAdd(&netlink.Route{
		LinkIndex: tap.Attrs().Index,
		Dst:       &net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
	}))

	h, err := netlink.NewHandleAt(guest)
	assert.NoError(t, err)
	defer h.Close()
	guestLink, err = h.LinkByName("guest0")
	assert.NoError(t, err)
	addr, err := netlink.ParseAddr("192.0.2.10/32")
	assert.NoError(t, err)
	assert.NoError(t, h.AddrAdd(guestLink, addr))
	assert.NoError(t, h.LinkSetUp(guestLink))
	assert.NoError(t, h.RouteAdd(&netlink.Route{
		LinkIndex: guestLink.Attrs().Index,
		Dst:       &net.IPNet{IP: net.ParseIP("169.254.0.1"), Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
	}))
	assert.NoError(t, h.RouteAdd(&netlink.Route{
		LinkIndex: guestLink.Attrs().Index,
		Gw:        net.ParseIP("169.254.0.1"),
	}))
	return guest
}

// guestSocket opens a UDP socket in the guest.
func guestSocket(t *testing.T, guest netns.NsHandle) net.PacketConn {
	t.Helper()
	conn, err := func() (net.PacketConn, error) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		podNs, err := netns.Get()
		if err != nil {
			return nil, err
		}
		defer podNs.Close()
		if err := netns.Set(guest); err != nil {
			return nil, err
		}
		defer func() { assert.NoError(t, netns.Set(podNs)) }()
		return net.ListenPacket("udp4", "0.0.0.0:0")
	}()
	assert.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// guestQuery sends a query from a guest socket to resolver and returns the source of the reply.
func guestQuery(t *testing.T, conn net.PacketConn, resolver string) (string, error) {
	t.Helper()
	to, err := net.ResolveUDPAddr("udp", resolver)
	assert.NoError(t, err)
	_, err = conn.WriteTo([]byte("query"), to)
	assert.NoError(t, err)
	assert.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 512)
	_, from, err := conn.ReadFrom(buf)
	if err != nil {
		return "", err
	}
	return from.String(), nil
}

// TestKataDNSBypassSurvivesARestart takes a pod that bypasses DNS capture through a node agent
// restart, with the real rules and DNS capture enabled: the rules rebuilt before any ztunnel
// has said hello, and the pod sent again to a ztunnel whose DNS proxy is disabled, keep the
// bypass. With reconciliation off, a difference would fail to apply.
func TestKataDNSBypassSurvivesARestart(t *testing.T) {
	setup(t)
	eth0 := addDummyLink(t, "eth0")
	addAddr(t, eth0, "10.244.0.5/24")
	addDefaultRoute(t, eth0, "10.244.0.1")

	cfg := constructTestConfig()
	cfg.RedirectDNS = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true}))
		if saved := iptablesSave(t, "iptables-save"); strings.Contains(saved, "ISTIO") {
			t.Errorf("rules left behind:\n%s", saved)
		}
	})
	assertBypassed := func() {
		t.Helper()
		saved := iptablesSave(t, "iptables-save")
		for rule, want := range map[string]bool{
			":" + ChainKataDNS + " ": true,
			"-j " + ChainKataDNS:     true,
			"-A " + ChainKataDNS:     false,
			"--sport 53":             false,
			"--zone":                 false,
		} {
			if strings.Contains(saved, rule) != want {
				t.Fatalf("DNS capture is not bypassed (%q present: %v):\n%s", rule, !want, saved)
			}
		}
	}

	disabled := config.PodLevelOverrides{Kata: true, KataDNSProxyDisabled: true}
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, disabled))
	assertBypassed()
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true}))
	assertBypassed()
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, disabled))
	assertBypassed()
}

// kataIPv6DNSPod builds the netns of a pod with an IPv6 address, as Kata's IPv6 l3forwarding
// model leaves it, in the test netns: a guest behind tap0_kata, and two resolvers that echo
// DNS queries, one behind the default-route interface, eth0, and one behind eth1. It returns
// the guest's netns and the resolvers.
func kataIPv6DNSPod(t *testing.T) (guest netns.NsHandle, resolvers []string) {
	t.Helper()
	// The tests share the pod netns: connections one test leaves behind would be reused by
	// the next one, with their NAT mappings.
	assert.NoError(t, netlink.ConntrackTableFlush(netlink.ConntrackTable))
	t.Cleanup(func() { _ = netlink.ConntrackTableFlush(netlink.ConntrackTable) })
	podAddr, err := netlink.ParseAddr("2001:db8:1::5/128")
	assert.NoError(t, err)
	guest = newNetns(t)

	// The pod's address is on lo without its local route, and routes into the guest
	// through the tap, with the tap's address as preferred source.
	lo, err := netlink.LinkByName("lo")
	assert.NoError(t, err)
	podAddr.Flags = unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE
	assert.NoError(t, netlink.AddrAdd(lo, podAddr))
	t.Cleanup(func() { _ = netlink.AddrDel(lo, podAddr) })
	deleteLocalRoute(t, podAddr.IPNet)
	assert.NoError(t, writeSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1"))
	t.Cleanup(func() { _ = writeSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "0") })
	tap := addVeth(t, "tap0_kata", "g0", guest)
	addAddr(t, tap, "fe80::a9fe:1/128")
	assert.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: tap.Attrs().Index, Dst: podAddr.IPNet, Src: net.ParseIP("fe80::a9fe:1")}))
	inNetns(t, guest, func() {
		g0, err := netlink.LinkByName("g0")
		assert.NoError(t, err)
		addAddr(t, g0, "2001:db8:1::5/128")
		gateway := &net.IPNet{IP: net.ParseIP("fe80::a9fe:1"), Mask: net.CIDRMask(128, 128)}
		assert.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: g0.Attrs().Index, Dst: gateway, Scope: netlink.SCOPE_LINK}))
		addDefaultRoute(t, g0, "fe80::a9fe:1")
	})

	for i, upstream := range []struct{ link, peer, local, gateway, resolver string }{
		{link: "eth0", peer: "up0", local: "fe80::5", gateway: "fe80::1", resolver: "2001:db8:53::53"},
		{link: "eth1", peer: "up1", local: "fe80::6", gateway: "fe80::2", resolver: "2001:db8:54::54"},
	} {
		ns := newNetns(t)
		link := addVeth(t, upstream.link, upstream.peer, ns)
		addAddr(t, link, upstream.local+"/64")
		if i == 0 {
			addDefaultRoute(t, link, upstream.gateway)
		} else {
			resolver := &net.IPNet{IP: net.ParseIP(upstream.resolver), Mask: net.CIDRMask(128, 128)}
			assert.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: resolver, Gw: net.ParseIP(upstream.gateway)}))
		}
		resolver := net.JoinHostPort(upstream.resolver, "53")
		inNetns(t, ns, func() {
			peer, err := netlink.LinkByName(upstream.peer)
			assert.NoError(t, err)
			addAddr(t, peer, upstream.gateway+"/64")
			addAddr(t, peer, upstream.resolver+"/128")
			assert.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: peer.Attrs().Index, Dst: podAddr.IPNet, Gw: net.ParseIP(upstream.local)}))
			echo, err := net.ListenPacket("udp6", resolver)
			assert.NoError(t, err)
			t.Cleanup(func() { _ = echo.Close() })
			go func() {
				buf := make([]byte, 512)
				for {
					n, from, err := echo.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = echo.WriteTo(buf[:n], from)
				}
			}()
		})
		resolvers = append(resolvers, resolver)
	}
	return guest, resolvers
}

// ztunnelDNSSocket opens a UDP socket on port of the test netns with ztunnel's mark, as
// ztunnel's DNS proxy uses to forward the queries it captured.
func ztunnelDNSSocket(t *testing.T, port int) net.PacketConn {
	t.Helper()
	listenConfig := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var markErr error
		if err := raw.Control(func(fd uintptr) {
			markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, config.InpodMark)
		}); err != nil {
			return err
		}
		return markErr
	}}
	conn, err := listenConfig.ListenPacket(context.Background(), "udp6", fmt.Sprintf("[::]:%d", port))
	assert.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// guestDNSSocket opens a UDP socket on port of the guest.
func guestDNSSocket(t *testing.T, guest netns.NsHandle, port int) net.PacketConn {
	t.Helper()
	var conn net.PacketConn
	inNetns(t, guest, func() {
		var err error
		conn, err = net.ListenPacket("udp6", fmt.Sprintf("[::]:%d", port))
		assert.NoError(t, err)
	})
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// assertDNSReply sends query from conn to resolver, and checks that conn gets its own reply.
func assertDNSReply(t *testing.T, conn net.PacketConn, resolver, query string) {
	t.Helper()
	to, err := net.ResolveUDPAddr("udp6", resolver)
	assert.NoError(t, err)
	_, err = conn.WriteTo([]byte(query), to)
	assert.NoError(t, err)
	assert.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 512)
	n, from, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("%s: no reply from %s: %v", query, resolver, err)
	}
	assert.Equal(t, from.String(), resolver)
	assert.Equal(t, string(buf[:n]), query)
}

// TestKataIPv6DNSReplies checks the DNS queries that pass through a pod with an IPv6 address,
// with the real rules and DNS capture: the replies to ztunnel's own queries reach ztunnel,
// although Kata routes the pod's address into the guest, and the replies to the guest's
// queries reach the guest, from resolvers behind any interface, also when ztunnel and the guest
// query a resolver from the same source port.
func TestKataIPv6DNSReplies(t *testing.T) {
	setup(t)
	guest, resolvers := kataIPv6DNSPod(t)
	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled}
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
	t.Cleanup(func() { assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides)) })

	for _, resolver := range resolvers {
		assertDNSReply(t, ztunnelDNSSocket(t, 0), resolver, "ztunnel")
		assertDNSReply(t, guestDNSSocket(t, guest, 0), resolver, "guest")
	}
	// One source port in the guest's range, one in ztunnel's.
	for _, port := range []int{20000, 40000} {
		ztunnel, guestConn := ztunnelDNSSocket(t, port), guestDNSSocket(t, guest, port)
		assertDNSReply(t, ztunnel, resolvers[0], fmt.Sprintf("ztunnel from %d", port))
		assertDNSReply(t, guestConn, resolvers[0], fmt.Sprintf("guest from %d", port))
		assertDNSReply(t, ztunnel, resolvers[0], fmt.Sprintf("ztunnel again from %d", port))
	}
}

// TestKataIPv6DNSTransition takes a running pod with an IPv6 address from rules without DNS
// capture to rules with it, as the node agent reconciles them when it is upgraded: the guest
// keeps using its UDP socket, whose connection predates the split of the DNS source ports,
// while ztunnel queries the same resolver from the same port.
func TestKataIPv6DNSTransition(t *testing.T) {
	setup(t)
	guest, resolvers := kataIPv6DNSPod(t)
	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	cfg.Reconcile = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true}))
	})

	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSDisabled}))
	guestConn := guestDNSSocket(t, guest, 40000)
	assertDNSReply(t, guestConn, resolvers[0], "guest before")

	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled}))
	assertDNSReply(t, ztunnelDNSSocket(t, 40000), resolvers[0], "ztunnel")
	assertDNSReply(t, guestConn, resolvers[0], "guest after")
}

// newNetns returns a new network namespace, deleted when the test ends.
func newNetns(t *testing.T) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := netns.Get()
	assert.NoError(t, err)
	defer current.Close()
	ns, err := netns.New()
	assert.NoError(t, err)
	assert.NoError(t, netns.Set(current))
	t.Cleanup(func() { _ = ns.Close() })
	inNetns(t, ns, func() {
		lo, err := netlink.LinkByName("lo")
		assert.NoError(t, err)
		assert.NoError(t, netlink.LinkSetUp(lo))
	})
	return ns
}

// inNetns runs f in ns.
func inNetns(t *testing.T, ns netns.NsHandle, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := netns.Get()
	assert.NoError(t, err)
	defer current.Close()
	assert.NoError(t, netns.Set(ns))
	defer func() { assert.NoError(t, netns.Set(current)) }()
	f()
}

// addVeth adds an up veth pair: name in the test netns, and peer, up, in ns.
func addVeth(t *testing.T, name, peer string, ns netns.NsHandle) netlink.Link {
	t.Helper()
	assert.NoError(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: peer}))
	link, err := netlink.LinkByName(name)
	assert.NoError(t, err)
	t.Cleanup(func() { _ = netlink.LinkDel(link) })
	peerLink, err := netlink.LinkByName(peer)
	assert.NoError(t, err)
	assert.NoError(t, netlink.LinkSetNsFd(peerLink, int(ns)))
	inNetns(t, ns, func() {
		peerLink, err := netlink.LinkByName(peer)
		assert.NoError(t, err)
		assert.NoError(t, netlink.LinkSetUp(peerLink))
	})
	assert.NoError(t, netlink.LinkSetUp(link))
	return link
}

// TestKataDNSCaptureFromPassThrough switches the IPv4 DNS queries of a pod with IPv6 addresses
// from passing through to the DNS capture address, with the real rules, while the guest keeps
// using its UDP socket: once ztunnel has acknowledged the pod, the guest's queries reach
// ztunnel's DNS proxy rather than the resolver, as the connection that passed through expires.
func TestKataDNSCaptureFromPassThrough(t *testing.T) {
	setup(t)
	assert.NoError(t, netlink.ConntrackTableFlush(netlink.ConntrackTable))
	t.Cleanup(func() { _ = netlink.ConntrackTableFlush(netlink.ConntrackTable) })
	const resolver = "10.96.0.10:53"
	upstream := newNetns(t)
	eth0 := addVeth(t, "eth0", "up0", upstream)
	addAddr(t, eth0, "10.244.0.5/24")
	addDefaultRoute(t, eth0, "10.244.0.1")
	addDefaultRoute(t, eth0, "fe80::1")
	lo, err := netlink.LinkByName("lo")
	assert.NoError(t, err)
	addAddr(t, lo, "2001:db8:1::5/128")
	assert.NoError(t, writeSysctl("/proc/sys/net/ipv4/ip_forward", "1"))
	t.Cleanup(func() { _ = writeSysctl("/proc/sys/net/ipv4/ip_forward", "0") })
	guest := addGuest(t)
	inNetns(t, upstream, func() {
		up0, err := netlink.LinkByName("up0")
		assert.NoError(t, err)
		addAddr(t, up0, "10.244.0.1/24")
		lo, err := netlink.LinkByName("lo")
		assert.NoError(t, err)
		addAddr(t, lo, "10.96.0.10/32")
		guestAddr := &net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(32, 32)}
		assert.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: up0.Attrs().Index, Dst: guestAddr, Gw: net.ParseIP("10.244.0.5")}))
		taggedDNSResponder(t, resolver, "resolver", false)
	})

	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled, AssignKataDNSCaptureAddress: true}
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
	t.Cleanup(func() { assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides)) })
	taggedDNSResponder(t, kataDNSProxyCapture, "ztunnel", true)

	socket := guestSocket(t, guest)
	assert.Equal(t, taggedDNSQuery(t, socket, resolver, "before"), "before from resolver")
	assert.NoError(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, true))
	assert.Equal(t, taggedDNSQuery(t, socket, resolver, "after"), "after from ztunnel")
}

// taggedDNSResponder answers each query on listen, in the current netns, with the query and
// tag, from a socket with ztunnel's mark if ztunnel is true, and returns a function that stops it.
func taggedDNSResponder(t *testing.T, listen, tag string, ztunnel bool) func() {
	t.Helper()
	var listenConfig net.ListenConfig
	if ztunnel {
		listenConfig.Control = func(_, _ string, raw syscall.RawConn) error {
			var markErr error
			if err := raw.Control(func(fd uintptr) {
				markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, config.InpodMark)
			}); err != nil {
				return err
			}
			return markErr
		}
	}
	conn, err := listenConfig.ListenPacket(context.Background(), "udp", listen)
	assert.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo([]byte(string(buf[:n])+" from "+tag), from)
		}
	}()
	return func() { _ = conn.Close() }
}

// taggedDNSQuery sends query from conn to resolver, and returns the reply, which comes from
// resolver.
func taggedDNSQuery(t *testing.T, conn net.PacketConn, resolver, query string) string {
	t.Helper()
	to, err := net.ResolveUDPAddr("udp", resolver)
	assert.NoError(t, err)
	_, err = conn.WriteTo([]byte(query), to)
	assert.NoError(t, err)
	assert.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 512)
	n, from, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("%s: no reply from %s: %v", query, resolver, err)
	}
	assert.Equal(t, from.String(), resolver)
	return string(buf[:n])
}

// taggedTCPResponder writes tag to each TCP connection it accepts on listen, in the current
// netns, and returns a function that stops it.
func taggedTCPResponder(t *testing.T, listen, tag string) func() {
	t.Helper()
	listener, err := net.Listen("tcp", listen)
	assert.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte(tag))
			_ = conn.Close()
		}
	}()
	return func() { _ = listener.Close() }
}

// guestTCPQuery connects from the guest to resolver over TCP, and returns what the listener
// that accepted the connection wrote.
func guestTCPQuery(t *testing.T, guest netns.NsHandle, resolver string) string {
	t.Helper()
	var conn net.Conn
	inNetns(t, guest, func() {
		var err error
		conn, err = net.DialTimeout("tcp", resolver, 2*time.Second)
		assert.NoError(t, err)
	})
	defer conn.Close()
	assert.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	reply, err := io.ReadAll(conn)
	assert.NoError(t, err)
	return string(reply)
}

// TestKataIPv6DNSCapture takes the IPv6 DNS of a pod with an IPv6 address through its life with
// the real rules, while the guest keeps using its UDP socket: its queries pass through until
// ztunnel acknowledges the pod, reach ztunnel's DNS proxy on the IPv6 DNS capture address then,
// and pass through again for a ztunnel that does not serve it. ztunnel's DNS proxy replies
// with sendto from the address, so conntrack reverses the DNAT and the guest gets the replies
// from the resolver it asked. A proxy on the unspecified address replies from another source.
func TestKataIPv6DNSCapture(t *testing.T) {
	setup(t)
	guest, resolvers := kataIPv6DNSPod(t)
	resolver := resolvers[0]
	cfg := constructTestConfig()
	cfg.EnableIPv6 = true
	deps := &dep.RealDependencies{}
	_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, deps, deps, RealNlDeps())
	assert.NoError(t, err)
	podOverrides := config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled, AssignKataDNSCaptureAddress: true}
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, podOverrides))
	t.Cleanup(func() { assert.NoError(t, iptConfigurator.DeleteInpodRules(scopes.CNIAgent, podOverrides)) })

	// The pod has no IPv4, and its IPv6 DNS capture address is never the source of its other
	// connections, to a ULA destination such as a cluster's service addresses included.
	ipv4, ipv6, err := HasKataDNSCaptureAddresses()
	assert.NoError(t, err)
	assert.Equal(t, [2]bool{ipv4, ipv6}, [2]bool{false, true})
	routes, err := netlink.RouteGet(net.ParseIP("fd00:10::a"))
	assert.NoError(t, err)
	assert.Equal(t, routes[0].Src.String(), "2001:db8:1::5")

	// TCP DNS reaches ztunnel's outbound port until the switch, and its DNS proxy after it.
	taggedTCPResponder(t, fmt.Sprintf("[::]:%d", config.ZtunnelOutboundPort), "outbound")
	taggedTCPResponder(t, kataDNSProxyCaptureV6, "dns")
	assert.Equal(t, guestTCPQuery(t, guest, resolver), "outbound")

	socket := guestDNSSocket(t, guest, 0)
	assert.Equal(t, taggedDNSQuery(t, socket, resolver, "before"), "before")
	stopZtunnel := taggedDNSResponder(t, kataDNSProxyCaptureV6, "ztunnel", true)
	assert.NoError(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, true))
	assert.Equal(t, taggedDNSQuery(t, socket, resolver, "after"), "after from ztunnel")
	assert.Equal(t, guestTCPQuery(t, guest, resolver), "dns")
	// Rebuilding the rules, as the node agent does when it starts, finds them as they should
	// be: with reconciliation off, a difference would fail to apply.
	assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, config.PodLevelOverrides{Kata: true, DNSProxy: config.PodDNSEnabled}))
	assert.Equal(t, taggedDNSQuery(t, socket, resolver, "rebuilt"), "rebuilt from ztunnel")

	// A proxy on the unspecified address does not reply from the DNS capture address.
	stopZtunnel()
	stopWildcard := taggedDNSResponder(t, "[::]:15053", "ztunnel", true)
	wildcard := guestDNSSocket(t, guest, 0)
	to, err := net.ResolveUDPAddr("udp6", resolver)
	assert.NoError(t, err)
	_, err = wildcard.WriteTo([]byte("wildcard"), to)
	assert.NoError(t, err)
	assert.NoError(t, wildcard.SetReadDeadline(time.Now().Add(2*time.Second)))
	if _, from, err := wildcard.ReadFrom(make([]byte, 512)); err == nil && from.String() == resolver {
		t.Fatal("a proxy on the unspecified address replied from the resolver: the test no longer reproduces the failure")
	}
	stopWildcard()

	assert.NoError(t, iptConfigurator.SwitchKataDNS(scopes.CNIAgent, false))
	assert.Equal(t, taggedDNSQuery(t, socket, resolver, "back"), "back")
	ipv4, ipv6, err = HasKataDNSCaptureAddresses()
	assert.NoError(t, err)
	assert.Equal(t, ipv4 || ipv6, false)
}
