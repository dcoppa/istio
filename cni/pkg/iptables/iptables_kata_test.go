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
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	// Create a new network namespace. This will have the 'lo' interface ready but nothing else.
	_ "github.com/howardjohn/unshare-go/netns"
	_ "github.com/howardjohn/unshare-go/userns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"istio.io/istio/cni/pkg/config"
	"istio.io/istio/cni/pkg/scopes"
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
		t.Run(tt.name, func(t *testing.T) {
			eth0 := addDummyLink(t, "eth0")
			addr, err := netlink.ParseAddr("10.244.0.5/24")
			assert.NoError(t, err)
			assert.NoError(t, netlink.AddrAdd(eth0, addr))
			assert.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: net.ParseIP("10.244.0.1")}))

			cfg := constructTestConfig()
			ext := &dep.DependenciesStub{}
			_, iptConfigurator, err := NewIptablesConfigurator(cfg, cfg, ext, ext, EmptyNlDeps())
			assert.NoError(t, err)
			assert.NoError(t, iptConfigurator.CreateInpodRules(scopes.CNIAgent, tt.podOverrides))
			compareToGolden(t, false, tt.name, ext.ExecutedAll)
		})
	}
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
