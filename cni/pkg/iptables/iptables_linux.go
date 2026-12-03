// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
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
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	cniconfig "istio.io/istio/cni/pkg/config"
	"istio.io/istio/pkg/ptr"
	"istio.io/istio/tools/common/config"
)

func AddInpodMarkIPRule(cfg *cniconfig.AmbientConfig) error {
	err := forEachInpodMarkIPRule(cfg, netlink.RuleAdd)
	if errors.Is(err, unix.EEXIST) {
		log.Debugf("Ignoring exists error adding inpod mark ip rule: %v", err)
		return nil
	}
	return err
}

func DelInpodMarkIPRule(cfg *cniconfig.AmbientConfig) error {
	return forEachInpodMarkIPRule(cfg, netlink.RuleDel)
}

func forEachInpodMarkIPRule(cfg *cniconfig.AmbientConfig, f func(*netlink.Rule) error) error {
	var rules []*netlink.Rule
	families := []int{unix.AF_INET}
	if cfg.EnableIPv6 {
		families = append(families, unix.AF_INET6)
	}
	for _, family := range families {
		// Equiv:
		// ip rule add fwmark 0x111/0xfff pref 32764 lookup 100
		//
		// Adds in-pod rules for marking packets with the istio-specific TPROXY mark.
		// A very similar mechanism is used for sidecar TPROXY.
		//
		// TODO largely identical/copied from tools/istio-iptables/pkg/capture/run_linux.go
		inpodMarkRule := netlink.NewRule()
		inpodMarkRule.Family = family
		inpodMarkRule.Table = cniconfig.RouteTableInbound
		inpodMarkRule.Mark = cniconfig.InpodTProxyMark
		inpodMarkRule.Mask = ptr.Of(uint32(cniconfig.InpodTProxyMask))
		inpodMarkRule.Priority = 32764
		rules = append(rules, inpodMarkRule)
	}

	for _, rule := range rules {
		log.Debugf("processing netlink rule: %+v", rule)
		if err := f(rule); err != nil {
			return fmt.Errorf("failed to configure netlink rule: %w", err)
		}
	}

	return nil
}

// AddKataHairpinIPRule adds the IPv6 rule
//
//	ip -6 rule add oif lo pref 32763 lookup 100
//
// for a Kata pod. ztunnel's connections to the pod's own HBONE port take the
// Kata tap's link-local address as their source, because Kata routes the pod's
// address into the guest with that preferred source. They are delivered locally
// through lo by the inpod mark rule, and for a link-local peer the kernel looks
// up the routes of the replies on the interface the connection arrived on: lo.
// This rule gives those lookups the local route of table 100.
func AddKataHairpinIPRule() error {
	err := netlink.RuleAdd(kataHairpinIPRule())
	if errors.Is(err, unix.EEXIST) {
		log.Debugf("Ignoring exists error adding kata hairpin ip rule: %v", err)
		return nil
	}
	return err
}

// DelKataHairpinIPRule deletes the rule added by AddKataHairpinIPRule. It is called
// for every Kata pod, IPv4-only ones included, so an absent rule is not an error.
func DelKataHairpinIPRule() error {
	return ignoreAbsentRule(netlink.RuleDel(kataHairpinIPRule()))
}

// ignoreAbsentRule ignores the errors that mean a rule cannot exist: ENOENT, no
// such rule, and EAFNOSUPPORT, no policy routing for the rule's address family in
// the kernel.
func ignoreAbsentRule(err error) error {
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EAFNOSUPPORT) {
		return nil
	}
	return err
}

func kataHairpinIPRule() *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET6
	rule.OifName = "lo"
	rule.Table = cniconfig.RouteTableInbound
	rule.Priority = 32763
	return rule
}

// AddKataDNSCaptureAddresses assigns the DNS capture addresses of the given families to lo,
// for ztunnel's DNS proxy to listen on. DNS queries from the guest are DNATed to them, and
// ztunnel's replies leave from them, which lets conntrack reverse the DNAT.
func AddKataDNSCaptureAddresses(ipv4, ipv6 bool) error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	for _, capture := range []struct {
		assign bool
		ip     netip.Addr
	}{{ipv4, cniconfig.DNSCaptureIPv4}, {ipv6, cniconfig.DNSCaptureIPv6}} {
		if !capture.assign {
			continue
		}
		if err := netlink.AddrAdd(lo, kataDNSCaptureAddress(capture.ip)); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	return nil
}

// DelKataDNSCaptureAddresses removes the addresses assigned by AddKataDNSCaptureAddresses. It
// is called for every Kata pod, so absent addresses are not an error. The connections DNATed
// to an address are expired first: their packets would otherwise keep going to it, as a guest
// keeps using the same UDP socket for its DNS queries.
func DelKataDNSCaptureAddresses() error {
	ipv4, ipv6, err := HasKataDNSCaptureAddresses()
	if err != nil || !ipv4 && !ipv6 {
		return err
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	for _, capture := range []struct {
		assigned bool
		ip       netip.Addr
		family   netlink.InetFamily
	}{{ipv4, cniconfig.DNSCaptureIPv4, unix.AF_INET}, {ipv6, cniconfig.DNSCaptureIPv6, unix.AF_INET6}} {
		if !capture.assigned {
			continue
		}
		filter := &netlink.ConntrackFilter{}
		if err := filter.AddIP(netlink.ConntrackReplySrcIP, capture.ip.AsSlice()); err != nil {
			return err
		}
		// Removing the address goes ahead without it: the connections expire on their own.
		if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, capture.family, filter); err != nil {
			log.Warnf("failed to expire the connections to the DNS capture address %v: %v", capture.ip, err)
		}
		if err := netlink.AddrDel(lo, kataDNSCaptureAddress(capture.ip)); err != nil {
			return err
		}
	}
	return nil
}

// ExpireKataGuestDNSConnections expires the guest's UDP DNS connections, those of conntrack
// zone 0, so that its next queries get new source ports, from the guest's range, when the
// rules split the source ports of the DNS queries that leave a Kata pod.
func ExpireKataGuestDNSConnections() error {
	filter := &netlink.ConntrackFilter{}
	if err := filter.AddProtocol(unix.IPPROTO_UDP); err != nil {
		return err
	}
	if err := filter.AddPort(netlink.ConntrackOrigDstPort, 53); err != nil {
		return err
	}
	if err := filter.AddZone(0); err != nil {
		return err
	}
	for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, family, filter); err != nil {
			return err
		}
	}
	return nil
}

// kataPassThroughDNS matches the guest's UDP DNS connections, those of conntrack zone 0, that
// pass through to the resolvers they were sent to: their queries are not DNATed.
type kataPassThroughDNS struct{}

func (kataPassThroughDNS) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	return flow.Zone == 0 && flow.Forward.Protocol == unix.IPPROTO_UDP && flow.Forward.DstPort == 53 &&
		flow.Reverse.SrcIP.Equal(flow.Forward.DstIP)
}

// ExpireKataPassThroughDNSConnections expires the guest's UDP DNS connections of the given
// families that pass through to the resolvers, once its DNS queries are DNATed to the DNS
// capture addresses, so that its next queries are DNATed too.
func ExpireKataPassThroughDNSConnections(ipv4, ipv6 bool) error {
	for _, family := range []struct {
		expire bool
		family netlink.InetFamily
	}{{ipv4, unix.AF_INET}, {ipv6, unix.AF_INET6}} {
		if !family.expire {
			continue
		}
		if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, family.family, kataPassThroughDNS{}); err != nil {
			return err
		}
	}
	return nil
}

// HasKataDNSCaptureAddresses reports whether lo has the IPv4 and the IPv6 DNS capture addresses.
func HasKataDNSCaptureAddresses() (ipv4, ipv6 bool, err error) {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return false, false, err
	}
	addrs, err := netlink.AddrList(lo, netlink.FAMILY_ALL)
	if err != nil {
		return false, false, err
	}
	for _, addr := range addrs {
		ip, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}
		ipv4 = ipv4 || ip.Unmap() == cniconfig.DNSCaptureIPv4
		ipv6 = ipv6 || ip == cniconfig.DNSCaptureIPv6
	}
	return ipv4, ipv6, nil
}

// kataDNSCaptureAddress is the DNS capture address ip, as it is assigned to lo. The IPv6
// address is deprecated, so that it is never the source address of other connections while
// the pod has an IPv6 address of its own, and it has no prefix route.
func kataDNSCaptureAddress(ip netip.Addr) *netlink.Addr {
	if ip.Is4() {
		return &netlink.Addr{IPNet: &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)}}
	}
	return &netlink.Addr{
		IPNet:       &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(128, 128)},
		Flags:       unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE,
		PreferedLft: 0,
		ValidLft:    int(^uint32(0)), // forever
	}
}

func AddLoopbackRoutes(cfg *cniconfig.AmbientConfig) error {
	return forEachLoopbackRoute(cfg, "add", netlink.RouteReplace)
}

func DelLoopbackRoutes(cfg *cniconfig.AmbientConfig) error {
	return forEachLoopbackRoute(cfg, "remove", netlink.RouteDel)
}

const ipv6DisabledLo = "/proc/sys/net/ipv6/conf/lo/disable_ipv6"

func ReadSysctl(key string) (string, error) {
	data, err := os.ReadFile(key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// writeSysctl writes a single value into a /proc/sys entry. Used to flip
// route_localnet for kata-mode DNS interception.
func writeSysctl(key, value string) error {
	return os.WriteFile(key, []byte(value), 0o644)
}

func forEachLoopbackRoute(cfg *cniconfig.AmbientConfig, operation string, f func(*netlink.Route) error) error {
	loopbackLink, err := config.LinkByNameWithRetries("lo")
	if err != nil {
		return fmt.Errorf("failed to find 'lo' link: %v", err)
	}

	// Set up netlink routes for localhost
	cidrs := []string{"0.0.0.0/0"}
	if cfg.EnableIPv6 {
		// IPv6 may be enabled, but only partially
		v, err := ReadSysctl(ipv6DisabledLo)
		if v != "1" {
			// If we got an error, we will proceed. Maybe it will work anyways
			if err != nil {
				log.Warnf("attempted to read %q got error: %v; attempting to continue", ipv6DisabledLo, err)
			}
			cidrs = append(cidrs, "0::0/0")
		} else {
			log.Debugf("IPv6 is enabled, but the loopback interface has IPv6 disabled; skipping")
		}
	}
	for _, fullCIDR := range cidrs {
		_, localhostDst, err := net.ParseCIDR(fullCIDR)
		if err != nil {
			return fmt.Errorf("parse CIDR: %v", err)
		}

		netlinkRoutes := []*netlink.Route{
			// In routing table ${INBOUND_TPROXY_ROUTE_TABLE}, create a single default rule to route all traffic to
			// the loopback interface.
			// Equiv: "ip route add local 0.0.0.0/0 dev lo table 100"
			{
				Dst:       localhostDst,
				Scope:     netlink.SCOPE_HOST,
				Type:      unix.RTN_LOCAL,
				Table:     cniconfig.RouteTableInbound,
				LinkIndex: loopbackLink.Attrs().Index,
			},
		}

		for _, route := range netlinkRoutes {
			log.Debugf("processing netlink route: %+v", route)
			if err := f(route); err != nil {
				return fmt.Errorf("failed to %v route (%+v): %v", operation, route, err)
			}
		}
	}
	return nil
}
