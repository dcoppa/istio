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

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"istio.io/istio/cni/pkg/config"
	istiolog "istio.io/istio/pkg/log"
	"istio.io/istio/pkg/slices"
	"istio.io/istio/pkg/util/sets"
	"istio.io/istio/tools/istio-iptables/pkg/builder"
)

type kataInpodConfig struct {
	taps []string

	ipv4           bool
	podGatewayV4   netip.Addr
	podInterfaceV4 string
	podIPv4        []netip.Addr

	ipv6           bool
	podInterfaceV6 string
	podIPv6        []netip.Addr
}

// createInpodRulesKata is the kata-mode counterpart to
// (*IptablesConfigurator).CreateInpodRules. It runs inside the pod netns.
func (cfg *IptablesConfigurator) createInpodRulesKata(log *istiolog.Scope, podOverrides config.PodLevelOverrides) error {
	if len(podOverrides.VirtualInterfaces) > 0 {
		return fmt.Errorf("kata mode does not support virtual interfaces: %v", podOverrides.VirtualInterfaces)
	}

	podIPv4, podIPv6 := discoverPodIPs()
	defaultV4 := discoverDefaultRoute(unix.AF_INET)
	// The IPv4 rules are written for a pod with IPv4 addresses or an IPv4 default
	// route, and for a pod without addresses. An IPv4 default route alone carries
	// IPv4 egress, like the AWS VPC CNI's v4if0 in IPv6 mode.
	kataCfg := kataInpodConfig{
		taps:    discoverKataTaps(),
		ipv4:    len(podIPv4) > 0 || defaultV4.gateway.IsValid() || len(podIPv6) == 0,
		podIPv4: podIPv4,
		ipv6:    len(podIPv6) > 0,
		podIPv6: podIPv6,
	}

	if kataCfg.ipv4 {
		// Capture the CNI-provided default gateway to SNAT kubelet probe traffic so replies
		// from the guest return through the pod network namespace.
		if !defaultV4.gateway.IsValid() || defaultV4.gateway.IsUnspecified() {
			return fmt.Errorf("kata mode requires a default gateway for probe SNAT")
		}
		if defaultV4.iface == "" {
			return fmt.Errorf("kata mode requires an interface for the default route")
		}
		kataCfg.podGatewayV4 = defaultV4.gateway
		kataCfg.podInterfaceV4 = defaultV4.iface
	}
	if kataCfg.ipv6 {
		if !cfg.cfg.EnableIPv6 {
			return fmt.Errorf("kata mode requires IPv6 to be enabled for IPv6 pod addresses: %v", podIPv6)
		}
		defaultV6 := discoverDefaultRoute(unix.AF_INET6)
		if defaultV6.iface == "" {
			return fmt.Errorf("kata mode requires an IPv6 default route with an interface")
		}
		kataCfg.podInterfaceV6 = defaultV6.iface
	}

	var redirectDNS bool
	switch podOverrides.DNSProxy {
	case config.PodDNSUnset:
		redirectDNS = cfg.cfg.RedirectDNS
	case config.PodDNSEnabled:
		redirectDNS = true
	case config.PodDNSDisabled:
		redirectDNS = false
	}
	// DNS capture is disabled for pods with IPv6 addresses, dual-stack ones included:
	// ztunnel may forward a captured IPv4 query to an IPv6 resolver, and the reply to
	// the pod's IPv6 address is routed into the guest, because Kata removed that
	// address's local route and no IPv6 rule marks the reply for ztunnel.
	if redirectDNS && kataCfg.ipv6 {
		log.Warnf("kata mode: DNS capture is not supported for pods with IPv6 addresses, it is disabled for this pod")
		redirectDNS = false
	}

	kataConfigurator := *cfg
	kataConfig := *cfg.cfg
	kataConfig.EnableIPv6 = kataCfg.ipv6
	kataConfigurator.cfg = &kataConfig

	if kataCfg.ipv4 {
		// DNS interception requires DNATing VM-originated DNS queries to
		// 127.0.0.1:15053 (ztunnel's DNS proxy). The packet arrives on a
		// Kata tap with dst=kube-dns; route_localnet must be enabled for the
		// kernel to route loopback addresses on a non-loopback ingress iface.
		// The Kata runtime's port-forward NAT depends on it too: it DNATs
		// connections to 127.0.0.1 to the pod's IPv4 address, behind a tap.
		if err := writeSysctl("/proc/sys/net/ipv4/conf/all/route_localnet", "1"); err != nil {
			log.Warnf("kata mode: failed to enable route_localnet (DNS interception may fail): %v", err)
		}
	}

	b := kataConfigurator.appendInpodRulesKata(podOverrides, redirectDNS, kataCfg)

	if err := kataConfigurator.addLoopbackRoute(); err != nil {
		return err
	}
	if err := kataConfigurator.addInpodMarkIPRule(); err != nil {
		return err
	}
	if kataCfg.ipv6 {
		if err := kataConfigurator.nlDeps.AddKataHairpinIPRule(); err != nil {
			return err
		}
	}

	log.Debug("Adding iptables rules (kata mode)")
	if err := kataConfigurator.executeCommands(log, b); err != nil {
		log.Errorf("failed to apply iptables rules: %v", err)
		return err
	}
	return nil
}

// appendInpodRulesKata builds the complete in-pod iptables rule set for a
// kata pod. This is a from-scratch replacement for AppendInpodRules.
func (cfg *IptablesConfigurator) appendInpodRulesKata(
	podOverrides config.PodLevelOverrides,
	redirectDNS bool,
	kataCfg kataInpodConfig,
) *builder.IptablesRuleBuilder {
	b := builder.NewIptablesRuleBuilder(config.GetConfig(cfg.cfg))
	if kataCfg.ipv4 {
		cfg.appendInpodRulesKataV4(b, podOverrides, redirectDNS, kataCfg)
	}
	if kataCfg.ipv6 {
		cfg.appendInpodRulesKataV6(b, podOverrides, kataCfg)
	}
	return b
}

// appendInpodRulesKataV4 adds the IPv4 rules of a kata pod to b.
func (cfg *IptablesConfigurator) appendInpodRulesKataV4(
	b *builder.IptablesRuleBuilder,
	podOverrides config.PodLevelOverrides,
	redirectDNS bool,
	kataCfg kataInpodConfig,
) {
	// The policy-routing rule for this mark sends traffic to the local
	// route in table 100.
	inpodTproxyMark := fmt.Sprintf("0x%x", config.InpodTProxyMark) + "/" + fmt.Sprintf("0x%x", config.InpodTProxyMask)

	inpodMark := fmt.Sprintf("0x%x", config.InpodMark) + "/" + fmt.Sprintf("0x%x", config.InpodMask)

	// Top-level jumps into our custom chains.

	b.AppendRuleV4("PREROUTING", "mangle", "-j", ChainInpodPrerouting)
	b.AppendRuleV4("OUTPUT", "mangle", "-j", ChainInpodOutput)
	if redirectDNS {
		b.AppendRuleV4("PREROUTING", "raw", "-j", ChainInpodPrerouting)
		b.AppendRuleV4("OUTPUT", "raw", "-j", ChainInpodOutput)
	}
	b.AppendRuleV4("PREROUTING", "nat", "-j", ChainInpodPrerouting)

	// Kubelet HTTP/TCP probes arrive at eth0 with src HostProbeSNATAddress
	// (a fixed link-local address set by the host-side Istio CNI rules).
	// They must continue to the guest through a Kata tap, so exclude them
	// from the local-routing mark applied below.
	// The matching POSTROUTING SNAT further down rewrites the source to
	// the CNI-provided gateway so the guest can route the reply back.
	b.AppendRuleV4(
		ChainInpodPrerouting, "mangle",
		"-s", cfg.cfg.HostProbeSNATAddress.String(),
		"-p", "tcp",
		"-j", "ACCEPT",
	)
	// Mark TCP traffic entering on the default-route interface for local delivery to ztunnel.
	// The policy rule for 0x111 uses table 100, whose local default route
	// points to lo.
	b.AppendRuleV4(ChainInpodPrerouting, "mangle",
		"-i", kataCfg.podInterfaceV4,
		"-p", "tcp",
		"-j", "MARK",
		"--set-xmark", inpodTproxyMark,
	)

	// Replies for ztunnel-originated connections return from the guest on
	// a Kata tap. Match packets with a local socket so policy routing sends
	// them back to ztunnel rather than through normal forwarding.
	b.AppendRuleV4(ChainInpodPrerouting, "mangle",
		"-p", "tcp",
		"-m", "socket",
		"-j", "MARK",
		"--set-xmark", inpodTproxyMark,
	)

	if redirectDNS {
		// VM-originated TCP and UDP DNS: DNAT to 127.0.0.1:15053.
		// route_localnet=1 (set in createInpodRulesKata) is required.
		for _, tap := range kataCfg.taps {
			b.AppendRuleV4(ChainInpodPrerouting, "nat",
				"-i", tap,
				"-p", "udp",
				"-m", "udp",
				"--dport", "53",
				"-j", "DNAT",
				"--to-destination", fmt.Sprintf("127.0.0.1:%d", config.DNSCapturePort),
			)
			b.AppendRuleV4(ChainInpodPrerouting, "nat",
				"-i", tap,
				"-p", "tcp",
				"--dport", "53",
				"-j", "DNAT",
				"--to-destination", fmt.Sprintf("127.0.0.1:%d", config.DNSCapturePort),
			)
		}
		// Mark UDP replies from the upstream DNS server so policy routing
		// delivers them to ztunnel's DNS proxy socket rather than forwarding
		// them through a Kata tap to the guest.
		b.AppendRuleV4(ChainInpodPrerouting, "mangle",
			"-i", kataCfg.podInterfaceV4,
			"-p", "udp",
			"--sport", "53",
			"-j", "MARK",
			"--set-xmark", inpodTproxyMark,
		)
	}

	// Redirect VM-originated TCP traffic arriving on a Kata tap to ztunnel's
	// outbound port. Port 53 traffic is handled by the earlier DNS rules.
	for _, tap := range kataCfg.taps {
		b.AppendRuleV4(ChainInpodPrerouting, "nat",
			"-i", tap,
			"-p", "tcp",
			"-j", "REDIRECT",
			"--to-ports", fmt.Sprint(config.ZtunnelOutboundPort),
		)
	}

	// Rewrite the source of kubelet probes to the CNI-provided gateway as
	// they leave through a Kata tap. The guest already uses this address as
	// its default gateway, so probe replies return to the pod netns.
	if kataCfg.podGatewayV4.IsValid() {
		b.AppendRuleV4(
			"POSTROUTING", "nat",
			"-j", ChainHostPostrouting,
		)
		for _, tap := range kataCfg.taps {
			b.AppendRuleV4(
				ChainHostPostrouting, "nat",
				"-s", cfg.cfg.HostProbeSNATAddress.String(),
				"-o", tap,
				"-j", "SNAT",
				"--to-source", kataCfg.podGatewayV4.String(),
			)
		}
	}
	// ztunnel may connect to this pod's own HBONE listener through the pod
	// IP. Mark those connections for local delivery instead of routing them
	// through a Kata tap into the guest.
	for _, ip := range kataCfg.podIPv4 {
		b.AppendRuleV4(
			ChainInpodOutput, "mangle",
			"-d", ip.String()+"/32",
			"-p", "tcp",
			"--dport", fmt.Sprint(config.ZtunnelInboundPort),
			"-j", "MARK",
			"--set-xmark", inpodTproxyMark,
		)
	}

	if !podOverrides.IngressMode {
		// Kubelet-probe ACCEPT in nat PRERT (mirror of the mangle ACCEPT
		// above, needed so the nat REDIRECT below doesn't swallow probes).
		b.AppendRuleV4(
			ChainInpodPrerouting, "nat",
			"-s", cfg.cfg.HostProbeSNATAddress.String(),
			"-p", "tcp",
			"-m", "tcp",
			"-j", "ACCEPT",
		)
		// Wildcard REDIRECT to ztunnel plaintext port (15006). Skip 15008
		// which reaches ztunnel's HBONE listener via lo without REDIRECT.
		b.AppendRuleV4(
			ChainInpodPrerouting, "nat",
			"!", "-d", "127.0.0.1/32",
			"-p", "tcp",
			"!", "--dport", fmt.Sprint(config.ZtunnelInboundPort),
			"-m", "mark", "!",
			"--mark", inpodMark,
			"-j", "REDIRECT",
			"--to-ports", fmt.Sprint(config.ZtunnelInboundPlaintextPort),
		)
	}

	if redirectDNS {
		// DNS conntrack-zone separation for ztunnel's proxy-to-upstream
		// DNS forwarding. The normal OUTPUT redirect is not needed because
		// workload DNS originates in the guest and enters through a Kata tap;
		// ztunnel's own DNS traffic carries mark 0x539.
		// See https://github.com/istio/istio/issues/33469
		b.AppendRuleV4(
			ChainInpodOutput, "raw",
			"-p", "udp",
			"-m", "mark",
			"--mark", inpodMark,
			"-m", "udp",
			"--dport", "53",
			"-j", "CT",
			"--zone", "1",
		)
		b.AppendRuleV4(
			ChainInpodPrerouting, "raw",
			"-p", "udp",
			"-m", "mark", "!",
			"--mark", inpodMark,
			"-m", "udp",
			"--sport", "53",
			"-j", "CT",
			"--zone", "1",
		)
	}
}

// appendInpodRulesKataV6 adds the IPv6 rules of a kata pod to b. They mirror the
// IPv4 rules, with two differences:
//   - Kubelet probes are not SNATed: the guest's replies to the probe address
//     follow its default route back through the pod netns.
//   - DNS is not captured: a packet arriving on a Kata tap cannot be DNATed to
//     ztunnel's DNS proxy on ::1, because IPv6 has no route_localnet. The guest's
//     IPv6 DNS replies arrive on the pod interface like ztunnel's would, so they
//     cannot be marked for local delivery either.
func (cfg *IptablesConfigurator) appendInpodRulesKataV6(
	b *builder.IptablesRuleBuilder,
	podOverrides config.PodLevelOverrides,
	kataCfg kataInpodConfig,
) {
	inpodTproxyMark := fmt.Sprintf("0x%x", config.InpodTProxyMark) + "/" + fmt.Sprintf("0x%x", config.InpodTProxyMask)
	inpodMark := fmt.Sprintf("0x%x", config.InpodMark) + "/" + fmt.Sprintf("0x%x", config.InpodMask)
	probeSource := cfg.cfg.HostProbeV6SNATAddress.String()

	b.AppendRuleV6("PREROUTING", "mangle", "-j", ChainInpodPrerouting)
	b.AppendRuleV6("OUTPUT", "mangle", "-j", ChainInpodOutput)
	b.AppendRuleV6("PREROUTING", "nat", "-j", ChainInpodPrerouting)

	// Kubelet probes continue to the guest through a Kata tap.
	b.AppendRuleV6(ChainInpodPrerouting, "mangle",
		"-s", probeSource,
		"-p", "tcp",
		"-j", "ACCEPT",
	)
	// Mark TCP traffic entering on the default-route interface for local delivery to ztunnel.
	b.AppendRuleV6(ChainInpodPrerouting, "mangle",
		"-i", kataCfg.podInterfaceV6,
		"-p", "tcp",
		"-j", "MARK",
		"--set-xmark", inpodTproxyMark,
	)
	// Replies from the guest to ztunnel-originated connections go back to ztunnel.
	b.AppendRuleV6(ChainInpodPrerouting, "mangle",
		"-p", "tcp",
		"-m", "socket",
		"-j", "MARK",
		"--set-xmark", inpodTproxyMark,
	)
	// Redirect VM-originated TCP traffic to ztunnel's outbound port.
	for _, tap := range kataCfg.taps {
		b.AppendRuleV6(ChainInpodPrerouting, "nat",
			"-i", tap,
			"-p", "tcp",
			"-j", "REDIRECT",
			"--to-ports", fmt.Sprint(config.ZtunnelOutboundPort),
		)
	}
	// ztunnel's connections to this pod's own HBONE listener are delivered locally.
	for _, ip := range kataCfg.podIPv6 {
		b.AppendRuleV6(ChainInpodOutput, "mangle",
			"-d", ip.String()+"/128",
			"-p", "tcp",
			"--dport", fmt.Sprint(config.ZtunnelInboundPort),
			"-j", "MARK",
			"--set-xmark", inpodTproxyMark,
		)
	}
	if !podOverrides.IngressMode {
		b.AppendRuleV6(ChainInpodPrerouting, "nat",
			"-s", probeSource,
			"-p", "tcp",
			"-m", "tcp",
			"-j", "ACCEPT",
		)
		b.AppendRuleV6(ChainInpodPrerouting, "nat",
			"!", "-d", "::1/128",
			"-p", "tcp",
			"!", "--dport", fmt.Sprint(config.ZtunnelInboundPort),
			"-m", "mark", "!",
			"--mark", inpodMark,
			"-j", "REDIRECT",
			"--to-ports", fmt.Sprint(config.ZtunnelInboundPlaintextPort),
		)
	}
}

// defaultRoute is the default route of one address family: its gateway and the
// interface it leaves through.
type defaultRoute struct {
	gateway netip.Addr
	iface   string
}

// discoverDefaultRoute returns the default route of the given address family
// (unix.AF_INET or unix.AF_INET6) in the current netns. It is used for
// Kata-mode probe SNAT and host-facing traffic interception. A pod can have a
// different default route per family, on different interfaces: the AWS VPC CNI
// in IPv6 mode routes IPv4 through an egress-only interface, for example.
func discoverDefaultRoute(family int) defaultRoute {
	routes, err := netlink.RouteList(nil, family)
	if err != nil {
		log.Debugf("failed to list routes for family %d: %v", family, err)
		return defaultRoute{}
	}
	return selectDefaultRoute(routes, func(index int) (string, error) {
		link, err := netlink.LinkByIndex(index)
		if err != nil {
			return "", err
		}
		return link.Attrs().Name, nil
	})
}

// selectDefaultRoute returns the first default route with a gateway in routes.
// The interface is left empty when linkName cannot resolve it.
func selectDefaultRoute(routes []netlink.Route, linkName func(index int) (string, error)) defaultRoute {
	for _, r := range routes {
		// Default route: no Dst, or a zero-length prefix. An all-zero destination with a
		// longer prefix, such as ::/1, is not a default route.
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if r.Gw == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(r.Gw)
		if !ok {
			continue
		}
		route := defaultRoute{gateway: addr.Unmap()}
		name, err := linkName(r.LinkIndex)
		if err != nil {
			log.Debugf("failed to find default-route interface %d: %v", r.LinkIndex, err)
			return route
		}
		route.iface = name
		return route
	}
	return defaultRoute{}
}

// discoverKataTaps returns the names of the tap interfaces Kata creates for the pod
// in the current netns. Kata's runtime creates one tap per non-loopback interface
// that has an address, named tap0_kata, tap1_kata, and so on. The rules are
// written at CNI ADD, before the taps exist, so their names are derived from the
// CNI's interfaces. Taps that already exist are included too. Interfaces are
// never matched by prefix: a CNI interface whose name begins with "tap" is not a
// Kata tap.
//
// An interface added to the pod after this runs, by a later Multus delegate for
// example, gets a Kata tap that these rules do not cover: the guest's traffic
// through it is not captured as outbound traffic.
func discoverKataTaps() []string {
	links, err := netlink.LinkList()
	if err != nil {
		log.Warnf("failed to list links: %v", err)
		return nil
	}
	taps := sets.New[string]()
	cniInterfaces := 0
	for _, link := range links {
		attrs := link.Attrs()
		if attrs.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isKataTap(attrs.Name) {
			taps.Insert(attrs.Name)
			continue
		}
		addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
		if err != nil {
			log.Debugf("failed to list addresses for %s: %v", attrs.Name, err)
			continue
		}
		if slices.FindFunc(addrs, func(a netlink.Addr) bool { return !a.IP.IsLoopback() }) != nil {
			cniInterfaces++
		}
	}
	for i := range cniInterfaces {
		taps.Insert(fmt.Sprintf("tap%d_kata", i))
	}
	return sets.SortedList(taps)
}

// isKataTap reports whether name is a Kata tap interface name: tap<index>_kata.
func isKataTap(name string) bool {
	index, ok := strings.CutPrefix(name, "tap")
	if !ok {
		return false
	}
	index, ok = strings.CutSuffix(index, "_kata")
	if !ok || index == "" {
		return false
	}
	return strings.Trim(index, "0123456789") == ""
}

// discoverPodIPs returns non-loopback, non-link-local IPv4 and IPv6 addresses
// from the interfaces other than Kata taps in the current netns. It decides which address
// families Kata mode captures, and is used for Kata self-hairpin handling,
// where ztunnel-originated HBONE traffic to the pod's own IP must be delivered
// locally instead of routed through a Kata tap to the guest.
func discoverPodIPs() ([]netip.Addr, []netip.Addr) {
	var v4, v6 []netip.Addr
	links, err := netlink.LinkList()
	if err != nil {
		log.Warnf("failed to list links: %v", err)
		return v4, v6
	}

	for _, link := range links {
		name := link.Attrs().Name
		if isKataTap(name) {
			continue
		}
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			// Kata's l3forwarding model moves the pod's IPv6 addresses from the pod
			// interface to lo once the sandbox has started. IPv4 addresses stay on
			// the pod interface.
			if name == "lo" && family == unix.AF_INET {
				continue
			}
			addrs, err := netlink.AddrList(link, family)
			if err != nil {
				log.Debugf("failed to list addresses for %s family %d: %v", name, family, err)
				continue
			}
			for _, a := range addrs {
				if a.IP == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(a.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
					continue
				}
				if family == unix.AF_INET {
					v4 = append(v4, addr)
				} else {
					v6 = append(v6, addr)
				}
			}
		}
	}
	return v4, v6
}
