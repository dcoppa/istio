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
	iptablesconstants "istio.io/istio/tools/istio-iptables/pkg/constants"
	dep "istio.io/istio/tools/istio-iptables/pkg/dependencies"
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

	// dnsCaptureAddress and dnsCaptureAddressV6 are true when the guest's DNS queries of
	// each family are DNATed to the DNS capture address of the family.
	dnsCaptureAddress   bool
	dnsCaptureAddressV6 bool
	// dnsBypass is true when DNS capture is bypassed for the pod: DNS queries from the
	// guest jump to an empty ChainKataDNS, which records the decision, and go on to the
	// resolvers the guest asks.
	dnsBypass bool
}

// The source ports of the UDP DNS queries that leave a Kata pod with IPv6 addresses. The
// guest's own queries and ztunnel's share the pod's addresses, so their source ports are
// mapped to separate ranges, which tell their replies apart.
const (
	kataGuestDNSPorts         = "1024-32767"
	kataZtunnelDNSPorts       = "32768-65535"
	kataZtunnelDNSReplyDPorts = "32768:65535"
)

var (
	kataDNSProxyLoopback  = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), config.DNSCapturePort).String()
	kataDNSProxyCapture   = netip.AddrPortFrom(config.DNSCaptureIPv4, config.DNSCapturePort).String()
	kataDNSProxyCaptureV6 = netip.AddrPortFrom(config.DNSCaptureIPv6, config.DNSCapturePort).String()
)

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

	// The rules keep the DNS redirection that is installed: only SwitchKataDNS changes it,
	// once the ztunnel the pod was sent to has acknowledged it. A pod whose ztunnel is
	// replaced by one that does not serve the address, after a rollback or with ztunnel's DNS
	// proxy disabled, gets no DNS answers until it is added to the mesh again, or restarted.
	if redirectDNS {
		nat, err := cfg.savedNat(log, &cfg.iptV)
		if err != nil {
			return fmt.Errorf("failed to read the DNS redirection: %v", err)
		}
		installed, dnsProxy := installedKataDNS(nat)
		kataCfg.dnsCaptureAddress = dnsProxy == kataDNSProxyCapture
		// A ztunnel whose DNS proxy is disabled serves neither address. A pod that is not
		// redirected yet bypasses DNS capture, and keeps bypassing it when the rules are
		// rebuilt before any ztunnel has said hello, as the node agent does when it starts.
		// A pod that is redirected keeps its redirection, as rules never change on a pod
		// whose ztunnel has not acknowledged it. A pod with IPv6 addresses needs no bypass:
		// its DNS queries pass through unless they are redirected to the DNS capture address.
		if !kataCfg.ipv6 && (installed && dnsProxy == "" || !installed && podOverrides.KataDNSProxyDisabled) {
			log.Infof("kata mode: ztunnel's DNS proxy is disabled, DNS capture is bypassed for this pod")
			kataCfg.dnsBypass = true
			redirectDNS = false
		}
	}

	kataConfigurator := *cfg
	kataConfig := *cfg.cfg
	kataConfig.EnableIPv6 = kataCfg.ipv6
	kataConfigurator.cfg = &kataConfig

	if kataCfg.ipv4 {
		// Without the DNS capture address, DNS interception DNATs VM-originated
		// DNS queries to 127.0.0.1:15053 (ztunnel's DNS proxy). The packet arrives on a
		// Kata tap with dst=kube-dns; route_localnet must be enabled for the
		// kernel to route loopback addresses on a non-loopback ingress iface.
		// The Kata runtime's port-forward NAT depends on it too: it DNATs
		// connections to 127.0.0.1 to the pod's IPv4 address, behind a tap.
		if err := writeSysctl("/proc/sys/net/ipv4/conf/all/route_localnet", "1"); err != nil {
			log.Warnf("kata mode: failed to enable route_localnet (DNS interception may fail): %v", err)
		}
	}

	// The DNS capture address of each family of the pod is assigned before the rules DNAT to it.
	if redirectDNS && podOverrides.AssignKataDNSCaptureAddress && (kataCfg.ipv4 || kataCfg.ipv6) {
		if err := kataConfigurator.nlDeps.AddKataDNSCaptureAddresses(kataCfg.ipv4, kataCfg.ipv6); err != nil {
			return fmt.Errorf("failed to assign the DNS capture addresses: %v", err)
		}
	}

	// A running pod whose DNS ports are split now keeps the conntrack entries of the guest's
	// DNS queries, and their unmapped source ports, which ztunnel's may then share.
	portsSplit := false
	if redirectDNS && kataCfg.ipv6 {
		nat, err := kataConfigurator.savedNat(log, &kataConfigurator.ipt6V)
		if err != nil {
			return fmt.Errorf("failed to read the DNS rules: %v", err)
		}
		portsSplit = strings.Contains(nat, "--to-source :"+kataZtunnelDNSPorts)
		_, dnsProxy := installedKataDNS(nat)
		kataCfg.dnsCaptureAddressV6 = dnsProxy == kataDNSProxyCaptureV6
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
	if redirectDNS && kataCfg.ipv6 && !portsSplit {
		if err := kataConfigurator.nlDeps.ExpireKataGuestDNSConnections(); err != nil {
			return fmt.Errorf("failed to expire the guest's DNS connections: %v", err)
		}
	}
	if !redirectDNS {
		if err := kataConfigurator.nlDeps.DelKataDNSCaptureAddresses(); err != nil {
			return fmt.Errorf("failed to remove the DNS capture addresses: %v", err)
		}
	}
	return nil
}

// SwitchKataDNS redirects the DNS queries of a Kata pod once the ztunnel the pod was sent to
// has acknowledged it, and so serves it: to the DNS capture addresses when that ztunnel serves
// them, and otherwise to 127.0.0.1, or through to the resolvers the guest asks for a pod with
// IPv6 addresses and for IPv6, before the addresses are removed. It runs inside the pod netns,
// and leaves a pod whose DNS is not redirected alone.
func (cfg *IptablesConfigurator) SwitchKataDNS(log *istiolog.Scope, toCaptureAddress bool) error {
	if toCaptureAddress {
		ipv4, ipv6, err := cfg.nlDeps.HasKataDNSCaptureAddresses()
		if err != nil {
			return fmt.Errorf("failed to look up the DNS capture addresses: %v", err)
		}
		if ipv4 {
			if err := cfg.redirectKataDNS(log, &cfg.iptV, kataDNSProxyCapture); err != nil {
				return err
			}
		}
		if ipv6 {
			if err := cfg.redirectKataDNS(log, &cfg.ipt6V, kataDNSProxyCaptureV6); err != nil {
				return err
			}
		}
		// The connections that pass through keep going to the resolvers, as long as the
		// guest keeps using their sockets, until they expire.
		if ipv4 || ipv6 {
			if err := cfg.nlDeps.ExpireKataPassThroughDNSConnections(ipv4, ipv6); err != nil {
				return fmt.Errorf("failed to expire the DNS connections that pass through: %v", err)
			}
		}
		return nil
	}
	// The addresses are removed once no rule DNATs to them, so that the queries are never
	// routed out of the pod to an address that is no longer local.
	_, podIPv6 := discoverPodIPs()
	families := []struct {
		iptVer            *dep.IptablesVersion
		capture, fallback string
	}{{&cfg.iptV, kataDNSProxyCapture, kataDNSProxyLoopback}}
	if len(podIPv6) > 0 {
		families[0].fallback = ""
		families = append(families, struct {
			iptVer            *dep.IptablesVersion
			capture, fallback string
		}{&cfg.ipt6V, kataDNSProxyCaptureV6, ""})
	}
	for _, family := range families {
		nat, err := cfg.savedNat(log, family.iptVer)
		if err != nil {
			return fmt.Errorf("failed to read the DNS redirection: %v", err)
		}
		if _, dnsProxy := installedKataDNS(nat); dnsProxy != family.capture {
			continue
		}
		if err := cfg.redirectKataDNS(log, family.iptVer, family.fallback); err != nil {
			return fmt.Errorf("failed to redirect DNS away from the DNS capture address: %v", err)
		}
	}
	if err := cfg.nlDeps.DelKataDNSCaptureAddresses(); err != nil {
		return fmt.Errorf("failed to remove the DNS capture addresses: %v", err)
	}
	return nil
}

// redirectKataDNS replaces the DNAT target of ChainKataDNS of iptVer in one iptables-restore,
// and empties the chain for no dnsProxy: declaring an existing chain flushes it, even with
// --noflush.
func (cfg *IptablesConfigurator) redirectKataDNS(log *istiolog.Scope, iptVer *dep.IptablesVersion, dnsProxy string) error {
	lines := []string{"*nat", ":" + ChainKataDNS + " - [0:0]"}
	if dnsProxy != "" {
		lines = append(lines, kataDNSRule("udp", dnsProxy), kataDNSRule("tcp", dnsProxy))
	}
	data := strings.Join(append(lines, "COMMIT", ""), "\n")
	return cfg.executeIptablesRestoreCommand(log, data, iptVer)
}

// savedNat returns the nat table of iptVer, as iptables-save prints it.
func (cfg *IptablesConfigurator) savedNat(log *istiolog.Scope, iptVer *dep.IptablesVersion) (string, error) {
	saved, err := cfg.ext.Run(log, true, iptablesconstants.IPTablesSave, iptVer, nil, "-t", "nat")
	if err != nil {
		return "", err
	}
	return saved.String(), nil
}

// installedKataDNS reports whether ChainKataDNS exists in the saved nat table, and the DNS
// proxy it DNATs to: a DNS capture address, 127.0.0.1, or none when the DNS queries pass
// through.
func installedKataDNS(nat string) (installed bool, dnsProxy string) {
	installed = strings.Contains(nat, ":"+ChainKataDNS+" ")
	for _, dnsProxy := range []string{kataDNSProxyCapture, kataDNSProxyCaptureV6, kataDNSProxyLoopback} {
		if strings.Contains(nat, kataDNSRule("udp", dnsProxy)) {
			return installed, dnsProxy
		}
	}
	return installed, ""
}

// kataDNSRule is a rule of ChainKataDNS, as iptables-save prints it.
func kataDNSRule(protocol, dnsProxy string) string {
	return fmt.Sprintf("-A %s -p %s -j DNAT --to-destination %s", ChainKataDNS, protocol, dnsProxy)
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
		cfg.appendInpodRulesKataV6(b, podOverrides, redirectDNS, kataCfg)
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

	if redirectDNS || kataCfg.dnsBypass {
		// VM-originated TCP and UDP DNS: DNAT to ztunnel's DNS proxy, on the DNS capture
		// address or on 127.0.0.1, which requires route_localnet=1 (set in
		// createInpodRulesKata). ztunnel replies from the address it listens on, so
		// conntrack can reverse the DNAT. When DNS capture is bypassed, ChainKataDNS is
		// empty and the queries go on unchanged.
		for _, tap := range kataCfg.taps {
			b.AppendRuleV4(ChainInpodPrerouting, "nat",
				"-i", tap,
				"-p", "udp",
				"-m", "udp",
				"--dport", "53",
				"-j", ChainKataDNS,
			)
			b.AppendRuleV4(ChainInpodPrerouting, "nat",
				"-i", tap,
				"-p", "tcp",
				"--dport", "53",
				"-j", ChainKataDNS,
			)
		}
	}
	if redirectDNS {
		// A pod with IPv6 addresses is not redirected to 127.0.0.1: its DNS queries pass
		// through until they are redirected to the DNS capture address.
		dnsProxy := ""
		switch {
		case kataCfg.dnsCaptureAddress:
			dnsProxy = kataDNSProxyCapture
		case !kataCfg.ipv6:
			dnsProxy = kataDNSProxyLoopback
		}
		if dnsProxy != "" {
			for _, protocol := range []string{"udp", "tcp"} {
				b.AppendRuleV4(ChainKataDNS, "nat", "-p", protocol, "-j", "DNAT", "--to-destination", dnsProxy)
			}
		}
	}
	if redirectDNS && !kataCfg.ipv6 {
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

	if redirectDNS && kataCfg.ipv6 {
		appendKataDNSPortRules(func(chain, table string, params ...string) {
			b.AppendRuleV4(chain, table, params...)
		})
	}
	if redirectDNS && !kataCfg.ipv6 {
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
//   - The guest's IPv6 DNS queries are not captured: a packet arriving on a Kata tap
//     cannot be DNATed to ztunnel's DNS proxy on ::1, because IPv6 has no
//     route_localnet. With DNS capture, they pass through, as ztunnel's own queries to
//     IPv6 resolvers do (see appendKataDNSPortRules).
func (cfg *IptablesConfigurator) appendInpodRulesKataV6(
	b *builder.IptablesRuleBuilder,
	podOverrides config.PodLevelOverrides,
	redirectDNS bool,
	kataCfg kataInpodConfig,
) {
	inpodTproxyMark := fmt.Sprintf("0x%x", config.InpodTProxyMark) + "/" + fmt.Sprintf("0x%x", config.InpodTProxyMask)
	inpodMark := fmt.Sprintf("0x%x", config.InpodMark) + "/" + fmt.Sprintf("0x%x", config.InpodMask)
	probeSource := cfg.cfg.HostProbeV6SNATAddress.String()

	b.AppendRuleV6("PREROUTING", "mangle", "-j", ChainInpodPrerouting)
	b.AppendRuleV6("OUTPUT", "mangle", "-j", ChainInpodOutput)
	if redirectDNS {
		b.AppendRuleV6("PREROUTING", "raw", "-j", ChainInpodPrerouting)
		b.AppendRuleV6("OUTPUT", "raw", "-j", ChainInpodOutput)
	}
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
	if redirectDNS {
		// VM-originated TCP and UDP DNS: DNAT to ztunnel's DNS proxy on the IPv6 DNS capture
		// address, which ztunnel's replies leave from. Until then, ChainKataDNS is empty and
		// the queries pass through: IPv6 has no counterpart of the 127.0.0.1 redirection.
		for _, tap := range kataCfg.taps {
			b.AppendRuleV6(ChainInpodPrerouting, "nat", "-i", tap, "-p", "udp", "-m", "udp", "--dport", "53", "-j", ChainKataDNS)
			b.AppendRuleV6(ChainInpodPrerouting, "nat", "-i", tap, "-p", "tcp", "--dport", "53", "-j", ChainKataDNS)
		}
		if kataCfg.dnsCaptureAddressV6 {
			for _, protocol := range []string{"udp", "tcp"} {
				b.AppendRuleV6(ChainKataDNS, "nat", "-p", protocol, "-j", "DNAT", "--to-destination", kataDNSProxyCaptureV6)
			}
		}
	}
	// Redirect VM-originated TCP traffic to ztunnel's outbound port. Port 53 traffic is handled
	// by the earlier DNS rules once DNS is captured.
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
	if redirectDNS {
		b.AppendRuleV6("POSTROUTING", "nat", "-j", ChainHostPostrouting)
		appendKataDNSPortRules(func(chain, table string, params ...string) {
			b.AppendRuleV6(chain, table, params...)
		})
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

// appendKataDNSPortRules adds the DNS rules of one address family of a Kata pod with IPv6
// addresses, with appendRule. The guest's own DNS queries may pass through the pod netns to
// the resolvers the guest asks, from the pod's addresses, like the queries ztunnel forwards
// for the guest. Their source ports are mapped to separate ranges, the source addresses kept,
// so that the replies are told apart by their destination ports, before conntrack: those to
// ztunnel go to its conntrack zone, and are delivered locally, as Kata routes the pod's
// addresses into the guest.
func appendKataDNSPortRules(appendRule func(chain, table string, params ...string)) {
	inpodTproxyMark := fmt.Sprintf("0x%x", config.InpodTProxyMark) + "/" + fmt.Sprintf("0x%x", config.InpodTProxyMask)
	inpodMark := fmt.Sprintf("0x%x", config.InpodMark) + "/" + fmt.Sprintf("0x%x", config.InpodMask)

	appendRule(ChainHostPostrouting, "nat",
		"-p", "udp",
		"-m", "mark", "!",
		"--mark", inpodMark,
		"-m", "udp",
		"--dport", "53",
		"-j", "SNAT",
		"--to-source", ":"+kataGuestDNSPorts,
	)
	appendRule(ChainHostPostrouting, "nat",
		"-p", "udp",
		"-m", "mark",
		"--mark", inpodMark,
		"-m", "udp",
		"--dport", "53",
		"-j", "SNAT",
		"--to-source", ":"+kataZtunnelDNSPorts,
	)
	// DNS conntrack-zone separation for ztunnel's proxy-to-upstream DNS forwarding.
	// See https://github.com/istio/istio/issues/33469
	appendRule(ChainInpodOutput, "raw",
		"-p", "udp",
		"-m", "mark",
		"--mark", inpodMark,
		"-m", "udp",
		"--dport", "53",
		"-j", "CT",
		"--zone", "1",
	)
	appendRule(ChainInpodPrerouting, "raw",
		"-p", "udp",
		"-m", "mark", "!",
		"--mark", inpodMark,
		"-m", "udp",
		"--sport", "53",
		"--dport", kataZtunnelDNSReplyDPorts,
		"-j", "CT",
		"--zone", "1",
	)
	// The replies on the connections ztunnel opened are delivered locally, on any interface.
	appendRule(ChainInpodOutput, "mangle",
		"-p", "udp",
		"-m", "mark",
		"--mark", inpodMark,
		"-m", "udp",
		"--dport", "53",
		"-j", "CONNMARK",
		"--set-xmark", inpodTproxyMark,
	)
	appendRule(ChainInpodPrerouting, "mangle",
		"-p", "udp",
		"--sport", "53",
		"-m", "connmark",
		"--mark", inpodTproxyMark,
		"-j", "MARK",
		"--set-xmark", inpodTproxyMark,
	)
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
				// The IPv6 DNS capture address is on lo too, but it is not the pod's.
				if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr == config.DNSCaptureIPv6 {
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
