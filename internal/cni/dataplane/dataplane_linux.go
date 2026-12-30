//go:build linux

package dataplane

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/LeaflowNET/grove/internal/cni/proto"
)

const (
	defaultMTU          = 1450
	defaultTxQueueLen   = 1000
	metadataServiceIPv4 = "169.254.169.254"
	// nodeLocalMark must match NODE_LOCAL_MARK in internal/cni/policy/bpf/policy.bpf.c.
	// nftables OUTPUT (locally generated packets only) marks host->Pod packets so NetworkPolicy
	// ingress allows kubelet probes/port-forward without exempting SNATed NodePort traffic.
	nodeLocalMark = "0x400000"
)

// hostVethMAC is a fixed locally-administered unicast MAC assigned explicitly to every host-side
// gve* veth (addr_assign_type = NET_ADDR_SET). Assigning an explicit MAC prevents systemd-udevd
// (99-default.link MACAddressPolicy=persistent) from asynchronously overwriting the random kernel
// MAC right after LinkAdd, which would otherwise break the Pod's permanent 169.254.1.1 ARP entry.
var hostVethMAC = net.HardwareAddr{0xee, 0xee, 0xee, 0xee, 0xee, 0xee}

// LinuxDataplane implements Dataplane directly via Linux netlink/netns and nftables.
type LinuxDataplane struct {
	mu            sync.RWMutex
	primaryIfName string
	primaryMTU    int
	primaryIPv4   net.IP
}

// NewLinuxDataplane constructs a Linux netlink-backed VPC-CNI dataplane.
func NewLinuxDataplane() *LinuxDataplane {
	return &LinuxDataplane{
		primaryMTU: defaultMTU,
	}
}

// ConfigureHost discovers the node's primary uplink NIC/MTU/IPv4, applies required IPv4 routing and
// reverse-path filter sysctls, and installs the OpenStack Metadata SSRF block for pod veths.
func (d *LinuxDataplane) ConfigureHost() error {
	ifName, mtu, primaryIP, err := discoverPrimaryUplink()
	if err != nil {
		return fmt.Errorf("discover primary uplink: %w", err)
	}
	d.mu.Lock()
	d.primaryIfName = ifName
	d.primaryMTU = mtu
	d.primaryIPv4 = primaryIP
	d.mu.Unlock()

	sysctls := [][2]string{
		{"/proc/sys/net/ipv4/ip_forward", "1"},
		{"/proc/sys/net/ipv4/conf/all/rp_filter", "0"},
		{"/proc/sys/net/ipv4/conf/default/rp_filter", "0"},
		{fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", ifName), "2"},
	}
	for _, kv := range sysctls {
		if err := writeSysctl(kv[0], kv[1]); err != nil {
			return fmt.Errorf("configure sysctl %s=%s: %w", kv[0], kv[1], err)
		}
	}

	if err := d.EnforceMetadataBlock(); err != nil {
		return fmt.Errorf("enforce metadata SSRF block: %w", err)
	}
	return nil
}

// EnforceMetadataBlock ensures Pods on gve* interfaces cannot reach OpenStack metadata (169.254.169.254)
// and marks locally generated host->Pod packets in the OUTPUT hook for NetworkPolicy node-traffic
// exemption. grove-cni uses nftables exclusively (the runtime image ships nftables; no iptables
// fallback, avoiding slow iptables rule traversal and dual-backend drift).
func (d *LinuxDataplane) EnforceMetadataBlock() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("nftables (nft) is required on node for grove-cni firewall rules")
	}
	return ensureNftMetadataBlock()
}

func ensureNftMetadataBlock() error {
	forward, fErr := exec.Command("nft", "list", "chain", "inet", "grove_cni", "forward").CombinedOutput()
	output, oErr := exec.Command("nft", "list", "chain", "inet", "grove_cni", "output").CombinedOutput()
	if fErr == nil && oErr == nil &&
		bytes.Contains(forward, []byte(metadataServiceIPv4)) && bytes.Contains(forward, []byte(proto.HostVethPrefix)) &&
		bytes.Contains(output, []byte(nodeLocalMark)) && bytes.Contains(output, []byte(proto.HostVethPrefix)) {
		return nil
	}
	tablePrefix := ""
	if err := exec.Command("nft", "list", "table", "inet", "grove_cni").Run(); err == nil {
		// Rebuild both chains in one atomic nftables transaction so upgrades add the output chain
		// without leaving duplicate rules.
		tablePrefix = "delete table inet grove_cni\n"
	}
	script := fmt.Sprintf(`%stable inet grove_cni {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "%s*" ip daddr %s drop
  }
  chain output {
    type route hook output priority -150; policy accept;
    oifname "%s*" meta mark set %s
  }
}
`, tablePrefix, proto.HostVethPrefix, metadataServiceIPv4, proto.HostVethPrefix, nodeLocalMark)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if res, runErr := cmd.CombinedOutput(); runErr != nil {
		return fmt.Errorf("nft apply grove_cni rules: %w (%s)", runErr, strings.TrimSpace(string(res)))
	}
	return nil
}

// SetupPod provisions a point-to-point /32 veth pair between the host and target Pod NetNS with
// strict anti-spoofing (rp_filter=1 on host veth), permanent static ARP neighbor to 169.254.1.1,
// onlink default route, and host /32 route. Atomically rolls back on any error.
func (d *LinuxDataplane) SetupPod(in SetupPodInput) (*SetupPodResult, error) {
	podIP := net.ParseIP(strings.TrimSpace(in.PodIP)).To4()
	if podIP == nil {
		return nil, fmt.Errorf("invalid IPv4 pod address %q", in.PodIP)
	}
	gwIP := net.ParseIP(proto.LinkLocalGateway).To4()
	if gwIP == nil {
		return nil, errors.New("invalid link-local gateway")
	}
	ifName := strings.TrimSpace(in.IfName)
	if ifName == "" {
		ifName = "eth0"
	}
	hostVeth := strings.TrimSpace(in.HostVeth)
	if hostVeth == "" {
		hostVeth = proto.HostVethName(in.ContainerID, ifName)
	}
	if strings.TrimSpace(in.NetNS) == "" {
		return nil, errors.New("pod netns path is required")
	}

	d.mu.RLock()
	mtu := d.primaryMTU
	d.mu.RUnlock()
	if mtu <= 0 {
		mtu = defaultMTU
	}

	// Ensure thread stays pinned across netns switches.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hostNS, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("open host netns: %w", err)
	}
	defer hostNS.Close()

	podNS, err := netns.GetFromPath(in.NetNS)
	if err != nil {
		return nil, fmt.Errorf("open pod netns %s: %w", in.NetNS, err)
	}
	defer podNS.Close()

	// Remove any stale host veth from a previous crashed attempt.
	if stale, lErr := netlink.LinkByName(hostVeth); lErr == nil && stale != nil {
		_ = netlink.LinkDel(stale)
	}

	tempPeer := "gp" + strings.TrimPrefix(hostVeth, proto.HostVethPrefix)
	fixedHostMAC := append(net.HardwareAddr(nil), hostVethMAC...)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name:         hostVeth,
			MTU:          mtu,
			TxQLen:       defaultTxQueueLen,
			HardwareAddr: fixedHostMAC,
		},
		PeerName: tempPeer,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		return nil, fmt.Errorf("create veth pair %s/%s: %w", hostVeth, tempPeer, err)
	}

	rollback := func() {
		_ = netns.Set(hostNS)
		_ = deleteHostPodRoute(podIP)
		if lnk, lErr := netlink.LinkByName(hostVeth); lErr == nil && lnk != nil {
			_ = netlink.LinkDel(lnk)
		}
	}

	hostLink, err := netlink.LinkByName(hostVeth)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("lookup host veth %s: %w", hostVeth, err)
	}
	peerLink, err := netlink.LinkByName(tempPeer)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("lookup peer veth %s: %w", tempPeer, err)
	}

	// Strict reverse-path filtering on host-side pod veth prevents Pod IP spoofing.
	if err := writeSysctl(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", hostVeth), "1"); err != nil {
		rollback()
		return nil, fmt.Errorf("set strict rp_filter=1 on %s: %w", hostVeth, err)
	}
	if err := netlink.LinkSetHardwareAddr(hostLink, fixedHostMAC); err != nil {
		rollback()
		return nil, fmt.Errorf("set deterministic MAC on %s: %w", hostVeth, err)
	}
	if err := netlink.LinkSetMTU(hostLink, mtu); err != nil {
		rollback()
		return nil, fmt.Errorf("set MTU on %s: %w", hostVeth, err)
	}
	if err := netlink.LinkSetUp(hostLink); err != nil {
		rollback()
		return nil, fmt.Errorf("bring up host veth %s: %w", hostVeth, err)
	}
	hostMAC := fixedHostMAC

	if err := netlink.LinkSetNsFd(peerLink, int(podNS)); err != nil {
		rollback()
		return nil, fmt.Errorf("move peer %s into pod netns: %w", tempPeer, err)
	}

	var sandboxMAC string
	if err := netns.Set(podNS); err != nil {
		rollback()
		return nil, fmt.Errorf("enter pod netns: %w", err)
	}

	podSetupErr := func() error {
		pLink, err := netlink.LinkByName(tempPeer)
		if err != nil {
			return fmt.Errorf("lookup peer %s inside pod netns: %w", tempPeer, err)
		}
		if tempPeer != ifName {
			if err := netlink.LinkSetName(pLink, ifName); err != nil {
				return fmt.Errorf("rename peer to %s: %w", ifName, err)
			}
			pLink, err = netlink.LinkByName(ifName)
			if err != nil {
				return fmt.Errorf("lookup renamed interface %s: %w", ifName, err)
			}
		}
		if err := netlink.LinkSetMTU(pLink, mtu); err != nil {
			return fmt.Errorf("set MTU on pod %s: %w", ifName, err)
		}
		if err := netlink.LinkSetUp(pLink); err != nil {
			return fmt.Errorf("bring up pod %s: %w", ifName, err)
		}
		if lo, loErr := netlink.LinkByName("lo"); loErr == nil && lo != nil {
			_ = netlink.LinkSetUp(lo)
		}
		if err := netlink.AddrAdd(pLink, &netlink.Addr{
			IPNet: &net.IPNet{IP: podIP, Mask: net.CIDRMask(32, 32)},
		}); err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("assign %s/32 to pod %s: %w", podIP, ifName, err)
		}
		// Direct onlink host route to 169.254.1.1/32 + default route via 169.254.1.1 onlink.
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: pLink.Attrs().Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &net.IPNet{IP: gwIP, Mask: net.CIDRMask(32, 32)},
		}); err != nil {
			return fmt.Errorf("add link-local gateway route %s/32: %w", gwIP, err)
		}
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: pLink.Attrs().Index,
			Gw:        gwIP,
			Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			Flags:     int(netlink.FLAG_ONLINK),
		}); err != nil {
			return fmt.Errorf("add default onlink route via %s: %w", gwIP, err)
		}
		// Permanent static ARP entry 169.254.1.1 -> host gve MAC eliminates ARP traffic & proxy_arp.
		if err := netlink.NeighSet(&netlink.Neigh{
			LinkIndex:    pLink.Attrs().Index,
			IP:           gwIP,
			HardwareAddr: hostMAC,
			State:        netlink.NUD_PERMANENT,
		}); err != nil {
			return fmt.Errorf("install permanent ARP neighbor %s -> %s: %w", gwIP, hostMAC, err)
		}
		pLink, _ = netlink.LinkByName(ifName)
		if pLink != nil {
			sandboxMAC = pLink.Attrs().HardwareAddr.String()
		}
		return nil
	}()

	if restoreErr := netns.Set(hostNS); restoreErr != nil {
		return nil, fmt.Errorf("restore host netns: %w", restoreErr)
	}
	if podSetupErr != nil {
		rollback()
		return nil, podSetupErr
	}

	// Host /32 route directing traffic for podIP into hostVeth (with the uplink's current
	// primary IPv4 as prefsrc for host-originated probes; never use a stale cached address).
	if err := d.replaceHostPodRoute(hostLink.Attrs().Index, podIP); err != nil {
		rollback()
		return nil, fmt.Errorf("add host /32 route for %s dev %s: %w", podIP, hostVeth, err)
	}

	return &SetupPodResult{
		HostVeth:   hostVeth,
		SandboxMAC: sandboxMAC,
		MTU:        mtu,
	}, nil
}

// EnsureHostRoute idempotently reconciles the host /32 route for an existing Pod veth, refreshing
// the host prefsrc from the uplink's current primary IPv4. Used by agent startup/maintenance loops
// to self-heal routes dropped when the node address changed.
func (d *LinuxDataplane) EnsureHostRoute(hostVeth, podIP string) error {
	ip := net.ParseIP(strings.TrimSpace(podIP)).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 pod address %q", podIP)
	}
	hv := strings.TrimSpace(hostVeth)
	if hv == "" {
		return errors.New("host veth name is required")
	}
	lnk, err := netlink.LinkByName(hv)
	if err != nil {
		return fmt.Errorf("lookup host veth %s: %w", hv, err)
	}
	if lnk.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(lnk); err != nil {
			return fmt.Errorf("bring up host veth %s: %w", hv, err)
		}
	}
	if err := d.replaceHostPodRoute(lnk.Attrs().Index, ip); err != nil {
		return fmt.Errorf("ensure host /32 route for %s dev %s: %w", ip, hv, err)
	}
	return nil
}

func (d *LinuxDataplane) replaceHostPodRoute(linkIndex int, podIP net.IP) error {
	route := &netlink.Route{
		LinkIndex: linkIndex,
		Scope:     netlink.SCOPE_LINK,
		Dst:       &net.IPNet{IP: podIP, Mask: net.CIDRMask(32, 32)},
	}
	if primaryIP := d.currentPrimaryIPv4(); primaryIP != nil {
		route.Src = primaryIP
	}
	return netlink.RouteReplace(route)
}

// currentPrimaryIPv4 reads the uplink's current global IPv4 address instead of relying on the
// process-startup cache (which becomes an invalid prefsrc if the host address changes).
func (d *LinuxDataplane) currentPrimaryIPv4() net.IP {
	d.mu.RLock()
	ifName := d.primaryIfName
	d.mu.RUnlock()
	if ifName == "" {
		return nil
	}
	link, err := netlink.LinkByName(ifName)
	if err != nil {
		return nil
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if a.IP != nil && a.IP.To4() != nil && !a.IP.IsLoopback() {
			ip := a.IP.To4()
			d.mu.Lock()
			d.primaryIPv4 = ip
			d.mu.Unlock()
			return ip
		}
	}
	return nil
}

// TeardownPod flushes conntrack entries for podIP, deletes the host /32 route, and removes hostVeth.
// Idempotent across retries and missing interfaces.
func (d *LinuxDataplane) TeardownPod(hostVeth, podIP, _ string, _ string) error {
	if ip := net.ParseIP(strings.TrimSpace(podIP)).To4(); ip != nil {
		flushConntrackForIP(ip)
		_ = deleteHostPodRoute(ip)
	}
	hv := strings.TrimSpace(hostVeth)
	if hv != "" {
		if lnk, err := netlink.LinkByName(hv); err == nil && lnk != nil {
			if delErr := netlink.LinkDel(lnk); delErr != nil && !errors.Is(delErr, syscall.ENODEV) {
				return fmt.Errorf("delete host veth %s: %w", hv, delErr)
			}
		}
	}
	return nil
}

// CheckPod verifies host veth state, host /32 route, and Pod NetNS interface/IP presence.
func (d *LinuxDataplane) CheckPod(hostVeth, podIP, netNSPath, ifName string) error {
	ip := net.ParseIP(strings.TrimSpace(podIP)).To4()
	if ip == nil {
		return fmt.Errorf("invalid pod IP %q", podIP)
	}
	hv := strings.TrimSpace(hostVeth)
	hostLink, err := netlink.LinkByName(hv)
	if err != nil {
		return fmt.Errorf("host veth %s missing: %w", hv, err)
	}
	if hostLink.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("host veth %s is down", hv)
	}
	if !bytes.Equal(hostLink.Attrs().HardwareAddr, hostVethMAC) {
		_ = netlink.LinkSetHardwareAddr(hostLink, append(net.HardwareAddr(nil), hostVethMAC...))
	}
	if strings.TrimSpace(netNSPath) == "" {
		return nil
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hostNS, err := netns.Get()
	if err != nil {
		return err
	}
	defer hostNS.Close()

	podNS, err := netns.GetFromPath(netNSPath)
	if err != nil {
		return fmt.Errorf("open pod netns %s: %w", netNSPath, err)
	}
	defer podNS.Close()

	if err := netns.Set(podNS); err != nil {
		return err
	}
	defer func() { _ = netns.Set(hostNS) }()

	iface := strings.TrimSpace(ifName)
	if iface == "" {
		iface = "eth0"
	}
	pLink, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("pod interface %s missing: %w", iface, err)
	}
	addrs, err := netlink.AddrList(pLink, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if a.IP != nil && a.IP.Equal(ip) {
			return nil
		}
	}
	return fmt.Errorf("pod interface %s missing expected IPv4 %s", iface, ip)
}

// ListHostVeths lists all live host-side veth interfaces starting with HostVethPrefix ("gve").
func (d *LinuxDataplane) ListHostVeths() (map[string]struct{}, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list host links: %w", err)
	}
	out := make(map[string]struct{})
	for _, l := range links {
		if l == nil || l.Attrs() == nil {
			continue
		}
		name := l.Attrs().Name
		if strings.HasPrefix(name, proto.HostVethPrefix) {
			out[name] = struct{}{}
		}
	}
	return out, nil
}

func flushConntrackForIP(ip net.IP) {
	fOrigSrc := &netlink.ConntrackFilter{}
	_ = fOrigSrc.AddIP(netlink.ConntrackOrigSrcIP, ip)
	fOrigDst := &netlink.ConntrackFilter{}
	_ = fOrigDst.AddIP(netlink.ConntrackOrigDstIP, ip)
	fReplyAny := &netlink.ConntrackFilter{}
	_ = fReplyAny.AddIP(netlink.ConntrackReplyAnyIP, ip)
	_, _ = netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, fOrigSrc, fOrigDst, fReplyAny)
}

func deleteHostPodRoute(podIP net.IP) error {
	err := netlink.RouteDel(&netlink.Route{
		Dst: &net.IPNet{IP: podIP, Mask: net.CIDRMask(32, 32)},
	})
	if err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

func discoverPrimaryUplink() (string, int, net.IP, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return "", 0, nil, err
	}
	var defaultLinkIdx int
	for _, r := range routes {
		if r.Dst == nil || (r.Dst.IP.Equal(net.IPv4zero) && ones(r.Dst.Mask) == 0) {
			defaultLinkIdx = r.LinkIndex
			break
		}
	}
	if defaultLinkIdx == 0 {
		return "", 0, nil, errors.New("no IPv4 default route found on node")
	}
	link, err := netlink.LinkByIndex(defaultLinkIdx)
	if err != nil {
		return "", 0, nil, fmt.Errorf("lookup default route interface index %d: %w", defaultLinkIdx, err)
	}
	mtu := link.Attrs().MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}
	var primaryIP net.IP
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err == nil {
		for _, a := range addrs {
			if a.IP != nil && a.IP.To4() != nil && !a.IP.IsLoopback() {
				primaryIP = a.IP.To4()
				break
			}
		}
	}
	return link.Attrs().Name, mtu, primaryIP, nil
}

func ones(m net.IPMask) int {
	n, _ := m.Size()
	return n
}

func writeSysctl(path, value string) error {
	clean := filepath.Clean(path)
	return os.WriteFile(clean, []byte(value+"\n"), 0o644)
}
