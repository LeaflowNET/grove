//go:build linux

package policy

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestLinuxEnforcerKernelDatapath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and CAP_NET_ADMIN/CAP_BPF")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hostNS, err := netns.Get()
	require.NoError(t, err)
	defer hostNS.Close()

	const hostVeth = "gvetest0"
	const peerVeth = "vpeer0"
	_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}})

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: hostVeth},
		PeerName:  peerVeth,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("cannot create veth pair in this environment: %v", err)
	}
	cleanup := func() {
		_ = netns.Set(hostNS)
		_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}})
	}
	defer cleanup()

	hostLink, err := netlink.LinkByName(hostVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(hostLink))
	require.NoError(t, netlink.AddrAdd(hostLink, &netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("10.99.0.1"), Mask: net.CIDRMask(24, 32)},
	}))

	// Create a Pod-like network namespace and move the peer veth into it.
	require.NoError(t, netns.Set(hostNS))
	podNS, err := netns.New()
	require.NoError(t, err)
	defer podNS.Close()
	require.NoError(t, netns.Set(hostNS))
	peerLink, err := netlink.LinkByName(peerVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peerLink, int(podNS)))
	require.NoError(t, netns.Set(podNS))
	peerLink, err = netlink.LinkByName(peerVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetName(peerLink, "eth0"))
	podLink, err := netlink.LinkByName("eth0")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(podLink))
	require.NoError(t, netlink.AddrAdd(podLink, &netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("10.99.0.2"), Mask: net.CIDRMask(24, 32)},
	}))
	if lo, lErr := netlink.LinkByName("lo"); lErr == nil {
		_ = netlink.LinkSetUp(lo)
	}
	require.NoError(t, netns.Set(hostNS))

	enforcer, err := newPlatformEnforcer(nil)
	if err != nil {
		t.Skipf("eBPF not available in this environment: %v", err)
	}
	defer func() { _ = enforcer.Close() }()

	podIP := netip.MustParseAddr("10.99.0.2")
	hostIP := netip.MustParseAddr("10.99.0.1")
	compiled := CompiledPod{
		IngressIsolated: true,
		EgressIsolated:  true,
		Ingress: []PrefixRuleSet{{
			Prefix: netip.PrefixFrom(hostIP, 32),
			Rules:  []PortRule{{Protocol: ProtocolUDP, StartPort: 5353, EndPort: 5353}},
		}},
		Egress: []PrefixRuleSet{{
			Prefix: netip.PrefixFrom(hostIP, 32),
			Rules:  []PortRule{{Protocol: ProtocolUDP, StartPort: 5353, EndPort: 5353}},
		}},
	}
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))
	// Re-applying an identical policy must be a true no-op: no map writes, no generation bump.
	le := enforcer.(*linuxEnforcer)
	le.mu.Lock()
	genBefore := le.pods[hostVeth].ingress.state.Generation
	le.mu.Unlock()
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))
	le.mu.Lock()
	genAfter := le.pods[hostVeth].ingress.state.Generation
	le.mu.Unlock()
	require.Equal(t, genBefore, genAfter)

	sendPodToHost := func(localPort, dstPort int) {
		require.NoError(t, netns.Set(podNS))
		defer func() { require.NoError(t, netns.Set(hostNS)) }()
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.99.0.2"), Port: localPort}, &net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: dstPort})
		require.NoError(t, err)
		_, err = conn.Write([]byte("ping"))
		require.NoError(t, err)
		_ = conn.Close()
	}
	sendHostToPod := func(dstPort int) {
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("10.99.0.2"), Port: dstPort})
		require.NoError(t, err)
		_, err = conn.Write([]byte("ping"))
		require.NoError(t, err)
		_ = conn.Close()
	}
	waitStats := func(cond func(Stats) bool) Stats {
		deadline := time.Now().Add(2 * time.Second)
		for {
			st := enforcer.Stats()
			if cond(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for policy stats, last=%+v", st)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// Allowed pod -> host (egress policy).
	st0 := enforcer.Stats()
	waitStats(func(Stats) bool { return true })
	sendPodToHost(41001, 5353)
	st1 := waitStats(func(s Stats) bool { return s.EgressAllowed > st0.EgressAllowed })
	require.Greater(t, st1.EgressAllowed, st0.EgressAllowed)

	// Denied pod -> host (egress policy).
	st2 := enforcer.Stats()
	sendPodToHost(41002, 9999)
	st3 := waitStats(func(s Stats) bool { return s.EgressDenied > st2.EgressDenied })
	require.Greater(t, st3.EgressDenied, st2.EgressDenied)

	// Allowed host -> pod (ingress policy).
	st4 := enforcer.Stats()
	sendHostToPod(5353)
	st5 := waitStats(func(s Stats) bool { return s.IngressAllowed > st4.IngressAllowed })
	require.Greater(t, st5.IngressAllowed, st4.IngressAllowed)

	// Denied host -> pod (ingress policy).
	st6 := enforcer.Stats()
	sendHostToPod(9999)
	st7 := waitStats(func(s Stats) bool { return s.IngressDenied > st6.IngressDenied })
	require.Greater(t, st7.IngressDenied, st6.IngressDenied)

	// Stateful reply: pod -> host allowed on 41005->5353, then the host reply 5353->41005 has no
	// matching ingress port rule and must be accepted via the reverse conntrack entry.
	stRev0 := enforcer.Stats()
	sendPodToHost(41005, 5353)
	waitStats(func(s Stats) bool { return s.EgressAllowed > stRev0.EgressAllowed })
	stRev1 := enforcer.Stats()
	replyConn, err := net.DialUDP("udp4",
		&net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: 5353},
		&net.UDPAddr{IP: net.ParseIP("10.99.0.2"), Port: 41005})
	require.NoError(t, err)
	_, err = replyConn.Write([]byte("pong"))
	require.NoError(t, err)
	_ = replyConn.Close()
	stRev2 := waitStats(func(s Stats) bool { return s.IngressAllowed > stRev1.IngressAllowed })
	require.Greater(t, stRev2.IngressAllowed, stRev1.IngressAllowed)

	// Locally generated host->Pod traffic carrying the nftables node-local mark bypasses ingress
	// policy (kubelet probes/port-forward), while unmarked NodePort-SNATed traffic cannot.
	stMark := enforcer.Stats()
	dialer := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x400000)
		}); err != nil {
			return err
		}
		return sockErr
	}}
	markedConn, err := dialer.Dial("udp4", "10.99.0.2:9999")
	require.NoError(t, err)
	_, err = markedConn.Write([]byte("probe"))
	require.NoError(t, err)
	_ = markedConn.Close()
	stMark2 := waitStats(func(s Stats) bool { return s.IngressAllowed > stMark.IngressAllowed })
	require.Greater(t, stMark2.IngressAllowed, stMark.IngressAllowed)

	// Policy tightening must invalidate existing conntrack entries via generation bump.
	st8 := enforcer.Stats()
	sendPodToHost(41003, 5353)
	waitStats(func(s Stats) bool { return s.EgressAllowed > st8.EgressAllowed })
	compiled.Egress = []PrefixRuleSet{{
		Prefix: netip.PrefixFrom(hostIP, 32),
		Rules:  []PortRule{{Protocol: ProtocolUDP, StartPort: 5354, EndPort: 5354}},
	}}
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))
	st9 := enforcer.Stats()
	sendPodToHost(41003, 5353)
	st10 := waitStats(func(s Stats) bool { return s.EgressDenied > st9.EgressDenied })
	require.Greater(t, st10.EgressDenied, st9.EgressDenied)

	// Shared generation must also invalidate reverse conntrack: an egress-allowed flow's
	// reply (host -> pod ephemeral port, not matched by ingress rules) must be denied once the
	// egress policy changes and bumps the Pod-level generation.
	stRevTighten0 := enforcer.Stats()
	sendPodToHost(41007, 5354)
	waitStats(func(s Stats) bool { return s.EgressAllowed > stRevTighten0.EgressAllowed })
	stRevDeny0 := enforcer.Stats()
	compiled.Egress = []PrefixRuleSet{{
		Prefix: netip.PrefixFrom(hostIP, 32),
		Rules:  []PortRule{{Protocol: ProtocolUDP, StartPort: 5355, EndPort: 5355}},
	}}
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))
	replyConn2, err := net.DialUDP("udp4",
		&net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: 5354},
		&net.UDPAddr{IP: net.ParseIP("10.99.0.2"), Port: 41007})
	require.NoError(t, err)
	_, err = replyConn2.Write([]byte("pong-after-tighten"))
	require.NoError(t, err)
	_ = replyConn2.Close()
	stRevDeny1 := waitStats(func(s Stats) bool { return s.IngressDenied > stRevDeny0.IngressDenied })
	require.Greater(t, stRevDeny1.IngressDenied, stRevDeny0.IngressDenied)

	// Removing isolation detaches hooks and stops evaluating policy.
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, CompiledPod{}))
	st11 := enforcer.Stats()
	sendPodToHost(41004, 9999)
	time.Sleep(100 * time.Millisecond)
	st12 := enforcer.Stats()
	require.Equal(t, st11, st12)

	// Veth recreation (CNI ADD idempotent retry) changes ifindex: UpsertPod must detect it and
	// load/attach a fresh collection instead of reusing the stale podEntry.
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))
	oldIfindex := le.pods[hostVeth].ifindex
	require.NoError(t, netlink.LinkDel(hostLink))
	newVeth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}, PeerName: "vpeer2"}
	require.NoError(t, netlink.LinkAdd(newVeth))
	newLink, err := netlink.LinkByName(hostVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(newLink))
	require.NotEqual(t, oldIfindex, newLink.Attrs().Index)
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))
	le.mu.Lock()
	reattached := le.pods[hostVeth]
	var newIfindex int
	var attached bool
	if reattached != nil {
		newIfindex = reattached.ifindex
		attached = reattached.ingress.attached && reattached.egress.attached
	}
	le.mu.Unlock()
	require.NotNil(t, reattached)
	require.Equal(t, newLink.Attrs().Index, newIfindex)
	require.True(t, attached, "recreated veth must have fresh TC filters attached")

	require.NoError(t, enforcer.RemovePod(hostVeth))
}

func TestLinuxEnforcerKernelDatapathIPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and CAP_NET_ADMIN/CAP_BPF")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Best-effort enable IPv6 in this throwaway privileged test container.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("0\n"), 0o644)
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("0\n"), 0o644)

	hostNS, err := netns.Get()
	require.NoError(t, err)
	defer hostNS.Close()

	const hostVeth = "gvetest6"
	const peerVeth = "vpeer6"
	_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}})
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: hostVeth},
		PeerName:  peerVeth,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("cannot create veth pair in this environment: %v", err)
	}
	defer func() {
		_ = netns.Set(hostNS)
		_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}})
	}()

	hostLink, err := netlink.LinkByName(hostVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(hostLink))
	if err := netlink.AddrAdd(hostLink, &netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("fd00:99::1"), Mask: net.CIDRMask(64, 128)},
	}); err != nil {
		t.Skipf("IPv6 not available in this environment: %v", err)
	}

	require.NoError(t, netns.Set(hostNS))
	podNS, err := netns.New()
	require.NoError(t, err)
	defer podNS.Close()
	require.NoError(t, netns.Set(hostNS))
	peerLink, err := netlink.LinkByName(peerVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peerLink, int(podNS)))
	require.NoError(t, netns.Set(podNS))
	peerLink, err = netlink.LinkByName(peerVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetName(peerLink, "eth0"))
	podLink, err := netlink.LinkByName("eth0")
	require.NoError(t, err)
	for _, sysctl := range []string{
		"/proc/sys/net/ipv6/conf/all/disable_ipv6",
		"/proc/sys/net/ipv6/conf/default/disable_ipv6",
		"/proc/sys/net/ipv6/conf/lo/disable_ipv6",
		"/proc/sys/net/ipv6/conf/eth0/disable_ipv6",
	} {
		_ = os.WriteFile(sysctl, []byte("0\n"), 0o644)
	}
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/eth0/accept_dad", []byte("0\n"), 0o644)
	require.NoError(t, netlink.LinkSetUp(podLink))
	if err := netlink.AddrAdd(podLink, &netlink.Addr{
		IPNet: &net.IPNet{IP: net.ParseIP("fd00:99::2"), Mask: net.CIDRMask(64, 128)},
	}); err != nil {
		t.Skipf("IPv6 pod address failed: %v", err)
	}
	if lo, lErr := netlink.LinkByName("lo"); lErr == nil {
		_ = netlink.LinkSetUp(lo)
	}
	require.NoError(t, netns.Set(hostNS))

	enforcer, err := newPlatformEnforcer(nil)
	if err != nil {
		t.Skipf("eBPF not available in this environment: %v", err)
	}
	defer func() { _ = enforcer.Close() }()

	podIP := netip.MustParseAddr("fd00:99::2")
	hostIP := netip.MustParseAddr("fd00:99::1")
	compiled := CompiledPod{
		IngressIsolated: true,
		EgressIsolated:  true,
		Ingress: []PrefixRuleSet{{
			Prefix: netip.PrefixFrom(hostIP, 128),
			Rules:  []PortRule{{Protocol: ProtocolUDP, StartPort: 5353, EndPort: 5353}},
		}},
		Egress: []PrefixRuleSet{{
			Prefix: netip.PrefixFrom(hostIP, 128),
			Rules:  []PortRule{{Protocol: ProtocolUDP, StartPort: 5353, EndPort: 5353}},
		}},
	}
	require.NoError(t, enforcer.UpsertPod(PodTarget{HostVeth: hostVeth, PodIP: podIP}, compiled))

	sendPodToHost := func(localPort, dstPort int) {
		require.NoError(t, netns.Set(podNS))
		defer func() { require.NoError(t, netns.Set(hostNS)) }()
		conn, err := net.DialUDP("udp6", &net.UDPAddr{IP: net.ParseIP("fd00:99::2"), Port: localPort}, &net.UDPAddr{IP: net.ParseIP("fd00:99::1"), Port: dstPort})
		require.NoError(t, err)
		_, err = conn.Write([]byte("ping6"))
		require.NoError(t, err)
		_ = conn.Close()
	}
	sendHostToPod := func(dstPort int) {
		conn, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("fd00:99::2"), Port: dstPort})
		require.NoError(t, err)
		_, err = conn.Write([]byte("ping6"))
		require.NoError(t, err)
		_ = conn.Close()
	}
	waitStats := func(cond func(Stats) bool) Stats {
		deadline := time.Now().Add(2 * time.Second)
		for {
			st := enforcer.Stats()
			if cond(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for IPv6 policy stats, last=%+v", st)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	st0 := enforcer.Stats()
	sendPodToHost(42001, 5353)
	waitStats(func(s Stats) bool { return s.EgressAllowed > st0.EgressAllowed })

	st1 := enforcer.Stats()
	sendPodToHost(42002, 9999)
	waitStats(func(s Stats) bool { return s.EgressDenied > st1.EgressDenied })

	st2 := enforcer.Stats()
	sendHostToPod(5353)
	waitStats(func(s Stats) bool { return s.IngressAllowed > st2.IngressAllowed })

	st3 := enforcer.Stats()
	sendHostToPod(9999)
	waitStats(func(s Stats) bool { return s.IngressDenied > st3.IngressDenied })
}
