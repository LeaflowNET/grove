package policy

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func testNamespace(name string, labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

func testPod(ns, name, ip string, labels map[string]string, ports ...corev1.ContainerPort) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Ports: ports}},
		},
		Status: corev1.PodStatus{PodIP: ip},
	}
}

func tcpPort(port int32) *networkingv1.NetworkPolicyPort {
	p := intstr.FromInt32(port)
	proto := corev1.ProtocolTCP
	return &networkingv1.NetworkPolicyPort{Protocol: &proto, Port: &p}
}

func findPrefix(t *testing.T, sets []PrefixRuleSet, prefix string) PrefixRuleSet {
	t.Helper()
	want := netip.MustParsePrefix(prefix)
	for _, set := range sets {
		if set.Prefix == want {
			return set
		}
	}
	t.Fatalf("prefix %s not found in %+v", prefix, sets)
	return PrefixRuleSet{}
}

func TestCompilePod_NoPolicySelectsIsDefaultAllow(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web},
		[]*networkingv1.NetworkPolicy{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other"},
			Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}},
		}},
		nil,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	require.False(t, out.IngressIsolated)
	require.False(t, out.EgressIsolated)
	require.Empty(t, out.Ingress)
	require.Empty(t, out.Egress)
}

func TestCompilePod_DefaultDenyIngressWithPodSelectorPeer(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	client := testPod("default", "client", "10.0.0.6", map[string]string{"role": "frontend"})
	other := testPod("default", "other", "10.0.0.7", map[string]string{"role": "other"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "allow-frontend"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "frontend"}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(8080)},
			}},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web, client, other},
		[]*networkingv1.NetworkPolicy{policy},
		nil,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	require.True(t, out.IngressIsolated)
	require.False(t, out.EgressIsolated)

	peer := findPrefix(t, out.Ingress, "10.0.0.6/32")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 8080, EndPort: 8080}}, peer.Rules)
	for _, set := range out.Ingress {
		require.NotEqual(t, netip.MustParsePrefix("10.0.0.7/32"), set.Prefix)
	}
	// Self prefix is always allowed when isolated.
	self := findPrefix(t, out.Ingress, "10.0.0.5/32")
	require.Equal(t, []PortRule{{Protocol: ProtocolAny}}, self.Rules)
}

func TestCompilePod_DefaultDenyIngressOnly(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "deny"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	require.True(t, out.IngressIsolated)
	require.False(t, out.EgressIsolated)
	// Only the self-allow rule exists; everything else is denied.
	require.Len(t, out.Ingress, 1)
	require.Equal(t, netip.MustParsePrefix("10.0.0.5/32"), out.Ingress[0].Prefix)
}

func TestCompilePod_NamespaceSelectorAndDefaultNamespaceLabel(t *testing.T) {
	web := testPod("prod", "web", "10.0.0.5", map[string]string{"app": "web"})
	obs := testPod("monitoring", "prom", "10.0.1.5", map[string]string{"app": "prom"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "allow-monitoring"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "monitoring"}},
					PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app": "prom"}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(9090)},
			}},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("prod", nil), testNamespace("monitoring", nil)},
		[]*corev1.Pod{web, obs},
		[]*networkingv1.NetworkPolicy{policy},
		nil,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	peer := findPrefix(t, out.Ingress, "10.0.1.5/32")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 9090, EndPort: 9090}}, peer.Rules)
}

func TestCompilePod_EmptyNamespaceSelectorMatchesAllNamespaces(t *testing.T) {
	web := testPod("prod", "web", "10.0.0.5", map[string]string{"app": "web"})
	a := testPod("a", "client", "10.0.2.5", map[string]string{"role": "client"})
	b := testPod("b", "client", "10.0.3.5", map[string]string{"role": "client"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "allow-all-ns"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(80)},
			}},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("prod", nil), testNamespace("a", nil), testNamespace("b", nil)},
		[]*corev1.Pod{web, a, b},
		[]*networkingv1.NetworkPolicy{policy},
		nil,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	findPrefix(t, out.Ingress, "10.0.2.5/32")
	findPrefix(t, out.Ingress, "10.0.3.5/32")
}

func TestCompilePod_EgressIPBlockExceptAndRange(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	end := int32(8443)
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "egress-db"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					IPBlock: &networkingv1.IPBlock{CIDR: "10.20.0.0/24", Except: []string{"10.20.0.0/25"}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{{
					Protocol: protoPtr(corev1.ProtocolTCP),
					Port:     portPtr(intstr.FromInt32(443)),
					EndPort:  &end,
				}},
			}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	require.True(t, out.EgressIsolated)
	require.False(t, out.IngressIsolated)

	peer := findPrefix(t, out.Egress, "10.20.0.128/25")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 443, EndPort: 8443}}, peer.Rules)
	for _, set := range out.Egress {
		require.False(t, set.Prefix.Contains(netip.MustParseAddr("10.20.0.1")), "excluded /25 must not be allowed")
	}
}

func TestIPBlockPrefixes_ExceptHostBit(t *testing.T) {
	prefixes, err := ipBlockPrefixes(&networkingv1.IPBlock{CIDR: "10.20.0.0/24", Except: []string{"10.20.0.200/32"}})
	require.NoError(t, err)
	require.NotEmpty(t, prefixes)
	var covered bool
	var total uint32
	for _, p := range prefixes {
		require.False(t, p.Contains(netip.MustParseAddr("10.20.0.200")))
		require.Equal(t, p, p.Masked())
		total += uint32(1) << (32 - p.Bits())
		if p.Contains(netip.MustParseAddr("10.20.0.199")) {
			covered = true
		}
	}
	require.True(t, covered)
	require.Equal(t, uint32(256-1), total, "prefix set must cover the CIDR minus exactly the excluded host")
}

func protoPtr(p corev1.Protocol) *corev1.Protocol { return &p }
func portPtr(p intstr.IntOrString) *intstr.IntOrString {
	return &p
}

func TestCompilePod_NamedPortsIngressTargetAndEgressPeer(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"},
		corev1.ContainerPort{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP})
	api := testPod("default", "api", "10.0.0.6", map[string]string{"app": "api"},
		corev1.ContainerPort{Name: "api-http", ContainerPort: 9090, Protocol: corev1.ProtocolTCP})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "named"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				Ports: []networkingv1.NetworkPolicyPort{{Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"}}},
			}},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To:    []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}}},
				Ports: []networkingv1.NetworkPolicyPort{{Port: &intstr.IntOrString{Type: intstr.String, StrVal: "api-http"}}},
			}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web, api}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	anyPeer := findPrefix(t, out.Ingress, "0.0.0.0/0")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 8080, EndPort: 8080}}, anyPeer.Rules)
	egressPeer := findPrefix(t, out.Egress, "10.0.0.6/32")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 9090, EndPort: 9090}}, egressPeer.Rules)
}

func TestCompilePod_EgressServiceClusterIPExpansion(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	db := testPod("default", "db", "10.0.0.6", map[string]string{"app": "db"},
		corev1.ContainerPort{Name: "mysql", ContainerPort: 3306, Protocol: corev1.ProtocolTCP})
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.10",
			Selector:  map[string]string{"app": "db"},
			Ports: []corev1.ServicePort{{
				Name: "mysql", Protocol: corev1.ProtocolTCP, Port: 3306,
				TargetPort: intstr.FromInt32(3306),
			}},
		},
	}
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "allow-db"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To:    []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(3306)},
			}},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web, db},
		[]*networkingv1.NetworkPolicy{policy},
		[]*corev1.Service{svc},
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	findPrefix(t, out.Egress, "10.0.0.6/32")
	svcRule := findPrefix(t, out.Egress, "10.96.0.10/32")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 3306, EndPort: 3306}}, svcRule.Rules)
}

func TestCompilePod_EgressServiceNotAllowedWhenBackendNotAllowed(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	db := testPod("default", "db", "10.0.0.6", map[string]string{"app": "db"})
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.10",
			Selector:  map[string]string{"app": "db"},
			Ports:     []corev1.ServicePort{{Protocol: corev1.ProtocolTCP, Port: 3306, TargetPort: intstr.FromInt32(3306)}},
		},
	}
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "deny-egress"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To:    []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(3306)},
			}},
		},
	}
	api := testPod("default", "api", "10.0.0.7", map[string]string{"app": "api"})
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web, db, api},
		[]*networkingv1.NetworkPolicy{policy},
		[]*corev1.Service{svc},
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	for _, set := range out.Egress {
		require.NotEqual(t, netip.MustParsePrefix("10.96.0.10/32"), set.Prefix)
	}
}

func TestCompilePod_OverlappingPrefixesPropagateAncestorRules(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	client := testPod("default", "client", "10.1.2.3", map[string]string{"role": "frontend"})
	p1 := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "p1"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From:  []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(80)},
			}},
		},
	}
	p2 := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "p2"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "frontend"}}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(443)},
			}},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web, client},
		[]*networkingv1.NetworkPolicy{p1, p2},
		nil,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	// LPM lookup for 10.1.2.3 hits only the /32 entry, so it must include the /8's port 80 rule.
	peer := findPrefix(t, out.Ingress, "10.1.2.3/32")
	require.Contains(t, peer.Rules, PortRule{Protocol: ProtocolTCP, StartPort: 80, EndPort: 80})
	require.Contains(t, peer.Rules, PortRule{Protocol: ProtocolTCP, StartPort: 443, EndPort: 443})
}

func TestCompilePod_HostNetworkAndTerminatedPodsExcluded(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	host := testPod("default", "host", "10.0.0.9", map[string]string{"role": "frontend"})
	host.Spec.HostNetwork = true
	done := testPod("default", "done", "10.0.0.10", map[string]string{"role": "frontend"})
	done.Status.Phase = corev1.PodSucceeded
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "allow-frontend"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "frontend"}}}},
			}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web, host, done}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	for _, set := range out.Ingress {
		require.NotEqual(t, netip.MustParsePrefix("10.0.0.9/32"), set.Prefix)
		require.NotEqual(t, netip.MustParsePrefix("10.0.0.10/32"), set.Prefix)
	}
}

func TestCompilePod_PolicyTypesEgressOnlyDoesNotIsolateIngress(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "egress-only"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.20.0.0/16"}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(443)},
			}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	require.False(t, out.IngressIsolated)
	require.Empty(t, out.Ingress)
	require.True(t, out.EgressIsolated)
	findPrefix(t, out.Egress, "10.20.0.0/16")
}

func TestCompilePod_AnyPortForExplicitProtocol(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "udp-any"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: protoPtr(corev1.ProtocolUDP)}},
			}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	anyPrefix := findPrefix(t, out.Ingress, "0.0.0.0/0")
	require.Equal(t, []PortRule{{Protocol: ProtocolUDP}}, anyPrefix.Rules)
}

func TestCompilePod_RuleCap(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	ports := make([]networkingv1.NetworkPolicyPort, 0, MaxRulesPerPrefix+1)
	for p := 1; p <= MaxRulesPerPrefix+1; p++ {
		// Non-adjacent ports so compaction cannot merge them into ranges.
		ports = append(ports, *tcpPort(int32(1000 + 2*p)))
	}
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "too-many"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{Ports: ports}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web}, []*networkingv1.NetworkPolicy{policy}, nil)
	_, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.Error(t, err)
}

func TestCompilePod_CompactsAdjacentPorts(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	ports := make([]networkingv1.NetworkPolicyPort, 0, 10)
	for p := 1000; p <= 1009; p++ {
		ports = append(ports, *tcpPort(int32(p)))
	}
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "merge-ports"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{Ports: ports}},
		},
	}
	snap := NewSnapshot([]*corev1.Namespace{testNamespace("default", nil)}, []*corev1.Pod{web}, []*networkingv1.NetworkPolicy{policy}, nil)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	anyV4 := findPrefix(t, out.Ingress, "0.0.0.0/0")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 1000, EndPort: 1009}}, anyV4.Rules)
}

func TestCompilePod_IPv6SelectorsSelfAndIPBlock(t *testing.T) {
	web := testPod("default", "web", "fd00::5", map[string]string{"app": "web"})
	// Dual-stack Pod gets both prefixes when selected as a peer.
	clientStatusIPs := []corev1.PodIP{{IP: "10.0.0.6"}, {IP: "fd00::6"}}
	client := testPod("default", "client", "10.0.0.6", map[string]string{"role": "frontend"})
	client.Status.PodIPs = clientStatusIPs
	ipv6Client := testPod("default", "client6", "fd00::7", map[string]string{"role": "ipv6"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "v6"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "frontend"}}}},
					Ports: []networkingv1.NetworkPolicyPort{*tcpPort(8080)},
				},
				{
					From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "ipv6"}}}},
					Ports: []networkingv1.NetworkPolicyPort{*tcpPort(8443)},
				},
				{
					From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{
						CIDR:   "2001:db8::/32",
						Except: []string{"2001:db8:1::/48"},
					}}},
					Ports: []networkingv1.NetworkPolicyPort{*tcpPort(443)},
				},
			},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web, client, ipv6Client},
		[]*networkingv1.NetworkPolicy{policy},
		nil,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("fd00::5"))
	require.NoError(t, err)
	require.True(t, out.IngressIsolated)
	self := findPrefix(t, out.Ingress, "fd00::5/128")
	require.Equal(t, []PortRule{{Protocol: ProtocolAny}}, self.Rules)
	findPrefix(t, out.Ingress, "10.0.0.6/32")
	findPrefix(t, out.Ingress, "fd00::6/128")
	v6Peer := findPrefix(t, out.Ingress, "fd00::7/128")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 8443, EndPort: 8443}}, v6Peer.Rules)
	for _, set := range out.Ingress {
		require.False(t, set.Prefix.Contains(netip.MustParseAddr("2001:db8:1::1")), "excluded IPv6 /48 must not be allowed")
	}
	var allowedRemainder bool
	for _, set := range out.Ingress {
		if set.Prefix.Contains(netip.MustParseAddr("2001:db8:2::1")) {
			allowedRemainder = true
		}
	}
	require.True(t, allowedRemainder, "IPv6 ipBlock remainder must be allowed")
}

func TestCompilePod_IPv6EgressServiceClusterIPExpansion(t *testing.T) {
	web := testPod("default", "web", "fd00::5", map[string]string{"app": "web"})
	db := testPod("default", "db", "fd00::6", map[string]string{"app": "db"})
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db6"},
		Spec: corev1.ServiceSpec{
			ClusterIP:  "fd00:10:96::a",
			ClusterIPs: []string{"fd00:10:96::a"},
			Selector:   map[string]string{"app": "db"},
			Ports:      []corev1.ServicePort{{Protocol: corev1.ProtocolTCP, Port: 5432, TargetPort: intstr.FromInt32(5432)}},
		},
	}
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "allow-db6"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To:    []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}}},
				Ports: []networkingv1.NetworkPolicyPort{*tcpPort(5432)},
			}},
		},
	}
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web, db},
		[]*networkingv1.NetworkPolicy{policy},
		[]*corev1.Service{svc},
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("fd00::5"))
	require.NoError(t, err)
	svcRule := findPrefix(t, out.Egress, "fd00:10:96::a/128")
	require.Equal(t, []PortRule{{Protocol: ProtocolTCP, StartPort: 5432, EndPort: 5432}}, svcRule.Rules)
}

func TestFinalize_PrefixCap(t *testing.T) {
	rc := newRuleCollector()
	for i := 0; i <= MaxPrefixesPerDirection; i++ {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		rc.add(netip.PrefixFrom(addr, 32), PortRule{Protocol: ProtocolTCP, StartPort: 80, EndPort: 80})
	}
	_, err := rc.finalize()
	require.ErrorContains(t, err, "policy prefixes")
}

func TestCompilePod_NodeIPsAllowedForEgressOnly(t *testing.T) {
	web := testPod("default", "web", "10.0.0.5", map[string]string{"app": "web"})
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "deny-all"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}
	node4 := netip.MustParseAddr("10.0.0.1")
	node6 := netip.MustParseAddr("fd00::1")
	snap := NewSnapshot(
		[]*corev1.Namespace{testNamespace("default", nil)},
		[]*corev1.Pod{web},
		[]*networkingv1.NetworkPolicy{policy},
		nil,
		node4, node6,
	)
	out, err := snap.CompilePod(web, netip.MustParseAddr("10.0.0.5"))
	require.NoError(t, err)
	require.True(t, out.EgressIsolated)
	require.True(t, out.IngressIsolated)
	require.Equal(t, []PortRule{{Protocol: ProtocolAny}}, findPrefix(t, out.Egress, "10.0.0.1/32").Rules)
	require.Equal(t, []PortRule{{Protocol: ProtocolAny}}, findPrefix(t, out.Egress, "fd00::1/128").Rules)
	for _, set := range out.Ingress {
		require.NotEqual(t, netip.MustParsePrefix("10.0.0.1/32"), set.Prefix, "ingress node traffic is allowed via local-output mark, not static node IP rules")
		require.NotEqual(t, netip.MustParsePrefix("fd00::1/128"), set.Prefix)
	}
}
