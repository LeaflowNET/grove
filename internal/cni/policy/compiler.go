// Package policy implements grove-cni's eBPF NetworkPolicy engine: a pure Kubernetes
// networking.k8s.io/v1 NetworkPolicy compiler (L3/L4, IPv4 and IPv6) and a node-local eBPF
// enforcer that attaches TC programs to each Pod's host-side veth (gve*).
package policy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Wire protocol numbers stored in the BPF allow-list maps. 0 terminates a rule list.
const (
	ProtocolTCP             uint8 = 6
	ProtocolUDP             uint8 = 17
	ProtocolSCTP            uint8 = 132
	ProtocolAny             uint8 = 254
	MaxRulesPerPrefix             = 32
	MaxPrefixesPerDirection       = 4096
	MaxIPBlockExcept              = 1024
)

// PortRule is one allowed L4 tuple. StartPort == 0 matches any port for Protocol; EndPort == 0
// with StartPort != 0 matches the single StartPort; otherwise the inclusive [StartPort, EndPort]
// range matches.
type PortRule struct {
	Protocol  uint8
	StartPort uint16
	EndPort   uint16
}

// PrefixRuleSet is the allow-list for one peer IPv4/IPv6 prefix. The enforcer writes one entry per
// PrefixRuleSet into the per-pod LPM trie map for the prefix's address family.
type PrefixRuleSet struct {
	Prefix netip.Prefix
	Rules  []PortRule
}

// CompiledPod is the effective NetworkPolicy state for a single Pod. When a direction is
// isolated, traffic is denied unless it matches one of the prefix rule sets (or an established
// connection tracked in the conntrack map).
type CompiledPod struct {
	IngressIsolated bool
	EgressIsolated  bool
	Ingress         []PrefixRuleSet
	Egress          []PrefixRuleSet
}

type podInfo struct {
	pod    *corev1.Pod
	ips    []netip.Addr
	labels labels.Set
}

type serviceInfo struct {
	svc      *corev1.Service
	ips      []netip.Addr
	backends []podInfo
}

// Snapshot is an immutable indexed view of cluster networking state used to compile policies.
type Snapshot struct {
	namespaces        map[string]*corev1.Namespace
	nsLabels          map[string]labels.Set
	pods              []podInfo
	podsByNS          map[string][]podInfo
	policiesByNS      map[string][]*networkingv1.NetworkPolicy
	policySelectors   map[*networkingv1.NetworkPolicy]labels.Selector
	policySelectorErr map[*networkingv1.NetworkPolicy]error
	services          []serviceInfo
	nodeIPs           []netip.Addr

	compileMu    sync.Mutex
	compileCache map[string]compileCacheEntry
}

type compileCacheEntry struct {
	compiled CompiledPod
	err      error
}

// NewSnapshot builds an indexed compiler snapshot. Host-network and IP-less/terminated Pods are
// excluded from peer resolution (host-network Pods are node traffic in Kubernetes NetworkPolicy
// semantics).
func NewSnapshot(
	namespaces []*corev1.Namespace,
	pods []*corev1.Pod,
	policies []*networkingv1.NetworkPolicy,
	services []*corev1.Service,
	nodeIPs ...netip.Addr,
) *Snapshot {
	s := &Snapshot{
		namespaces:        make(map[string]*corev1.Namespace, len(namespaces)),
		nsLabels:          make(map[string]labels.Set, len(namespaces)),
		podsByNS:          make(map[string][]podInfo),
		policiesByNS:      make(map[string][]*networkingv1.NetworkPolicy),
		policySelectors:   make(map[*networkingv1.NetworkPolicy]labels.Selector),
		policySelectorErr: make(map[*networkingv1.NetworkPolicy]error),
		compileCache:      make(map[string]compileCacheEntry),
	}
	for _, ns := range namespaces {
		if ns == nil || ns.Name == "" {
			continue
		}
		s.namespaces[ns.Name] = ns
		lbls := make(labels.Set, len(ns.Labels)+1)
		for k, v := range ns.Labels {
			lbls[k] = v
		}
		// The API server automatically sets this immutable label on every Namespace.
		lbls[corev1.LabelMetadataName] = ns.Name
		s.nsLabels[ns.Name] = lbls
	}
	for _, p := range pods {
		if p == nil || p.Spec.HostNetwork {
			continue
		}
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		ips := podIPs(p)
		if len(ips) == 0 {
			continue
		}
		info := podInfo{pod: p, ips: ips, labels: labels.Set(p.Labels)}
		s.pods = append(s.pods, info)
		s.podsByNS[p.Namespace] = append(s.podsByNS[p.Namespace], info)
	}
	for _, pol := range policies {
		if pol == nil {
			continue
		}
		s.policiesByNS[pol.Namespace] = append(s.policiesByNS[pol.Namespace], pol)
		sel, err := metav1.LabelSelectorAsSelector(&pol.Spec.PodSelector)
		if err != nil {
			s.policySelectorErr[pol] = err
		} else {
			s.policySelectors[pol] = sel
		}
	}
	seenNodeIP := make(map[netip.Addr]struct{}, len(nodeIPs))
	for _, raw := range nodeIPs {
		addr := raw.Unmap()
		if !addr.IsValid() || (!addr.Is4() && !addr.Is6()) {
			continue
		}
		if _, dup := seenNodeIP[addr]; dup {
			continue
		}
		seenNodeIP[addr] = struct{}{}
		s.nodeIPs = append(s.nodeIPs, addr)
	}
	for _, svc := range services {
		if svc == nil || len(svc.Spec.Selector) == 0 {
			continue
		}
		ips := serviceClusterIPs(svc)
		if len(ips) == 0 {
			continue
		}
		backends := serviceBackendsFor(svc, s.podsByNS[svc.Namespace])
		if len(backends) == 0 {
			continue
		}
		s.services = append(s.services, serviceInfo{svc: svc, ips: ips, backends: backends})
	}
	return s
}

// CompilePod resolves every NetworkPolicy selecting pod in its namespace into concrete peer IP
// prefixes and port rules. selfIP is the Pod's leased IP (it may be empty in the Pod API object
// during CNI ADD); traffic to the Pod itself is always allowed once isolation applies.
func (s *Snapshot) CompilePod(pod *corev1.Pod, selfIP netip.Addr) (CompiledPod, error) {
	if s == nil || pod == nil {
		return CompiledPod{}, errors.New("policy: nil snapshot or pod")
	}
	podLabels := labels.Set(pod.Labels)
	selected := make([]*networkingv1.NetworkPolicy, 0)
	for _, pol := range s.policiesByNS[pod.Namespace] {
		if err, bad := s.policySelectorErr[pol]; bad {
			return CompiledPod{}, fmt.Errorf("policy %s/%s podSelector: %w", pol.Namespace, pol.Name, err)
		}
		if s.policySelectors[pol].Matches(podLabels) {
			selected = append(selected, pol)
		}
	}

	key := compileCacheKey(pod, selected)
	s.compileMu.Lock()
	cached, ok := s.compileCache[key]
	s.compileMu.Unlock()
	if ok {
		if cached.err != nil {
			return CompiledPod{}, cached.err
		}
		return addSelfRules(cached.compiled, selfIP, pod), nil
	}

	compiled, err := s.compileTemplate(pod, selected)
	s.compileMu.Lock()
	s.compileCache[key] = compileCacheEntry{compiled: compiled, err: err}
	s.compileMu.Unlock()
	if err != nil {
		return CompiledPod{}, err
	}
	return addSelfRules(compiled, selfIP, pod), nil
}

func compileCacheKey(pod *corev1.Pod, selected []*networkingv1.NetworkPolicy) string {
	var b strings.Builder
	b.WriteString(pod.Namespace)
	b.WriteByte('|')
	namedIngressPort := false
	for _, pol := range selected {
		b.WriteString(pol.Name)
		b.WriteByte('@')
		b.WriteString(string(pol.UID))
		b.WriteByte('#')
		b.WriteString(pol.ResourceVersion)
		b.WriteByte(';')
		for i := range pol.Spec.Ingress {
			for j := range pol.Spec.Ingress[i].Ports {
				p := pol.Spec.Ingress[i].Ports[j].Port
				if p != nil && p.Type == intstr.String {
					namedIngressPort = true
				}
			}
		}
	}
	if namedIngressPort {
		// Named ingress ports resolve against the target Pod's container port names.
		b.WriteByte('|')
		b.WriteString(podNamedPortSignature(pod))
	}
	return b.String()
}

func podNamedPortSignature(pod *corev1.Pod) string {
	if pod == nil {
		return ""
	}
	parts := make([]string, 0)
	collect := func(containers []corev1.Container) {
		for i := range containers {
			for _, cp := range containers[i].Ports {
				if cp.Name == "" {
					continue
				}
				parts = append(parts, fmt.Sprintf("%s/%s/%d", cp.Name, cp.Protocol, cp.ContainerPort))
			}
		}
	}
	collect(pod.Spec.Containers)
	collect(pod.Spec.InitContainers)
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (s *Snapshot) compileTemplate(pod *corev1.Pod, selected []*networkingv1.NetworkPolicy) (CompiledPod, error) {
	c := &compileCtx{
		snap:  s,
		sels:  make(map[*metav1.LabelSelector]labels.Selector),
		nsSel: make(map[*metav1.LabelSelector]map[string]bool),
	}
	var out CompiledPod
	ingress := newRuleCollector()
	egress := newRuleCollector()

	for _, pol := range selected {
		isolateIngress, isolateEgress := effectivePolicyTypes(&pol.Spec)
		if isolateIngress {
			out.IngressIsolated = true
			for i := range pol.Spec.Ingress {
				if err := c.compileIngressRule(pol.Namespace, &pol.Spec.Ingress[i], pod, ingress); err != nil {
					return CompiledPod{}, err
				}
			}
		}
		if isolateEgress {
			out.EgressIsolated = true
			for i := range pol.Spec.Egress {
				if err := c.compileEgressRule(pol.Namespace, &pol.Spec.Egress[i], egress); err != nil {
					return CompiledPod{}, err
				}
			}
		}
	}

	// Kubernetes semantics: traffic to the node where the Pod runs is always allowed. Traffic from
	// the node to the Pod is identified by the nftables local-output skb mark in the eBPF ingress
	// program (so SNATed NodePort traffic is not accidentally exempt); Pod -> node egress is added
	// here as explicit node IP prefix allow rules.
	if out.EgressIsolated {
		for _, nodeIP := range s.nodeIPs {
			egress.add(netip.PrefixFrom(nodeIP, nodeIP.BitLen()).Masked(), PortRule{Protocol: ProtocolAny})
		}
	}
	// Pre-DNAT egress enforcement sees Service ClusterIPs rather than backend Pod IPs. For every
	// Service whose current backends are all allowed by the compiled egress rules on the resolved
	// target port, also allow the ClusterIP on the Service port.
	if out.EgressIsolated {
		s.expandEgressServices(egress)
	}

	var err error
	if out.Ingress, err = ingress.finalize(); err != nil {
		return CompiledPod{}, fmt.Errorf("ingress rules: %w", err)
	}
	if out.Egress, err = egress.finalize(); err != nil {
		return CompiledPod{}, fmt.Errorf("egress rules: %w", err)
	}
	return out, nil
}

func addSelfRules(base CompiledPod, selfIP netip.Addr, pod *corev1.Pod) CompiledPod {
	selfSet := make(map[netip.Addr]struct{})
	if selfIP.IsValid() {
		selfSet[selfIP.Unmap()] = struct{}{}
	}
	for _, ip := range podIPs(pod) {
		selfSet[ip] = struct{}{}
	}
	if len(selfSet) == 0 {
		return base
	}
	out := base
	if out.IngressIsolated {
		out.Ingress = addSelfPrefixes(base.Ingress, selfSet)
	}
	if out.EgressIsolated {
		out.Egress = addSelfPrefixes(base.Egress, selfSet)
	}
	return out
}

func addSelfPrefixes(base []PrefixRuleSet, selfSet map[netip.Addr]struct{}) []PrefixRuleSet {
	out := make([]PrefixRuleSet, len(base), len(base)+len(selfSet))
	copy(out, base)
	addrs := make([]netip.Addr, 0, len(selfSet))
	for addr := range selfSet {
		addrs = append(addrs, addr)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Compare(addrs[j]) < 0 })
	anyRule := []PortRule{{Protocol: ProtocolAny}}
	for _, addr := range addrs {
		prefix := netip.PrefixFrom(addr, addr.BitLen()).Masked()
		found := false
		for i := range out {
			if out[i].Prefix == prefix {
				out[i] = PrefixRuleSet{Prefix: prefix, Rules: anyRule}
				found = true
				break
			}
		}
		if !found {
			out = append(out, PrefixRuleSet{Prefix: prefix, Rules: anyRule})
		}
	}
	return out
}

type compileCtx struct {
	snap  *Snapshot
	sels  map[*metav1.LabelSelector]labels.Selector
	nsSel map[*metav1.LabelSelector]map[string]bool
}

func (c *compileCtx) selector(sel *metav1.LabelSelector) (labels.Selector, error) {
	if cached, ok := c.sels[sel]; ok {
		return cached, nil
	}
	parsed, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return nil, err
	}
	c.sels[sel] = parsed
	return parsed, nil
}

func (c *compileCtx) namespaceMatches(sel *metav1.LabelSelector) (map[string]bool, error) {
	if m, ok := c.nsSel[sel]; ok {
		return m, nil
	}
	parsed, err := c.selector(sel)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool)
	for name, lbls := range c.snap.nsLabels {
		if parsed.Matches(lbls) {
			m[name] = true
		}
	}
	c.nsSel[sel] = m
	return m, nil
}

func effectivePolicyTypes(spec *networkingv1.NetworkPolicySpec) (ingress, egress bool) {
	if len(spec.PolicyTypes) == 0 {
		return true, len(spec.Egress) > 0
	}
	for _, t := range spec.PolicyTypes {
		switch t {
		case networkingv1.PolicyTypeIngress:
			ingress = true
		case networkingv1.PolicyTypeEgress:
			egress = true
		}
	}
	return ingress, egress
}

func (c *compileCtx) compileIngressRule(policyNS string, rule *networkingv1.NetworkPolicyIngressRule, targetPod *corev1.Pod, out *ruleCollector) error {
	portRules := resolvePortRules(rule.Ports, targetPod)
	if len(portRules) == 0 {
		return nil
	}
	if len(rule.From) == 0 {
		for _, p := range allPrefixes() {
			out.add(p, portRules...)
		}
		return nil
	}
	for i := range rule.From {
		peer := &rule.From[i]
		if peer.IPBlock != nil {
			prefixes, err := ipBlockPrefixes(peer.IPBlock)
			if err != nil {
				return err
			}
			for _, p := range prefixes {
				out.add(p, portRules...)
			}
			continue
		}
		pods, err := c.resolvePeerPods(policyNS, peer)
		if err != nil {
			return err
		}
		for _, pp := range pods {
			for _, addr := range pp.ips {
				out.add(netip.PrefixFrom(addr, addr.BitLen()).Masked(), portRules...)
			}
		}
	}
	return nil
}

func (c *compileCtx) compileEgressRule(policyNS string, rule *networkingv1.NetworkPolicyEgressRule, out *ruleCollector) error {
	if len(rule.To) == 0 {
		portRules := resolvePortRules(rule.Ports, nil)
		if len(portRules) > 0 {
			for _, p := range allPrefixes() {
				out.add(p, portRules...)
			}
		}
		return nil
	}
	for i := range rule.To {
		peer := &rule.To[i]
		if peer.IPBlock != nil {
			portRules := resolvePortRules(rule.Ports, nil)
			if len(portRules) == 0 {
				continue
			}
			prefixes, err := ipBlockPrefixes(peer.IPBlock)
			if err != nil {
				return err
			}
			for _, p := range prefixes {
				out.add(p, portRules...)
			}
			continue
		}
		pods, err := c.resolvePeerPods(policyNS, peer)
		if err != nil {
			return err
		}
		for _, pp := range pods {
			portRules := resolvePortRules(rule.Ports, pp.pod)
			if len(portRules) == 0 {
				continue
			}
			for _, addr := range pp.ips {
				out.add(netip.PrefixFrom(addr, addr.BitLen()).Masked(), portRules...)
			}
		}
	}
	return nil
}

func allPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		netip.PrefixFrom(netip.IPv6Unspecified(), 0),
	}
}

func (c *compileCtx) resolvePeerPods(policyNS string, peer *networkingv1.NetworkPolicyPeer) ([]podInfo, error) {
	allowedNS := map[string]bool{policyNS: true}
	if peer.NamespaceSelector != nil {
		var err error
		allowedNS, err = c.namespaceMatches(peer.NamespaceSelector)
		if err != nil {
			return nil, fmt.Errorf("namespaceSelector: %w", err)
		}
	}
	var podSel labels.Selector
	if peer.PodSelector != nil {
		var err error
		podSel, err = c.selector(peer.PodSelector)
		if err != nil {
			return nil, fmt.Errorf("podSelector: %w", err)
		}
	}
	nsNames := make([]string, 0, len(allowedNS))
	for ns := range allowedNS {
		if len(c.snap.podsByNS[ns]) > 0 {
			nsNames = append(nsNames, ns)
		}
	}
	sort.Strings(nsNames)
	out := make([]podInfo, 0)
	for _, ns := range nsNames {
		for _, pp := range c.snap.podsByNS[ns] {
			if podSel != nil && !podSel.Matches(pp.labels) {
				continue
			}
			out = append(out, pp)
		}
	}
	return out, nil
}

// resolvePortRules converts a rule's ports list into wire rules. When ports is empty, the rule
// matches all protocols and all ports. Named ports are resolved against targetPod; when targetPod
// is nil (e.g. ipBlock peers), named-port entries resolve to nothing.
func resolvePortRules(ports []networkingv1.NetworkPolicyPort, targetPod *corev1.Pod) []PortRule {
	if len(ports) == 0 {
		return []PortRule{{Protocol: ProtocolAny}}
	}
	seen := make(map[PortRule]struct{}, len(ports))
	for i := range ports {
		p := &ports[i]
		proto, ok := protocolNumber(p.Protocol, true)
		if !ok {
			continue
		}
		if p.Port == nil {
			seen[PortRule{Protocol: proto}] = struct{}{}
			continue
		}
		switch p.Port.Type {
		case intstr.Int:
			port := p.Port.IntValue()
			if port < 1 || port > 65535 {
				continue
			}
			start := uint16(port)
			end := start
			if p.EndPort != nil && *p.EndPort > int32(port) && *p.EndPort <= 65535 {
				end = uint16(*p.EndPort)
			}
			seen[PortRule{Protocol: proto, StartPort: start, EndPort: end}] = struct{}{}
		case intstr.String:
			if p.EndPort != nil || targetPod == nil {
				continue
			}
			for _, port := range namedPortsOnPod(targetPod, p.Port.StrVal, proto) {
				seen[PortRule{Protocol: proto, StartPort: port, EndPort: port}] = struct{}{}
			}
		}
	}
	out := make([]PortRule, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	return compactPortRules(out)
}

func protocolNumber(p *corev1.Protocol, defaultTCP bool) (uint8, bool) {
	proto := corev1.ProtocolTCP
	if p != nil && *p != "" {
		proto = *p
	} else if !defaultTCP {
		return 0, false
	}
	switch proto {
	case corev1.ProtocolTCP:
		return ProtocolTCP, true
	case corev1.ProtocolUDP:
		return ProtocolUDP, true
	case corev1.ProtocolSCTP:
		return ProtocolSCTP, true
	default:
		return 0, false
	}
}

func namedPortsOnPod(pod *corev1.Pod, name string, proto uint8) []uint16 {
	if pod == nil || name == "" {
		return nil
	}
	seen := make(map[uint16]struct{})
	add := func(containers []corev1.Container) {
		for i := range containers {
			for _, cp := range containers[i].Ports {
				if cp.Name != name || cp.ContainerPort < 1 || cp.ContainerPort > 65535 {
					continue
				}
				p, ok := protocolNumber(&cp.Protocol, true)
				if !ok || p != proto {
					continue
				}
				seen[uint16(cp.ContainerPort)] = struct{}{}
			}
		}
	}
	add(pod.Spec.Containers)
	add(pod.Spec.InitContainers)
	if len(seen) == 0 {
		return nil
	}
	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

type ruleCollector struct {
	rules  map[netip.Prefix]map[PortRule]struct{}
	bitsV4 map[int]struct{}
	bitsV6 map[int]struct{}
}

func newRuleCollector() *ruleCollector {
	return &ruleCollector{
		rules:  make(map[netip.Prefix]map[PortRule]struct{}),
		bitsV4: make(map[int]struct{}),
		bitsV6: make(map[int]struct{}),
	}
}

func (rc *ruleCollector) add(prefix netip.Prefix, rules ...PortRule) {
	if !prefix.IsValid() {
		return
	}
	prefix = prefix.Masked()
	set := rc.rules[prefix]
	if set == nil {
		set = make(map[PortRule]struct{})
		rc.rules[prefix] = set
	}
	if prefix.Addr().Is4() {
		rc.bitsV4[prefix.Bits()] = struct{}{}
	} else {
		rc.bitsV6[prefix.Bits()] = struct{}{}
	}
	for _, r := range rules {
		set[r] = struct{}{}
	}
}

func (rc *ruleCollector) sortedBits(addr netip.Addr) []int {
	src := rc.bitsV6
	if addr.Is4() {
		src = rc.bitsV4
	}
	out := make([]int, 0, len(src))
	for bits := range src {
		out = append(out, bits)
	}
	sort.Ints(out)
	return out
}

// allows evaluates the union of rules on every ancestor prefix covering ip, checking only prefix
// lengths that actually exist in the collector.
func (rc *ruleCollector) allows(ip netip.Addr, proto uint8, port uint16) bool {
	if !ip.IsValid() || len(rc.rules) == 0 {
		return false
	}
	addr := ip.Unmap()
	maxBits := addr.BitLen()
	for _, bits := range rc.sortedBits(addr) {
		if bits > maxBits {
			continue
		}
		set, ok := rc.rules[prefixFromAddrBits(addr, bits)]
		if !ok {
			continue
		}
		for r := range set {
			if portRuleAllows(r, proto, port) {
				return true
			}
		}
	}
	return false
}

func portRuleAllows(r PortRule, proto uint8, port uint16) bool {
	if r.Protocol != ProtocolAny && r.Protocol != proto {
		return false
	}
	if r.StartPort == 0 {
		return true
	}
	if port == r.StartPort {
		return true
	}
	return r.EndPort > r.StartPort && port > r.StartPort && port <= r.EndPort
}

// compactPortRules merges duplicate/overlapping/adjacent port ranges per protocol and collapses
// any-port rules. This keeps the fixed-size BPF rule array small under stacked policies.
func compactPortRules(rules []PortRule) []PortRule {
	byProto := make(map[uint8][]PortRule, len(rules))
	for _, r := range rules {
		if r.Protocol == 0 {
			continue
		}
		byProto[r.Protocol] = append(byProto[r.Protocol], r)
	}
	out := make([]PortRule, 0, len(rules))
	for proto, list := range byProto {
		anyPort := false
		intervals := make([][2]uint32, 0, len(list))
		for _, r := range list {
			if r.StartPort == 0 {
				anyPort = true
				break
			}
			start := uint32(r.StartPort)
			end := uint32(r.EndPort)
			if end == 0 || end < start {
				end = start
			}
			intervals = append(intervals, [2]uint32{start, end})
		}
		if anyPort {
			out = append(out, PortRule{Protocol: proto})
			continue
		}
		sort.Slice(intervals, func(i, j int) bool {
			if intervals[i][0] != intervals[j][0] {
				return intervals[i][0] < intervals[j][0]
			}
			return intervals[i][1] < intervals[j][1]
		})
		merged := make([][2]uint32, 0, len(intervals))
		for _, iv := range intervals {
			if len(merged) == 0 || iv[0] > merged[len(merged)-1][1]+1 {
				merged = append(merged, iv)
				continue
			}
			if iv[1] > merged[len(merged)-1][1] {
				merged[len(merged)-1][1] = iv[1]
			}
		}
		for _, iv := range merged {
			out = append(out, PortRule{Protocol: proto, StartPort: uint16(iv[0]), EndPort: uint16(iv[1])})
		}
	}
	// ProtocolAny with any port absorbs every protocol-specific rule.
	for _, r := range out {
		if r.Protocol == ProtocolAny && r.StartPort == 0 {
			return []PortRule{r}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		if out[i].StartPort != out[j].StartPort {
			return out[i].StartPort < out[j].StartPort
		}
		return out[i].EndPort < out[j].EndPort
	})
	return out
}

// finalize propagates ancestor prefix rules into every more-specific prefix so a single LPM trie
// lookup yields the union of all overlapping allow rules, compacts port rules, then validates the
// per-prefix rule cap and per-direction prefix cap.
func (rc *ruleCollector) finalize() ([]PrefixRuleSet, error) {
	if len(rc.rules) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(rc.rules))
	for p := range rc.rules {
		prefixes = append(prefixes, p)
	}
	if len(prefixes) > MaxPrefixesPerDirection {
		return nil, fmt.Errorf("direction has %d policy prefixes (max %d)", len(prefixes), MaxPrefixesPerDirection)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if c := prefixes[i].Addr().Compare(prefixes[j].Addr()); c != 0 {
			return c < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	out := make([]PrefixRuleSet, 0, len(prefixes))
	bitsV4 := rc.sortedBits(netip.IPv4Unspecified())
	bitsV6 := rc.sortedBits(netip.IPv6Unspecified())
	for _, p := range prefixes {
		union := make(map[PortRule]struct{})
		// All ancestors of p are on the single path from its root; check only prefix lengths
		// that exist in this collector.
		bitsList := bitsV6
		if p.Addr().Is4() {
			bitsList = bitsV4
		}
		for _, bits := range bitsList {
			if bits > p.Bits() {
				break
			}
			anc := prefixFromAddrBits(p.Addr(), bits)
			for r := range rc.rules[anc] {
				union[r] = struct{}{}
			}
		}
		rules := make([]PortRule, 0, len(union))
		for r := range union {
			rules = append(rules, r)
		}
		rules = compactPortRules(rules)
		if len(rules) > MaxRulesPerPrefix {
			return nil, fmt.Errorf("prefix %s has %d port/protocol rules (max %d)", p, len(rules), MaxRulesPerPrefix)
		}
		out = append(out, PrefixRuleSet{Prefix: p, Rules: rules})
	}
	return out, nil
}

func (s *Snapshot) expandEgressServices(rc *ruleCollector) {
	if len(rc.rules) == 0 {
		return
	}
	for _, info := range s.services {
		svc := info.svc
		if len(info.backends) == 0 || len(info.ips) == 0 {
			continue
		}
		for i := range svc.Spec.Ports {
			sp := &svc.Spec.Ports[i]
			if sp.Port < 1 || sp.Port > 65535 {
				continue
			}
			proto, ok := protocolNumber(&sp.Protocol, true)
			if !ok {
				continue
			}
			targetPorts := make([]uint16, 0, len(info.backends))
			allResolved := true
			for _, b := range info.backends {
				tp, ok := serviceTargetPort(b.pod, sp, proto)
				if !ok {
					allResolved = false
					break
				}
				targetPorts = append(targetPorts, tp)
			}
			if !allResolved {
				continue
			}
			for _, clusterIP := range info.ips {
				if rc.allows(clusterIP, proto, uint16(sp.Port)) {
					continue
				}
				allowed := true
				for j, b := range info.backends {
					backendIP, hasFamily := podIPForFamily(b, clusterIP.Is6())
					if !hasFamily || !rc.allows(backendIP, proto, targetPorts[j]) {
						allowed = false
						break
					}
				}
				if !allowed {
					continue
				}
				rc.add(netip.PrefixFrom(clusterIP, clusterIP.BitLen()).Masked(), PortRule{
					Protocol:  proto,
					StartPort: uint16(sp.Port),
					EndPort:   uint16(sp.Port),
				})
			}
		}
	}
}

func serviceBackendsFor(svc *corev1.Service, pods []podInfo) []podInfo {
	if svc == nil || len(svc.Spec.Selector) == 0 || len(pods) == 0 {
		return nil
	}
	out := make([]podInfo, 0)
	for _, pp := range pods {
		match := true
		for k, v := range svc.Spec.Selector {
			if pp.labels[k] != v {
				match = false
				break
			}
		}
		if match {
			out = append(out, pp)
		}
	}
	return out
}

func serviceClusterIPs(svc *corev1.Service) []netip.Addr {
	if svc == nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.EqualFold(raw, "None") {
			return
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if !addr.Is4() && !addr.Is6() {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	for _, raw := range svc.Spec.ClusterIPs {
		add(raw)
	}
	add(svc.Spec.ClusterIP)
	return out
}

func serviceTargetPort(pod *corev1.Pod, sp *corev1.ServicePort, proto uint8) (uint16, bool) {
	switch sp.TargetPort.Type {
	case intstr.String:
		if sp.TargetPort.StrVal == "" {
			if sp.Port < 1 || sp.Port > 65535 {
				return 0, false
			}
			return uint16(sp.Port), true
		}
		ports := namedPortsOnPod(pod, sp.TargetPort.StrVal, proto)
		if len(ports) == 0 {
			return 0, false
		}
		return ports[0], true
	case intstr.Int:
		if sp.TargetPort.IntVal > 0 {
			if sp.TargetPort.IntVal > 65535 {
				return 0, false
			}
			return uint16(sp.TargetPort.IntVal), true
		}
		if sp.Port < 1 || sp.Port > 65535 {
			return 0, false
		}
		return uint16(sp.Port), true
	default:
		return 0, false
	}
}

func podIPs(pod *corev1.Pod) []netip.Addr {
	if pod == nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if !addr.Is4() && !addr.Is6() {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	for _, ip := range pod.Status.PodIPs {
		add(ip.IP)
	}
	add(pod.Status.PodIP)
	return out
}

func podIPForFamily(info podInfo, wantV6 bool) (netip.Addr, bool) {
	for _, ip := range info.ips {
		if wantV6 && ip.Is6() && !ip.Is4In6() {
			return ip, true
		}
		if !wantV6 && ip.Is4() {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func ipBlockPrefixes(block *networkingv1.IPBlock) ([]netip.Prefix, error) {
	if block == nil {
		return nil, nil
	}
	cidr, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		return nil, nil
	}
	cidr = cidr.Masked()
	if len(block.Except) > MaxIPBlockExcept {
		return nil, fmt.Errorf("ipBlock %s has %d except entries (max %d)", cidr, len(block.Except), MaxIPBlockExcept)
	}
	excepts := make([]netip.Prefix, 0, len(block.Except))
	for _, raw := range block.Except {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() != cidr.Addr().Is4() {
			continue
		}
		excepts = append(excepts, p)
	}
	result := []netip.Prefix{cidr}
	for _, ex := range excepts {
		next := make([]netip.Prefix, 0, len(result)+4)
		for _, cur := range result {
			next = append(next, subtractPrefix(cur, ex)...)
		}
		result = next
		if len(result) > MaxPrefixesPerDirection {
			return nil, fmt.Errorf("ipBlock %s except expansion exceeds %d prefixes", cidr, MaxPrefixesPerDirection)
		}
	}
	return result, nil
}

func subtractPrefix(cur, ex netip.Prefix) []netip.Prefix {
	if !cur.Overlaps(ex) {
		return []netip.Prefix{cur}
	}
	if ex.Bits() <= cur.Bits() && ex.Contains(cur.Addr()) {
		return nil
	}
	if cur.Bits() >= cur.Addr().BitLen() {
		return []netip.Prefix{cur}
	}
	left, right := splitPrefix(cur)
	out := subtractPrefix(left, ex)
	out = append(out, subtractPrefix(right, ex)...)
	return out
}

func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	half := bits + 1
	if p.Addr().Is4() {
		a := p.Addr().As4()
		v := binary.BigEndian.Uint32(a[:])
		right := v | (uint32(1) << (32 - half))
		return prefixFromAddrBits(p.Addr(), half), prefixFromUint32(right, half)
	}
	a := p.Addr().As16()
	r := a
	r[(half-1)/8] |= 1 << (7 - uint((half-1)%8))
	return prefixFromAddrBits(p.Addr(), half), netip.PrefixFrom(netip.AddrFrom16(r), half).Masked()
}

func prefixFromUint32(v uint32, bits int) netip.Prefix {
	if bits < 0 {
		bits = 0
	}
	if bits > 32 {
		bits = 32
	}
	if bits == 0 {
		v = 0
	} else {
		v &= ^uint32(0) << (32 - bits)
	}
	a := [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	return netip.PrefixFrom(netip.AddrFrom4(a), bits)
}

func prefixFromAddrBits(addr netip.Addr, bits int) netip.Prefix {
	addr = addr.Unmap()
	if addr.Is4() {
		a := addr.As4()
		return prefixFromUint32(binary.BigEndian.Uint32(a[:]), bits)
	}
	if bits < 0 {
		bits = 0
	}
	if bits > 128 {
		bits = 128
	}
	a := addr.As16()
	out := a
	full := bits / 8
	rem := bits % 8
	for i := 0; i < 16; i++ {
		switch {
		case i < full:
			continue
		case i == full && rem != 0:
			out[i] &= byte(0xff) << (8 - rem)
		default:
			out[i] = 0
		}
	}
	return netip.PrefixFrom(netip.AddrFrom16(out), bits)
}
