package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"

	"github.com/LeaflowNET/grove/internal/cni/ipam"
	"github.com/LeaflowNET/grove/internal/cni/policy"
	"github.com/LeaflowNET/grove/internal/cni/proto"
)

const (
	policyReconcileDebounce = 150 * time.Millisecond
	policyReconcileTimeout  = 30 * time.Second
	policyResyncInterval    = 30 * time.Second
	policyRetryDelay        = 2 * time.Second
	policyMaxRetryDelay     = 30 * time.Second
	policyAddLookupTimeout  = 3 * time.Second
)

// policyManager compiles cluster NetworkPolicies for the node's local Pod leases and applies them
// to the eBPF enforcer. Compilation stays async (debounced event-driven reconcile) except on CNI
// ADD, where EnsurePod is synchronous so a newly created Pod never starts in default-allow.
type policyManager struct {
	enforcer   policy.Enforcer
	pool       *ipam.Pool
	core       kubernetes.Interface
	pods       corelisters.PodLister
	namespaces corelisters.NamespaceLister
	services   corelisters.ServiceLister
	nodes      corelisters.NodeLister
	nodeName   string
	policies   networkinglisters.NetworkPolicyLister
	cachesSync func() bool
	log        *slog.Logger

	triggerCh chan struct{}

	warnNotSyncedOnce sync.Once
	initialSweepDone  bool
	mu                sync.Mutex // serializes compile+enforcer updates between CNI ADD and reconcile
}

func newPolicyManager(
	enforcer policy.Enforcer,
	pool *ipam.Pool,
	core kubernetes.Interface,
	pods corelisters.PodLister,
	namespaces corelisters.NamespaceLister,
	services corelisters.ServiceLister,
	nodes corelisters.NodeLister,
	nodeName string,
	policies networkinglisters.NetworkPolicyLister,
	cachesSync func() bool,
	log *slog.Logger,
) *policyManager {
	if log == nil {
		log = slog.Default()
	}
	return &policyManager{
		enforcer:   enforcer,
		pool:       pool,
		core:       core,
		pods:       pods,
		namespaces: namespaces,
		services:   services,
		nodes:      nodes,
		nodeName:   strings.TrimSpace(nodeName),
		policies:   policies,
		cachesSync: cachesSync,
		log:        log,
		triggerCh:  make(chan struct{}, 1),
	}
}

// Trigger asks the reconcile loop to rerun after a short debounce window.
func (m *policyManager) Trigger() {
	if m == nil {
		return
	}
	select {
	case m.triggerCh <- struct{}{}:
	default:
	}
}

func (m *policyManager) cachesReady() bool {
	if m == nil {
		return false
	}
	if m.cachesSync != nil && !m.cachesSync() {
		return false
	}
	return true
}

// EnsurePod is called on CNI ADD after the Pod veth exists and before ADD returns.
func (m *policyManager) EnsurePod(ctx context.Context, req proto.AddRequest, lease ipam.Lease, hostVeth string) error {
	if m == nil || m.enforcer == nil {
		return nil
	}
	// Never brick Pod startup when policy informers have not synced yet (startup window or RBAC
	// rollout lag). Once caches are synced the policy engine enforces fail-closed.
	if !m.cachesReady() {
		m.warnNotSyncedOnce.Do(func() {
			m.log.WarnContext(ctx, "network policy caches not synced; allowing Pod without policy enforcement until informers sync")
		})
		return nil
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(lease.IP))
	if err != nil || (!ip.Is4() && !ip.Is6()) {
		return fmt.Errorf("network policy: invalid lease address %q", lease.IP)
	}
	pod := m.lookupPodForAdd(ctx, req)
	if pod == nil {
		// If no NetworkPolicy exists at all there is nothing to enforce; otherwise fail closed.
		if !m.hasAnyPolicies() {
			return nil
		}
		return fmt.Errorf("network policy: pod %s/%s not found", req.PodNamespace, req.PodName)
	}
	// Fast path for the overwhelmingly common case: no policy in the Pod's namespace selects it,
	// so skip snapshot construction, compilation and enforcer work entirely.
	if !m.namespaceHasSelectingPolicy(pod) {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	snap, err := m.buildSnapshot()
	if err != nil {
		return fmt.Errorf("network policy snapshot: %w", err)
	}
	compiled, err := snap.CompilePod(pod, ip)
	if err != nil {
		return fmt.Errorf("network policy compile: %w", err)
	}
	if err := m.enforcer.UpsertPod(policy.PodTarget{HostVeth: hostVeth, PodIP: ip}, compiled); err != nil {
		return fmt.Errorf("network policy apply: %w", err)
	}
	return nil
}

// RemovePod is called on CNI DEL and orphan lease GC after the lease has been released.
func (m *policyManager) RemovePod(hostVeth string) {
	if m == nil || m.enforcer == nil || strings.TrimSpace(hostVeth) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.enforcer.RemovePod(hostVeth); err != nil {
		m.log.Warn("failed removing NetworkPolicy state for pod", "host_veth", hostVeth, "error", err)
	}
}

func (m *policyManager) lookupPodForAdd(ctx context.Context, req proto.AddRequest) *corev1.Pod {
	ns := strings.TrimSpace(req.PodNamespace)
	name := strings.TrimSpace(req.PodName)
	if ns == "" || name == "" {
		return nil
	}
	uid := strings.TrimSpace(req.PodUID)
	if pod, err := m.pods.Pods(ns).Get(name); err == nil && pod != nil {
		if uid == "" || string(pod.UID) == "" || string(pod.UID) == uid {
			return pod
		}
	}
	if m.core == nil {
		return nil
	}
	getCtx, cancel := context.WithTimeout(ctx, policyAddLookupTimeout)
	defer cancel()
	pod, err := m.core.CoreV1().Pods(ns).Get(getCtx, name, metav1.GetOptions{})
	if err != nil || pod == nil {
		return nil
	}
	if uid != "" && string(pod.UID) != "" && string(pod.UID) != uid {
		return nil
	}
	return pod
}

func (m *policyManager) hasAnyPolicies() bool {
	if m.policies == nil {
		return false
	}
	list, err := m.policies.List(labels.Everything())
	return err == nil && len(list) > 0
}

func (m *policyManager) namespaceHasSelectingPolicy(pod *corev1.Pod) bool {
	if m.policies == nil || pod == nil {
		return false
	}
	list, err := m.policies.NetworkPolicies(pod.Namespace).List(labels.Everything())
	if err != nil || len(list) == 0 {
		return false
	}
	podLabels := labels.Set(pod.Labels)
	for _, pol := range list {
		if pol == nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&pol.Spec.PodSelector)
		if err != nil {
			// Be conservative: let the full compile path surface the error.
			return true
		}
		if sel.Matches(podLabels) {
			return true
		}
	}
	return false
}

func (m *policyManager) buildSnapshot() (*policy.Snapshot, error) {
	namespaces, err := m.namespaces.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	pods, err := m.pods.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	policies, err := m.policies.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	services, err := m.services.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	var nodeIPs []netip.Addr
	if m.nodes != nil && m.nodeName != "" {
		if node, err := m.nodes.Get(m.nodeName); err == nil && node != nil {
			nodeIPs = nodeAddresses(node)
		}
	}
	return policy.NewSnapshot(namespaces, pods, policies, services, nodeIPs...), nil
}

func nodeAddresses(node *corev1.Node) []netip.Addr {
	if node == nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	for _, addr := range node.Status.Addresses {
		if addr.Type != corev1.NodeInternalIP && addr.Type != corev1.NodeExternalIP {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(addr.Address))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() && !ip.Is6() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func (m *policyManager) reconcile(ctx context.Context) error {
	if m == nil || m.enforcer == nil || m.pool == nil {
		return nil
	}
	if !m.cachesReady() {
		return nil
	}
	// Fast path: no NetworkPolicy anywhere, no Pod currently isolated on this node, and the
	// initial stale-filter sweep has already completed.
	if m.initialSweepDone && !m.hasAnyPolicies() && m.enforcer.ActivePodCount() == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	snap, err := m.buildSnapshot()
	if err != nil {
		return fmt.Errorf("build snapshot: %w", err)
	}
	leases := m.pool.ActiveLeases()
	var firstErr error
	errCount := 0
	for _, lease := range leases {
		if strings.TrimSpace(lease.HostVeth) == "" || strings.TrimSpace(lease.IP) == "" {
			continue
		}
		pod, err := m.pods.Pods(lease.PodNamespace).Get(lease.PodName)
		if err != nil || pod == nil {
			continue
		}
		if lease.PodUID != "" && string(pod.UID) != "" && string(pod.UID) != lease.PodUID {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(lease.IP))
		if err != nil || (!ip.Is4() && !ip.Is6()) {
			continue
		}
		compiled, err := snap.CompilePod(pod, ip)
		if err != nil {
			errCount++
			m.log.Warn("grove-cni-agent network policy compile failed; applying fail-closed isolation",
				"pod", lease.PodNamespace+"/"+lease.PodName, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			// Fail closed instead of silently keeping an older, potentially more permissive policy.
			compiled = policy.CompiledPod{IngressIsolated: true, EgressIsolated: true}
		}
		target := policy.PodTarget{HostVeth: lease.HostVeth, PodIP: ip}
		if err := m.enforcer.UpsertPod(target, compiled); err != nil {
			errCount++
			m.log.Debug("grove-cni-agent network policy apply failed; will retry",
				"pod", lease.PodNamespace+"/"+lease.PodName, "host_veth", lease.HostVeth, "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr == nil {
		m.initialSweepDone = true
	}
	if firstErr != nil {
		return fmt.Errorf("reconcile %d pod(s) failed: %w", errCount, firstErr)
	}
	return nil
}

// Start runs the debounced event-driven reconcile loop until ctx is cancelled.
func (m *policyManager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(policyResyncInterval)
		defer ticker.Stop()
		var timer *time.Timer
		var timerC <-chan time.Time
		schedule := func(d time.Duration) {
			if timer == nil {
				timer = time.NewTimer(d)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(d)
			}
			timerC = timer.C
		}
		run := func() error {
			rctx, cancel := context.WithTimeout(ctx, policyReconcileTimeout)
			defer cancel()
			return m.reconcile(rctx)
		}
		backoff := policyRetryDelay
		for {
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-m.triggerCh:
				// Coalesce events into the first scheduled reconcile without extending the deadline;
				// reconcile reads the latest lister state when it runs, so this avoids debounce
				// starvation under continuous event streams.
				if timerC == nil {
					schedule(policyReconcileDebounce)
				}
			case <-timerC:
				timerC = nil
				if err := run(); err != nil && ctx.Err() == nil {
					m.log.WarnContext(ctx, "grove-cni-agent network policy reconcile failed; retrying", "backoff", backoff, "error", err)
					schedule(backoff)
					backoff *= 2
					if backoff > policyMaxRetryDelay {
						backoff = policyMaxRetryDelay
					}
				} else {
					backoff = policyRetryDelay
				}
			case <-ticker.C:
				if timerC == nil {
					schedule(time.Millisecond)
				}
			}
		}
	}()
}

// Close releases kernel map fds without detaching active TC filters (enforcement continues across
// agent restarts until the new agent reconciles and replaces the filters).
func (m *policyManager) Close() error {
	if m == nil || m.enforcer == nil {
		return nil
	}
	return m.enforcer.Close()
}

type policyMetricsHandler struct {
	enforcer policy.Enforcer
	ready    func() bool
}

func (h policyMetricsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	var st policy.Stats
	if h.enforcer != nil {
		st = h.enforcer.Stats()
	}
	ready := 0
	if h.ready != nil && h.ready() {
		ready = 1
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP grove_cni_network_policy_packets_total Packets evaluated by grove-cni eBPF NetworkPolicy.\n")
	fmt.Fprintf(w, "# TYPE grove_cni_network_policy_packets_total counter\n")
	fmt.Fprintf(w, "grove_cni_network_policy_packets_total{direction=\"ingress\",verdict=\"allowed\"} %d\n", st.IngressAllowed)
	fmt.Fprintf(w, "grove_cni_network_policy_packets_total{direction=\"ingress\",verdict=\"denied\"} %d\n", st.IngressDenied)
	fmt.Fprintf(w, "grove_cni_network_policy_packets_total{direction=\"egress\",verdict=\"allowed\"} %d\n", st.EgressAllowed)
	fmt.Fprintf(w, "grove_cni_network_policy_packets_total{direction=\"egress\",verdict=\"denied\"} %d\n", st.EgressDenied)
	fmt.Fprintf(w, "# HELP grove_cni_network_policy_engine_enabled Whether the NetworkPolicy engine is enabled.\n")
	fmt.Fprintf(w, "# TYPE grove_cni_network_policy_engine_enabled gauge\n")
	fmt.Fprintf(w, "grove_cni_network_policy_engine_enabled 1\n")
	fmt.Fprintf(w, "# HELP grove_cni_network_policy_engine_ready Whether the NetworkPolicy engine is initialized and synced.\n")
	fmt.Fprintf(w, "# TYPE grove_cni_network_policy_engine_ready gauge\n")
	fmt.Fprintf(w, "grove_cni_network_policy_engine_ready %d\n", ready)
}
