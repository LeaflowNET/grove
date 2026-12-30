package main

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"

	"github.com/LeaflowNET/grove/internal/cni/ipam"
	"github.com/LeaflowNET/grove/internal/cni/policy"
	"github.com/LeaflowNET/grove/internal/cni/proto"
)

type fakeEnforcer struct {
	mu      sync.Mutex
	upserts map[string]policy.CompiledPod
	targets map[string]policy.PodTarget
	removed []string
	stats   policy.Stats
}

func newFakeEnforcer() *fakeEnforcer {
	return &fakeEnforcer{upserts: make(map[string]policy.CompiledPod), targets: make(map[string]policy.PodTarget)}
}

func (f *fakeEnforcer) UpsertPod(target policy.PodTarget, compiled policy.CompiledPod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upserts[target.HostVeth] = compiled
	f.targets[target.HostVeth] = target
	return nil
}
func (f *fakeEnforcer) RemovePod(hostVeth string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, hostVeth)
	delete(f.upserts, hostVeth)
	return nil
}
func (f *fakeEnforcer) ActivePodCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.upserts)
}
func (f *fakeEnforcer) Stats() policy.Stats { return f.stats }
func (f *fakeEnforcer) Close() error        { return nil }

func newTestPolicyManager(t *testing.T, objects []runtime.Object, synced bool) (*policyManager, *fakeEnforcer, *ipam.Pool, context.CancelFunc) {
	t.Helper()
	core := fake.NewSimpleClientset(objects...)
	factory := informers.NewSharedInformerFactoryWithOptions(core, 0, informers.WithTransform(slimPolicyObject))
	nsInf := factory.Core().V1().Namespaces()
	svcInf := factory.Core().V1().Services()
	podInf := factory.Core().V1().Pods()
	nodeInf := factory.Core().V1().Nodes()
	npInf := factory.Networking().V1().NetworkPolicies()

	pool, err := ipam.NewPool(ipam.Config{StatePath: filepath.Join(t.TempDir(), "state.json")})
	require.NoError(t, err)
	pool.SyncFromCR([]ipam.PoolAddress{{AddressID: "pad_1", IP: "10.0.0.5", CIDR: "10.0.0.0/24"}}, 4)

	enforcer := newFakeEnforcer()
	mgr := newPolicyManager(
		enforcer,
		pool,
		core,
		podInf.Lister(),
		nsInf.Lister(),
		svcInf.Lister(),
		nodeInf.Lister(),
		"test-node",
		npInf.Lister(),
		func() bool { return synced },
		nil,
	)
	ctx, cancel := context.WithCancel(context.Background())
	factory.Start(ctx.Done())
	require.True(t, cache.WaitForCacheSync(ctx.Done(),
		nsInf.Informer().HasSynced,
		svcInf.Informer().HasSynced,
		podInf.Informer().HasSynced,
		nodeInf.Informer().HasSynced,
		npInf.Informer().HasSynced,
	))
	return mgr, enforcer, pool, cancel
}

func testObjectsForPolicy() []runtime.Object {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "test-node"},
		Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
			{Type: corev1.NodeInternalIP, Address: "fd00::1"},
		}},
	}
	web := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web", UID: "uid-web", Labels: map[string]string{"app": "web"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status:     corev1.PodStatus{PodIP: "10.0.0.5"},
	}
	client := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "client", UID: "uid-client", Labels: map[string]string{"role": "frontend"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status:     corev1.PodStatus{PodIP: "10.0.0.6"},
	}
	port := intstr.FromInt32(8080)
	proto := corev1.ProtocolTCP
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "allow-frontend"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "frontend"}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &proto, Port: &port}},
			}},
		},
	}
	return []runtime.Object{ns, node, web, client, np}
}

func TestPolicyManager_EnsurePodCompilesSelectingPolicy(t *testing.T) {
	mgr, enforcer, _, cancel := newTestPolicyManager(t, testObjectsForPolicy(), true)
	defer cancel()

	err := mgr.EnsurePod(context.Background(), proto.AddRequest{
		PodNamespace: "default", PodName: "web", PodUID: "uid-web",
	}, ipam.Lease{IP: "10.0.0.5", HostVeth: "gveweb"}, "gveweb")
	require.NoError(t, err)

	compiled, ok := enforcer.upserts["gveweb"]
	require.True(t, ok)
	require.True(t, compiled.IngressIsolated)
	require.False(t, compiled.EgressIsolated)
	foundPeer := false
	for _, set := range compiled.Ingress {
		if set.Prefix == netip.MustParsePrefix("10.0.0.6/32") {
			foundPeer = true
			require.Equal(t, []policy.PortRule{{Protocol: policy.ProtocolTCP, StartPort: 8080, EndPort: 8080}}, set.Rules)
		}
	}
	require.True(t, foundPeer)
	require.Equal(t, netip.MustParseAddr("10.0.0.5"), enforcer.targets["gveweb"].PodIP)
}

func TestPolicyManager_EnsurePodUnselectedPodNoIsolation(t *testing.T) {
	objects := testObjectsForPolicy()
	other := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other", UID: "uid-other", Labels: map[string]string{"app": "other"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status:     corev1.PodStatus{PodIP: "10.0.0.7"},
	}
	objects = append(objects, other)
	mgr, enforcer, _, cancel := newTestPolicyManager(t, objects, true)
	defer cancel()

	err := mgr.EnsurePod(context.Background(), proto.AddRequest{
		PodNamespace: "default", PodName: "other", PodUID: "uid-other",
	}, ipam.Lease{IP: "10.0.0.7", HostVeth: "gveother"}, "gveother")
	require.NoError(t, err)
	require.NotContains(t, enforcer.upserts, "gveother", "unselected Pod must skip policy compilation and BPF programming entirely")
}

func TestSlimPolicyObjectsRetainDualStackFields(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "dual"},
		Status: corev1.PodStatus{
			PodIP:  "10.0.0.9",
			PodIPs: []corev1.PodIP{{IP: "10.0.0.9"}, {IP: "fd00::9"}},
		},
	}
	podObj, err := slimPolicyObject(pod)
	require.NoError(t, err)
	slimPod := podObj.(*corev1.Pod)
	require.Equal(t, []corev1.PodIP{{IP: "10.0.0.9"}, {IP: "fd00::9"}}, slimPod.Status.PodIPs)

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "dual"},
		Spec: corev1.ServiceSpec{
			ClusterIP:  "10.96.0.20",
			ClusterIPs: []string{"10.96.0.20", "fd00:10:96::20"},
			Selector:   map[string]string{"app": "dual"},
		},
	}
	svcObj, err := slimPolicyObject(svc)
	require.NoError(t, err)
	slimSvc := svcObj.(*corev1.Service)
	require.Equal(t, []string{"10.96.0.20", "fd00:10:96::20"}, slimSvc.Spec.ClusterIPs)
}

func TestPolicyManager_EnsurePodSkipsWhenCachesNotSynced(t *testing.T) {
	mgr, enforcer, _, cancel := newTestPolicyManager(t, testObjectsForPolicy(), false)
	defer cancel()

	err := mgr.EnsurePod(context.Background(), proto.AddRequest{
		PodNamespace: "default", PodName: "web", PodUID: "uid-web",
	}, ipam.Lease{IP: "10.0.0.5", HostVeth: "gveweb"}, "gveweb")
	require.NoError(t, err)
	require.Empty(t, enforcer.upserts)
}

func TestPolicyManager_ReconcileAppliesToActiveLeases(t *testing.T) {
	mgr, enforcer, pool, cancel := newTestPolicyManager(t, testObjectsForPolicy(), true)
	defer cancel()

	lease, err := pool.Allocate(context.Background(), proto.AddRequest{
		ContainerID: "cid-web", IfName: "eth0", PodNamespace: "default", PodName: "web", PodUID: "uid-web",
	})
	require.NoError(t, err)

	require.NoError(t, mgr.reconcile(context.Background()))
	compiled, ok := enforcer.upserts[lease.HostVeth]
	require.True(t, ok)
	require.True(t, compiled.IngressIsolated)
	require.Equal(t, netip.MustParseAddr("10.0.0.5"), enforcer.targets[lease.HostVeth].PodIP)

	mgr.RemovePod(lease.HostVeth)
	require.Contains(t, enforcer.removed, lease.HostVeth)
}
