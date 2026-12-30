package policy

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func BenchmarkCompilePodLargeCluster(b *testing.B) {
	const (
		nsCount    = 10
		podsPerNS  = 200
		svcPerNS   = 20
		polPerNS   = 10
		egressPort = 8080
	)
	namespaces := make([]*corev1.Namespace, 0, nsCount)
	pods := make([]*corev1.Pod, 0, nsCount*podsPerNS)
	services := make([]*corev1.Service, 0, nsCount*svcPerNS)
	policies := make([]*networkingv1.NetworkPolicy, 0, nsCount*polPerNS)
	for n := 0; n < nsCount; n++ {
		nsName := fmt.Sprintf("ns-%d", n)
		namespaces = append(namespaces, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: nsName}})
		for p := 0; p < podsPerNS; p++ {
			pods = append(pods, &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: nsName,
					Name:      fmt.Sprintf("pod-%d", p),
					Labels:    map[string]string{"app": fmt.Sprintf("app-%d", p%20), "tier": "backend"},
				},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}}}}},
				Status: corev1.PodStatus{
					PodIP:  fmt.Sprintf("10.%d.%d.%d", n, p/250, p%250+1),
					PodIPs: []corev1.PodIP{{IP: fmt.Sprintf("10.%d.%d.%d", n, p/250, p%250+1)}, {IP: fmt.Sprintf("fd00:%x::%x", n, p+1)}},
				},
			})
		}
		for sn := 0; sn < svcPerNS; sn++ {
			services = append(services, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: fmt.Sprintf("svc-%d", sn)},
				Spec: corev1.ServiceSpec{
					ClusterIP:  fmt.Sprintf("10.96.%d.%d", n, sn+1),
					ClusterIPs: []string{fmt.Sprintf("10.96.%d.%d", n, sn+1), fmt.Sprintf("fd00:10:96:%x::%x", n, sn+1)},
					Selector:   map[string]string{"app": fmt.Sprintf("app-%d", sn%20), "tier": "backend"},
					Ports:      []corev1.ServicePort{{Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(8080)}},
				},
			})
		}
		for pn := 0; pn < polPerNS; pn++ {
			policies = append(policies, &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: fmt.Sprintf("pol-%d", pn)},
				Spec: networkingv1.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": fmt.Sprintf("app-%d", pn%20)}},
					PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
					Ingress: []networkingv1.NetworkPolicyIngressRule{{
						From: []networkingv1.NetworkPolicyPeer{{
							NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": nsName}},
							PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "backend"}},
						}},
						Ports: []networkingv1.NetworkPolicyPort{{Protocol: protoPtr(corev1.ProtocolTCP), Port: portPtr(intstr.FromInt32(egressPort))}},
					}},
					Egress: []networkingv1.NetworkPolicyEgressRule{{
						To: []networkingv1.NetworkPolicyPeer{{
							PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "backend"}},
						}},
						Ports: []networkingv1.NetworkPolicyPort{{Protocol: protoPtr(corev1.ProtocolTCP), Port: portPtr(intstr.FromInt32(8080))}},
					}},
				},
			})
		}
	}
	target := pods[0]
	snap := NewSnapshot(namespaces, pods, policies, services)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := snap.CompilePod(target, netip.MustParseAddr("10.0.0.1")); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPolicyManagerReconcileLargeCluster(b *testing.B) {
	// Rough end-to-end compile cost for 100 local Pods on a node in the same 2000-Pod cluster.
	const podsLocal = 100
	namespaces := []*corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "ns-0"}}}
	pods := make([]*corev1.Pod, 0, 2000)
	for p := 0; p < 2000; p++ {
		pods = append(pods, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ns-0",
				Name:      fmt.Sprintf("pod-%d", p),
				Labels:    map[string]string{"app": fmt.Sprintf("app-%d", p%20), "tier": "backend"},
			},
			Status: corev1.PodStatus{PodIP: fmt.Sprintf("10.0.%d.%d", p/250, p%250+1)},
		})
	}
	services := make([]*corev1.Service, 0, 200)
	for s := 0; s < 200; s++ {
		services = append(services, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-0", Name: fmt.Sprintf("svc-%d", s)},
			Spec: corev1.ServiceSpec{
				ClusterIP: fmt.Sprintf("10.96.0.%d", s+1),
				Selector:  map[string]string{"app": fmt.Sprintf("app-%d", s%20)},
				Ports:     []corev1.ServicePort{{Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(8080)}},
			},
		})
	}
	policies := make([]*networkingv1.NetworkPolicy, 0, 50)
	for p := 0; p < 50; p++ {
		policies = append(policies, &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-0", Name: fmt.Sprintf("p-%d", p)},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": fmt.Sprintf("app-%d", p%20)}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
				Egress: []networkingv1.NetworkPolicyEgressRule{{
					To: []networkingv1.NetworkPolicyPeer{{
						PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "backend"}},
					}},
					Ports: []networkingv1.NetworkPolicyPort{{Protocol: protoPtr(corev1.ProtocolTCP), Port: portPtr(intstr.FromInt32(8080))}},
				}},
			},
		})
	}
	snap := NewSnapshot(namespaces, pods, policies, services)
	// Warm up.
	if _, err := snap.CompilePod(pods[0], netip.MustParseAddr("10.0.0.1")); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	start := time.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for p := 0; p < podsLocal; p++ {
			ip := netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", p+1))
			if _, err := snap.CompilePod(pods[p], ip); err != nil {
				b.Fatal(err)
			}
		}
	}
	_ = start
	_ = context.Background
}
