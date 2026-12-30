package main

import (
	corev1 "k8s.io/api/core/v1"
)

// The policy informers watch cluster-wide namespaces/pods/services/networkpolicies. Trim each
// object to the fields the NetworkPolicy compiler needs so node memory does not scale with full
// Pod specs/annotations/status.

func slimPolicyObject(obj any) (any, error) {
	switch o := obj.(type) {
	case *corev1.Pod:
		return slimPolicyPod(o)
	case *corev1.Service:
		return slimPolicyService(o)
	case *corev1.Namespace:
		return slimPolicyNamespace(o)
	case *corev1.Node:
		return slimPolicyNode(o)
	default:
		return obj, nil
	}
}

func slimPolicyPod(obj any) (any, error) {
	p, ok := obj.(*corev1.Pod)
	if !ok || p == nil {
		return obj, nil
	}
	slim := &corev1.Pod{}
	slim.TypeMeta = p.TypeMeta
	slim.ObjectMeta = p.ObjectMeta
	slim.Annotations = nil
	slim.ManagedFields = nil
	slim.OwnerReferences = nil
	slim.Finalizers = nil
	slim.Spec = corev1.PodSpec{
		HostNetwork:    p.Spec.HostNetwork,
		NodeName:       p.Spec.NodeName,
		Containers:     slimContainers(p.Spec.Containers),
		InitContainers: slimContainers(p.Spec.InitContainers),
	}
	slim.Status = corev1.PodStatus{
		Phase:  p.Status.Phase,
		PodIP:  p.Status.PodIP,
		PodIPs: append([]corev1.PodIP(nil), p.Status.PodIPs...),
	}
	return slim, nil
}

func slimContainers(in []corev1.Container) []corev1.Container {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.Container, 0, len(in))
	for i := range in {
		c := corev1.Container{Name: in[i].Name}
		if len(in[i].Ports) > 0 {
			c.Ports = append([]corev1.ContainerPort(nil), in[i].Ports...)
		}
		out = append(out, c)
	}
	return out
}

func slimPolicyService(obj any) (any, error) {
	svc, ok := obj.(*corev1.Service)
	if !ok || svc == nil {
		return obj, nil
	}
	slim := &corev1.Service{}
	slim.TypeMeta = svc.TypeMeta
	slim.ObjectMeta = svc.ObjectMeta
	slim.Annotations = nil
	slim.ManagedFields = nil
	slim.OwnerReferences = nil
	slim.Finalizers = nil
	ports := make([]corev1.ServicePort, 0, len(svc.Spec.Ports))
	for i := range svc.Spec.Ports {
		sp := svc.Spec.Ports[i]
		ports = append(ports, corev1.ServicePort{
			Name:       sp.Name,
			Protocol:   sp.Protocol,
			Port:       sp.Port,
			TargetPort: sp.TargetPort,
		})
	}
	var sel map[string]string
	if len(svc.Spec.Selector) > 0 {
		sel = make(map[string]string, len(svc.Spec.Selector))
		for k, v := range svc.Spec.Selector {
			sel[k] = v
		}
	}
	slim.Spec = corev1.ServiceSpec{
		ClusterIP:  svc.Spec.ClusterIP,
		ClusterIPs: append([]string(nil), svc.Spec.ClusterIPs...),
		Selector:   sel,
		Ports:      ports,
	}
	return slim, nil
}

func slimPolicyNode(obj any) (any, error) {
	node, ok := obj.(*corev1.Node)
	if !ok || node == nil {
		return obj, nil
	}
	slim := &corev1.Node{}
	slim.TypeMeta = node.TypeMeta
	slim.ObjectMeta = node.ObjectMeta
	slim.Annotations = nil
	slim.ManagedFields = nil
	slim.OwnerReferences = nil
	slim.Finalizers = nil
	slim.Spec = corev1.NodeSpec{}
	addresses := make([]corev1.NodeAddress, 0, len(node.Status.Addresses))
	for _, addr := range node.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP || addr.Type == corev1.NodeExternalIP {
			addresses = append(addresses, addr)
		}
	}
	slim.Status = corev1.NodeStatus{Addresses: addresses}
	return slim, nil
}

func slimPolicyNamespace(obj any) (any, error) {
	ns, ok := obj.(*corev1.Namespace)
	if !ok || ns == nil {
		return obj, nil
	}
	slim := &corev1.Namespace{}
	slim.TypeMeta = ns.TypeMeta
	slim.ObjectMeta = ns.ObjectMeta
	slim.Annotations = nil
	slim.ManagedFields = nil
	slim.OwnerReferences = nil
	slim.Finalizers = nil
	slim.Spec = corev1.NamespaceSpec{}
	slim.Status = corev1.NamespaceStatus{}
	return slim, nil
}

// policyObjectsRelevantEqual reports whether two transformed objects differ only in fields that
// do not affect NetworkPolicy compilation (e.g. Pod status churn, Node heartbeat conditions).
func policyObjectsRelevantEqual(oldObj, newObj any) bool {
	switch oldV := oldObj.(type) {
	case *corev1.Pod:
		newP, ok := newObj.(*corev1.Pod)
		if !ok || oldV == nil || newP == nil {
			return false
		}
		if oldV.Namespace != newP.Namespace || oldV.Name != newP.Name || oldV.UID != newP.UID {
			return false
		}
		if !sameStringMap(oldV.Labels, newP.Labels) {
			return false
		}
		if oldV.Spec.HostNetwork != newP.Spec.HostNetwork || oldV.Spec.NodeName != newP.Spec.NodeName {
			return false
		}
		if oldV.Status.Phase != newP.Status.Phase || oldV.Status.PodIP != newP.Status.PodIP {
			return false
		}
		if len(oldV.Status.PodIPs) != len(newP.Status.PodIPs) {
			return false
		}
		for i := range oldV.Status.PodIPs {
			if oldV.Status.PodIPs[i].IP != newP.Status.PodIPs[i].IP {
				return false
			}
		}
		return podContainerPortsEqual(oldV.Spec.Containers, newP.Spec.Containers) &&
			podContainerPortsEqual(oldV.Spec.InitContainers, newP.Spec.InitContainers)
	case *corev1.Service:
		newS, ok := newObj.(*corev1.Service)
		if !ok || oldV == nil || newS == nil {
			return false
		}
		if oldV.Namespace != newS.Namespace || oldV.Name != newS.Name {
			return false
		}
		if oldV.Spec.ClusterIP != newS.Spec.ClusterIP || !sameStringSlice(oldV.Spec.ClusterIPs, newS.Spec.ClusterIPs) {
			return false
		}
		if !sameStringMap(oldV.Spec.Selector, newS.Spec.Selector) {
			return false
		}
		if len(oldV.Spec.Ports) != len(newS.Spec.Ports) {
			return false
		}
		for i := range oldV.Spec.Ports {
			a, b := oldV.Spec.Ports[i], newS.Spec.Ports[i]
			if a.Name != b.Name || a.Protocol != b.Protocol || a.Port != b.Port || a.TargetPort != b.TargetPort {
				return false
			}
		}
		return true
	case *corev1.Namespace:
		newN, ok := newObj.(*corev1.Namespace)
		if !ok || oldV == nil || newN == nil {
			return false
		}
		return oldV.Name == newN.Name && sameStringMap(oldV.Labels, newN.Labels)
	case *corev1.Node:
		newN, ok := newObj.(*corev1.Node)
		if !ok || oldV == nil || newN == nil {
			return false
		}
		if oldV.Name != newN.Name || len(oldV.Status.Addresses) != len(newN.Status.Addresses) {
			return false
		}
		for i := range oldV.Status.Addresses {
			if oldV.Status.Addresses[i] != newN.Status.Addresses[i] {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func sameStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func podContainerPortsEqual(a, b []corev1.Container) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i].Ports) != len(b[i].Ports) {
			return false
		}
		for j := range a[i].Ports {
			if a[i].Ports[j] != b[i].Ports[j] {
				return false
			}
		}
	}
	return true
}
