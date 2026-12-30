// Package ccm implements Leaflow Grove's Cloud Controller Manager reconciling Kubernetes
// node topology labels, dead-node garbage collection, Service type=LoadBalancer routing,
// and Pod-driven autoscaling through Grove's DataPlaneProxyService.
package ccm

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	dataplanev1 "github.com/LeaflowNET/grove/api/grove/dataplane/v1"
	"github.com/LeaflowNET/grove/api/grove/dataplane/v1/dataplanev1connect"
)

// NodeTopology summarizes authoritative cloud metadata for one Kubernetes worker node.
type NodeTopology struct {
	Exists       bool
	Running      bool
	ProviderID   string
	NetworkIP    string
	Labels       map[string]string
	ShouldDelete bool
}

// ServiceLoadBalancerInput captures a Kubernetes Service type=LoadBalancer spec.
type ServiceLoadBalancerInput struct {
	Namespace          string
	Name               string
	UID                string
	Mode               string
	Ports              []*dataplanev1.LoadBalancerPortSpec
	ReadyNodeNames     []string
	AllowedSourceCIDRs []string
	ProxyProtocol      bool
}

// Controller drives node topology sync and LoadBalancer reconciliation for one Grove cluster.
type Controller struct {
	clusterID string
	proxy     dataplanev1connect.DataPlaneProxyServiceClient
}

// NewController constructs a Grove CCM controller scoped to clusterID.
func NewController(clusterID string, proxy dataplanev1connect.DataPlaneProxyServiceClient) *Controller {
	return &Controller{clusterID: strings.TrimSpace(clusterID), proxy: proxy}
}

// ReconcileNode queries Grove central to verify cloud instance existence and populate standard K8s topology labels.
func (c *Controller) ReconcileNode(ctx context.Context, kubernetesNodeName string) (*NodeTopology, error) {
	resp, err := c.proxy.VerifyNodeInstance(ctx, connect.NewRequest(&dataplanev1.VerifyNodeInstanceRequest{
		ClusterId:          c.clusterID,
		KubernetesNodeName: strings.TrimSpace(kubernetesNodeName),
	}))
	if err != nil {
		return nil, err
	}
	msg := resp.Msg
	if !msg.GetExists() {
		return &NodeTopology{Exists: false, ShouldDelete: true}, nil
	}
	labels := map[string]string{
		"topology.kubernetes.io/region":    msg.GetRegionCode(),
		"topology.kubernetes.io/zone":      msg.GetAvailabilityZoneCode(),
		"node.kubernetes.io/instance-type": msg.GetInstanceTypeName(),
		"grove.leaflow.cloud/node-id":      msg.GetNodeId(),
	}
	return &NodeTopology{
		Exists:     true,
		Running:    msg.GetRunning(),
		ProviderID: msg.GetProviderId(),
		NetworkIP:  msg.GetNetworkIp(),
		Labels:     labels,
	}, nil
}

// ReconcileLoadBalancer syncs a Kubernetes LoadBalancer Service onto Fabric LoadBalancers via Grove central.
func (c *Controller) ReconcileLoadBalancer(ctx context.Context, in ServiceLoadBalancerInput) (string, []*dataplanev1.LoadBalancerPortSpec, error) {
	mode := strings.TrimSpace(in.Mode)
	if mode == "" {
		mode = "public"
	}
	req := &dataplanev1.SyncLoadBalancerRequest{
		ClusterId:                   c.clusterID,
		ServiceNamespace:            in.Namespace,
		ServiceName:                 in.Name,
		ServiceUid:                  in.UID,
		Mode:                        mode,
		Ports:                       in.Ports,
		ReadyNodeNames:              in.ReadyNodeNames,
		ReadyNodeNamesAuthoritative: true,
		AllowedSourceCidrs:          in.AllowedSourceCIDRs,
		ProxyProtocol:               in.ProxyProtocol,
	}
	resp, err := c.proxy.SyncLoadBalancer(ctx, connect.NewRequest(req))
	if err != nil {
		return "", nil, err
	}
	return resp.Msg.GetExternalAddress(), resp.Msg.GetAllocatedPorts(), nil
}

// RemoveLoadBalancer cleans up Fabric LoadBalancer resources when a LoadBalancer Service is deleted.
func (c *Controller) RemoveLoadBalancer(ctx context.Context, serviceUID string) error {
	_, err := c.proxy.DeleteLoadBalancer(ctx, connect.NewRequest(&dataplanev1.DeleteLoadBalancerRequest{
		ClusterId:  c.clusterID,
		ServiceUid: strings.TrimSpace(serviceUID),
	}))
	return err
}

// ListAutoscalablePools fetches active auto-mode node pools and scaling policy windows from Grove central.
func (c *Controller) ListAutoscalablePools(ctx context.Context) (*dataplanev1.ListAutoscalablePoolsResponse, error) {
	resp, err := c.proxy.ListAutoscalablePools(ctx, connect.NewRequest(&dataplanev1.ListAutoscalablePoolsRequest{
		ClusterId: c.clusterID,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// RequestAutoScalePool requests Grove central to scale an auto-mode node pool up or down.
func (c *Controller) RequestAutoScalePool(ctx context.Context, nodePoolID string, desiredCount int32, reason string, scaleDownNodeNames []string) (*dataplanev1.RequestAutoScalePoolResponse, error) {
	resp, err := c.proxy.RequestAutoScalePool(ctx, connect.NewRequest(&dataplanev1.RequestAutoScalePoolRequest{
		ClusterId:          c.clusterID,
		NodePoolId:         strings.TrimSpace(nodePoolID),
		DesiredCount:       desiredCount,
		Reason:             strings.TrimSpace(reason),
		ScaleDownNodeNames: scaleDownNodeNames,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}
