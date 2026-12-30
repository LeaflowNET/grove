package ccm

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	dataplanev1 "github.com/LeaflowNET/grove/api/grove/dataplane/v1"
	"github.com/LeaflowNET/grove/api/grove/dataplane/v1/dataplanev1connect"
	"github.com/stretchr/testify/require"
)

type stubCCMProxy struct {
	dataplanev1connect.DataPlaneProxyServiceClient
	exists  bool
	deleted bool
}

func (s *stubCCMProxy) VerifyNodeInstance(_ context.Context, _ *connect.Request[dataplanev1.VerifyNodeInstanceRequest]) (*connect.Response[dataplanev1.VerifyNodeInstanceResponse], error) {
	if !s.exists {
		return connect.NewResponse(&dataplanev1.VerifyNodeInstanceResponse{Exists: false}), nil
	}
	return connect.NewResponse(&dataplanev1.VerifyNodeInstanceResponse{
		Exists:               true,
		Running:              true,
		NodeId:               "gnode_01test",
		ProviderId:           "grove://gnode_01test",
		RegionCode:           "region-1",
		AvailabilityZoneCode: "region-1a",
		InstanceTypeName:     "c1.medium",
		NetworkIp:            "10.10.1.20",
	}), nil
}

func (s *stubCCMProxy) SyncLoadBalancer(_ context.Context, req *connect.Request[dataplanev1.SyncLoadBalancerRequest]) (*connect.Response[dataplanev1.SyncLoadBalancerResponse], error) {
	return connect.NewResponse(&dataplanev1.SyncLoadBalancerResponse{
		ExternalAddress: "198.51.100.10",
		AllocatedPorts:  req.Msg.GetPorts(),
	}), nil
}

func (s *stubCCMProxy) DeleteLoadBalancer(_ context.Context, _ *connect.Request[dataplanev1.DeleteLoadBalancerRequest]) (*connect.Response[dataplanev1.DeleteLoadBalancerResponse], error) {
	s.deleted = true
	return connect.NewResponse(&dataplanev1.DeleteLoadBalancerResponse{}), nil
}

func TestCCMController_TopologyGCAndLoadBalancer(t *testing.T) {
	stub := &stubCCMProxy{exists: true}
	ctrl := NewController("gcls_01test", stub)
	ctx := context.Background()

	topo, err := ctrl.ReconcileNode(ctx, "demo-default-1")
	require.NoError(t, err)
	require.True(t, topo.Exists)
	require.False(t, topo.ShouldDelete)
	require.Equal(t, "region-1", topo.Labels["topology.kubernetes.io/region"])
	require.Equal(t, "c1.medium", topo.Labels["node.kubernetes.io/instance-type"])
	require.Equal(t, "10.10.1.20", topo.NetworkIP)

	stub.exists = false
	gone, err := ctrl.ReconcileNode(ctx, "demo-default-gone")
	require.NoError(t, err)
	require.True(t, gone.ShouldDelete)

	addr, ports, err := ctrl.ReconcileLoadBalancer(ctx, ServiceLoadBalancerInput{
		Namespace: "default",
		Name:      "web",
		UID:       "svc-uid-1",
		Ports:     []*dataplanev1.LoadBalancerPortSpec{{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30080}},
	})
	require.NoError(t, err)
	require.Equal(t, "198.51.100.10", addr)
	require.Len(t, ports, 1)

	require.NoError(t, ctrl.RemoveLoadBalancer(ctx, "svc-uid-1"))
	require.True(t, stub.deleted)
}
