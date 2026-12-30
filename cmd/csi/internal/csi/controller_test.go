package csi

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	dataplanev1 "github.com/LeaflowNET/grove/api/grove/dataplane/v1"
	"github.com/LeaflowNET/grove/api/grove/dataplane/v1/dataplanev1connect"
	"github.com/stretchr/testify/require"
)

type stubProxyClient struct {
	dataplanev1connect.DataPlaneProxyServiceClient
	provisioned int
	attached    int
	expanded    int
	detached    int
	deleted     int
}

func (s *stubProxyClient) ProvisionClusterVolume(_ context.Context, req *connect.Request[dataplanev1.ProvisionClusterVolumeRequest]) (*connect.Response[dataplanev1.ProvisionClusterVolumeResponse], error) {
	s.provisioned++
	return connect.NewResponse(&dataplanev1.ProvisionClusterVolumeResponse{
		ClusterVolumeId:      "gvol_01test",
		BlockstorageVolumeId: "vol_01test",
		DeviceSerial:         "volume-uuid-1234567890abcdef",
		SizeGib:              req.Msg.GetSizeGib(),
		AvailabilityZoneId:   req.Msg.GetAvailabilityZoneId(),
	}), nil
}

func (s *stubProxyClient) AttachClusterVolume(_ context.Context, _ *connect.Request[dataplanev1.AttachClusterVolumeRequest]) (*connect.Response[dataplanev1.AttachClusterVolumeResponse], error) {
	s.attached++
	return connect.NewResponse(&dataplanev1.AttachClusterVolumeResponse{
		DeviceSerial: "volume-uuid-1234567890abcdef",
	}), nil
}

func (s *stubProxyClient) ExpandClusterVolume(_ context.Context, req *connect.Request[dataplanev1.ExpandClusterVolumeRequest]) (*connect.Response[dataplanev1.ExpandClusterVolumeResponse], error) {
	s.expanded++
	return connect.NewResponse(&dataplanev1.ExpandClusterVolumeResponse{SizeGib: req.Msg.GetSizeGib()}), nil
}

func (s *stubProxyClient) DetachClusterVolume(_ context.Context, _ *connect.Request[dataplanev1.DetachClusterVolumeRequest]) (*connect.Response[dataplanev1.DetachClusterVolumeResponse], error) {
	s.detached++
	return connect.NewResponse(&dataplanev1.DetachClusterVolumeResponse{}), nil
}

func (s *stubProxyClient) DeleteClusterVolume(_ context.Context, _ *connect.Request[dataplanev1.DeleteClusterVolumeRequest]) (*connect.Response[dataplanev1.DeleteClusterVolumeResponse], error) {
	s.deleted++
	return connect.NewResponse(&dataplanev1.DeleteClusterVolumeResponse{}), nil
}

func TestController_VolumeLifecycleThroughDataPlaneProxy(t *testing.T) {
	stub := &stubProxyClient{}
	ctrl := NewController("gcls_01test", stub)
	ctx := context.Background()

	vol, err := ctrl.CreateVolume(ctx, CreateVolumeParams{
		Name:               "pvc-123",
		AvailabilityZoneID: "zone_01a",
		VolumeTypeID:       "voltype_01ssd",
		SizeGiB:            20,
		PVCNamespace:       "default",
		PVCName:            "data-0",
	})
	require.NoError(t, err)
	require.Equal(t, "gvol_01test", vol.ClusterVolumeID)
	require.Equal(t, "vol_01test", vol.BlockStorageVolumeID)

	serial, err := ctrl.PublishVolume(ctx, vol.ClusterVolumeID, "worker-1")
	require.NoError(t, err)
	// No real virtio device node exists in the unit-test environment. A missing device symlink
	// must return an error so NodeStageVolume retries until udev publishes the hot-plugged disk.
	_, err = VirtioDevicePath(serial)
	require.Error(t, err)

	newSize, err := ctrl.ExpandVolume(ctx, vol.ClusterVolumeID, 40)
	require.NoError(t, err)
	require.Equal(t, int64(40), newSize)

	require.NoError(t, ctrl.UnpublishVolume(ctx, vol.ClusterVolumeID, "worker-1"))
	require.NoError(t, ctrl.DeleteVolume(ctx, vol.ClusterVolumeID))

	require.Equal(t, 1, stub.provisioned)
	require.Equal(t, 1, stub.attached)
	require.Equal(t, 1, stub.expanded)
	require.Equal(t, 1, stub.detached)
	require.Equal(t, 1, stub.deleted)
}
