package csi_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	dataplanev1 "github.com/LeaflowNET/grove/api/grove/dataplane/v1"
	"github.com/LeaflowNET/grove/api/grove/dataplane/v1/dataplanev1connect"
	"github.com/LeaflowNET/grove/cmd/csi/internal/csi"
)

type fakeFileMounter struct {
	nfsStaged   map[string]string
	nfsOpts     map[string][]string
	published   map[string]string
	publishedRO map[string]bool
	mountErr    error
}

func (f *fakeFileMounter) LocateDevice(string) (string, error) { return "", nil }
func (f *fakeFileMounter) IsMountPoint(path string) (bool, error) {
	if _, ok := f.nfsStaged[path]; ok {
		return true, nil
	}
	_, ok := f.published[path]
	return ok, nil
}
func (f *fakeFileMounter) FormatAndMount(context.Context, string, string, string, []string) error {
	return nil
}
func (f *fakeFileMounter) MountNFS41(_ context.Context, server string, port int32, exportPath, targetPath string, _ bool, opts []string) error {
	if f.mountErr != nil {
		return f.mountErr
	}
	f.nfsStaged[targetPath] = fmt.Sprintf("%s:%d%s", server, port, exportPath)
	f.nfsOpts[targetPath] = append([]string(nil), opts...)
	return nil
}
func (f *fakeFileMounter) BindMount(_ context.Context, sourcePath, targetPath string, readOnly bool, _ []string) error {
	f.published[targetPath] = sourcePath
	f.publishedRO[targetPath] = readOnly
	return nil
}
func (f *fakeFileMounter) Unmount(_ context.Context, targetPath string) error {
	delete(f.nfsStaged, targetPath)
	delete(f.published, targetPath)
	delete(f.publishedRO, targetPath)
	return nil
}
func (f *fakeFileMounter) ResizeFS(context.Context, string, string) error { return nil }
func (f *fakeFileMounter) VolumeStats(string) (csi.VolumeUsage, error) {
	return csi.VolumeUsage{
		TotalBytes:      100 << 30,
		AvailableBytes:  85 << 30,
		UsedBytes:       15 << 30,
		TotalInodes:     1000000,
		AvailableInodes: 990000,
		UsedInodes:      10000,
	}, nil
}

type fakeFileProxyClient struct {
	dataplanev1connect.DataPlaneProxyServiceClient

	lastProvision *dataplanev1.ProvisionClusterFileVolumeRequest
	lastDeleteID  string
	lastExpandReq *dataplanev1.ExpandClusterFileVolumeRequest
	lastMountReq  *dataplanev1.GetClusterFileMountRequest
}

func (f *fakeFileProxyClient) ProvisionClusterFileVolume(_ context.Context, req *connect.Request[dataplanev1.ProvisionClusterFileVolumeRequest]) (*connect.Response[dataplanev1.ProvisionClusterFileVolumeResponse], error) {
	f.lastProvision = req.Msg
	if req.Msg.GetProvisioningMode() == "access-point" || req.Msg.GetProvisioningMode() == "access_point" {
		return connect.NewResponse(&dataplanev1.ProvisionClusterFileVolumeResponse{
			ClusterFileVolumeId: "gfile_01ap",
			FileSystemId:        req.Msg.GetFileSystemId(),
			MountTargetId:       "fsmt_01shared",
			AccessPointId:       "fsap_01new",
			NfsServer:           "10.90.0.42",
			NfsPort:             2049,
			ExportPath:          "/csi/" + req.Msg.GetCsiVolumeName(),
			SizeGib:             50,
			ProvisioningMode:    "access_point",
		}), nil
	}
	return connect.NewResponse(&dataplanev1.ProvisionClusterFileVolumeResponse{
		ClusterFileVolumeId: "gfile_01fs",
		FileSystemId:        "fs_01dedicated",
		MountTargetId:       "fsmt_01dedicated",
		NfsServer:           "10.90.0.41",
		NfsPort:             2049,
		ExportPath:          "/",
		SizeGib:             req.Msg.GetSizeGib(),
		ProvisioningMode:    "file_system",
	}), nil
}

func (f *fakeFileProxyClient) DeleteClusterFileVolume(_ context.Context, req *connect.Request[dataplanev1.DeleteClusterFileVolumeRequest]) (*connect.Response[dataplanev1.DeleteClusterFileVolumeResponse], error) {
	f.lastDeleteID = req.Msg.GetClusterFileVolumeId()
	return connect.NewResponse(&dataplanev1.DeleteClusterFileVolumeResponse{}), nil
}

func (f *fakeFileProxyClient) ExpandClusterFileVolume(_ context.Context, req *connect.Request[dataplanev1.ExpandClusterFileVolumeRequest]) (*connect.Response[dataplanev1.ExpandClusterFileVolumeResponse], error) {
	f.lastExpandReq = req.Msg
	return connect.NewResponse(&dataplanev1.ExpandClusterFileVolumeResponse{
		SizeGib: req.Msg.GetSizeGib(),
	}), nil
}

func (f *fakeFileProxyClient) GetClusterFileMount(_ context.Context, req *connect.Request[dataplanev1.GetClusterFileMountRequest]) (*connect.Response[dataplanev1.GetClusterFileMountResponse], error) {
	f.lastMountReq = req.Msg
	return connect.NewResponse(&dataplanev1.GetClusterFileMountResponse{
		FileSystemId:  req.Msg.GetFileSystemId(),
		MountTargetId: "fsmt_01static",
		AccessPointId: req.Msg.GetAccessPointId(),
		NfsServer:     "10.90.0.88",
		NfsPort:       2049,
		ExportPath:    "/datasets/shared",
	}), nil
}

func TestBuildNFS41MountOptions_EnforcesVersionAndRejectsDowngrade(t *testing.T) {
	opts, err := csi.BuildNFS41MountOptions(2049, false, []string{"noatime", "nconnect=4", "rsize=524288"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"vers=4.1", "proto=tcp", "port=2049",
		"rsize=524288", "wsize=1048576", "hard", "timeo=600", "retrans=2",
		"noresvport", "_netdev", "noatime", "nconnect=4",
	}, opts)

	roOpts, err := csi.BuildNFS41MountOptions(0, true, nil)
	require.NoError(t, err)
	require.Contains(t, roOpts, "port=2049")
	require.Contains(t, roOpts, "ro")

	for _, bad := range []string{"vers=3", "nfsvers=4.0", "minorversion=0", "proto=udp", "udp", "port=111", "mountport=20048"} {
		_, err := csi.BuildNFS41MountOptions(2049, false, []string{bad})
		require.Error(t, err, "expected mount option %q to be rejected", bad)
	}
}

func TestFileCSI_FullRWXGRPCUnixSocketLifecycle(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("/tmp", "gfcsi-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "csi.sock")
	endpoint := "unix://" + sockPath

	lis, cleanup, err := csi.ListenEndpoint(endpoint)
	require.NoError(t, err)
	defer cleanup()

	mounter := &fakeFileMounter{
		nfsStaged:   map[string]string{},
		nfsOpts:     map[string][]string{},
		published:   map[string]string{},
		publishedRO: map[string]bool{},
	}
	fakeProxy := &fakeFileProxyClient{}
	ctrl := csi.NewController("gcls_01rwx", fakeProxy)
	plugin := csi.NewFileServer(csi.PluginConfig{
		Mode:    "all",
		Version: "1.0.0-test",
		NodeID:  "worker-01",
		Region:  "region-1",
		Zone:    "az_01a", // must NOT leak into FileServer NodeGetInfo topology
	}, ctrl, mounter)

	grpcSrv := grpc.NewServer()
	plugin.Register(grpcSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.GracefulStop()

	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()

	idClient := csipb.NewIdentityClient(conn)
	ctrlClient := csipb.NewControllerClient(conn)
	nodeClient := csipb.NewNodeClient(conn)

	// 1. Identity returns file.csi.grove.leaflow.cloud
	info, err := idClient.GetPluginInfo(ctx, &csipb.GetPluginInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, csi.FileDriverName, info.GetName())

	// 2. Rejects Raw Block capability on file driver.
	capBlock := &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Block{Block: &csipb.VolumeCapability_BlockVolume{}},
		AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
	}
	_, err = ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-block-bad",
		VolumeCapabilities: []*csipb.VolumeCapability{capBlock},
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// 3. Dynamic file-system RWX volume Create -> Stage -> Publish (RW & ROX) -> Stats -> Online Expand -> Unpublish -> Unstage -> Delete.
	capRWX := &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Mount{
			Mount: &csipb.VolumeCapability_MountVolume{MountFlags: []string{"noatime"}},
		},
		AccessMode: &csipb.VolumeCapability_AccessMode{
			Mode: csipb.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER,
		},
	}
	createResp, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-rwx-shared",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 100 << 30},
		VolumeCapabilities: []*csipb.VolumeCapability{capRWX},
		Parameters: map[string]string{
			"provisioningMode":                 "file-system",
			"csi.storage.k8s.io/pvc/namespace": "ml",
			"csi.storage.k8s.io/pvc/name":      "checkpoints",
		},
	})
	require.NoError(t, err)
	vol := createResp.GetVolume()
	require.Equal(t, "gfile_01fs", vol.GetVolumeId())
	require.Equal(t, int64(100<<30), vol.GetCapacityBytes())
	require.Equal(t, "10.90.0.41", vol.GetVolumeContext()["server"])
	require.Equal(t, "2049", vol.GetVolumeContext()["port"])
	require.Equal(t, "/", vol.GetVolumeContext()["exportPath"])

	// NodeGetInfo exposes regional topology only (NO zone lock so RWX spans AZs).
	nodeInfo, err := nodeClient.NodeGetInfo(ctx, &csipb.NodeGetInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, "worker-01", nodeInfo.GetNodeId())
	require.Equal(t, int64(128), nodeInfo.GetMaxVolumesPerNode())
	require.Equal(t, map[string]string{"topology.kubernetes.io/region": "region-1"}, nodeInfo.GetAccessibleTopology().GetSegments())

	_, err = nodeClient.NodeStageVolume(ctx, &csipb.NodeStageVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/f1",
		VolumeCapability:  capRWX,
		VolumeContext:     vol.GetVolumeContext(),
	})
	require.NoError(t, err)
	require.Equal(t, "10.90.0.41:2049/", mounter.nfsStaged["/var/lib/kubelet/staging/f1"])
	require.Equal(t, []string{"noatime"}, mounter.nfsOpts["/var/lib/kubelet/staging/f1"])

	_, err = nodeClient.NodePublishVolume(ctx, &csipb.NodePublishVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/f1",
		TargetPath:        "/var/lib/kubelet/pods/p1/mount",
		VolumeCapability:  capRWX,
	})
	require.NoError(t, err)
	require.False(t, mounter.publishedRO["/var/lib/kubelet/pods/p1/mount"])

	capROX := &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{}},
		AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY},
	}
	_, err = nodeClient.NodePublishVolume(ctx, &csipb.NodePublishVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/f1",
		TargetPath:        "/var/lib/kubelet/pods/p2/mount",
		VolumeCapability:  capROX,
	})
	require.NoError(t, err)
	require.True(t, mounter.publishedRO["/var/lib/kubelet/pods/p2/mount"])

	statsResp, err := nodeClient.NodeGetVolumeStats(ctx, &csipb.NodeGetVolumeStatsRequest{
		VolumeId:   vol.GetVolumeId(),
		VolumePath: "/var/lib/kubelet/pods/p1/mount",
	})
	require.NoError(t, err)
	require.Len(t, statsResp.GetUsage(), 2)
	require.Equal(t, int64(100<<30), statsResp.GetUsage()[0].GetTotal())

	expResp, err := ctrlClient.ControllerExpandVolume(ctx, &csipb.ControllerExpandVolumeRequest{
		VolumeId:         vol.GetVolumeId(),
		CapacityRange:    &csipb.CapacityRange{RequiredBytes: 300 << 30},
		VolumeCapability: capRWX,
	})
	require.NoError(t, err)
	require.Equal(t, int64(300<<30), expResp.GetCapacityBytes())
	require.False(t, expResp.GetNodeExpansionRequired(), "CephFS quota expansion requires no node-side resize")

	_, err = nodeClient.NodeUnpublishVolume(ctx, &csipb.NodeUnpublishVolumeRequest{
		VolumeId:   vol.GetVolumeId(),
		TargetPath: "/var/lib/kubelet/pods/p1/mount",
	})
	require.NoError(t, err)
	_, err = nodeClient.NodeUnstageVolume(ctx, &csipb.NodeUnstageVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/f1",
	})
	require.NoError(t, err)

	_, err = ctrlClient.DeleteVolume(ctx, &csipb.DeleteVolumeRequest{VolumeId: vol.GetVolumeId()})
	require.NoError(t, err)
	require.Equal(t, "gfile_01fs", fakeProxy.lastDeleteID)

	// 4. Dynamic access-point mode forwards fileSystemId, basePath, uid, gid, creationMode.
	apResp, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-team-ap",
		VolumeCapabilities: []*csipb.VolumeCapability{capRWX},
		Parameters: map[string]string{
			"provisioningMode": "access-point",
			"fileSystemId":     "fs_01shared",
			"basePath":         "/k8s/apps",
			"uid":              "1000",
			"gid":              "1000",
			"creationMode":     "0750",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "gfile_01ap", apResp.GetVolume().GetVolumeId())
	require.Equal(t, "mount-session", apResp.GetVolume().GetVolumeContext()["transport"])
	require.Equal(t, "fsap_01new", apResp.GetVolume().GetVolumeContext()["accessPointId"])
	require.Equal(t, "/csi/pvc-team-ap", apResp.GetVolume().GetVolumeContext()["exportPath"])
	require.Equal(t, int64(1000), fakeProxy.lastProvision.GetPosixUid())
	require.Equal(t, int64(1000), fakeProxy.lastProvision.GetPosixGid())
	require.Equal(t, "0750", fakeProxy.lastProvision.GetCreationMode())

	// 5. Static PV validation resolves MountTarget & exportPath via GetClusterFileMount.
	valResp, err := ctrlClient.ValidateVolumeCapabilities(ctx, &csipb.ValidateVolumeCapabilitiesRequest{
		VolumeId:           "static-ml-data",
		VolumeCapabilities: []*csipb.VolumeCapability{capRWX},
		VolumeContext: map[string]string{
			"fileSystemId":  "fs_01shared",
			"accessPointId": "fsap_01static",
		},
	})
	require.NoError(t, err)
	require.NotNil(t, valResp.GetConfirmed())
	require.Equal(t, "10.90.0.88", valResp.GetConfirmed().GetVolumeContext()["server"])
	require.Equal(t, "/datasets/shared", valResp.GetConfirmed().GetVolumeContext()["exportPath"])
}

func TestProtectedStageFailsClosed(t *testing.T) {
	m := &fakeFileMounter{nfsStaged: map[string]string{}}
	s := csi.NewFileServer(csi.PluginConfig{NodeID: "node-a"}, nil, m)
	cap := &csipb.VolumeCapability{AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY}, AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{}}}
	attrs := map[string]string{"transport": "mount-session", "fileSystemId": "fs_example", "mountTargetId": "fsmt_example", "accessPointId": "fsap_example", "server": "10.1.1.2", "exportPath": "/data"}
	req := &csipb.NodeStageVolumeRequest{VolumeId: "volume", StagingTargetPath: "/staging", VolumeCapability: cap, VolumeContext: attrs}
	check := func(code codes.Code) {
		t.Helper()
		_, err := s.NodeStageVolume(t.Context(), req)
		require.Equal(t, code, status.Code(err))
		require.Empty(t, m.nfsStaged)
	}
	check(codes.FailedPrecondition)
	s.EnableMountSessions(t.Context())
	check(codes.Unauthenticated)
	cap.GetMount().MountFlags = []string{"addr=10.0.0.1"}
	check(codes.InvalidArgument)
	cap.GetMount().MountFlags = nil
	delete(attrs, "transport")
	check(codes.FailedPrecondition)
	_, err := s.NodePublishVolume(t.Context(), &csipb.NodePublishVolumeRequest{VolumeId: "volume", StagingTargetPath: "/staging", TargetPath: "/publish", VolumeCapability: cap, VolumeContext: attrs})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}
