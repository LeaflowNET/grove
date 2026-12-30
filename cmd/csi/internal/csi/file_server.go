package csi

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	ctxKeyNFSServer         = "server"
	ctxKeyNFSPort           = "port"
	ctxKeyNFSExportPath     = "exportPath"
	ctxKeyFileSystemID      = "fileSystemId"
	ctxKeyMountTargetID     = "mountTargetId"
	ctxKeyAccessPointID     = "accessPointId"
	ctxKeyProvisioningMode  = "provisioningMode"
	defaultFileVolumeSizeGB = int64(10)
)

// FileServer implements Kubernetes CSI v1 IdentityServer, ControllerServer, and NodeServer
// for Leaflow File Store RWX/ROX NFSv4.1 shared storage (file.csi.grove.leaflow.cloud).
type FileServer struct {
	csipb.UnimplementedIdentityServer
	csipb.UnimplementedControllerServer
	csipb.UnimplementedNodeServer

	cfg      PluginConfig
	ctrl     *Controller
	mounter  NodeMounter
	sessions fileSessions
}

// NewFileServer constructs a CSI v1 gRPC server for file.csi.grove.leaflow.cloud.
func NewFileServer(cfg PluginConfig, ctrl *Controller, mounter NodeMounter) *FileServer {
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = Version
	}
	if cfg.MaxVolumesPerNode <= 0 {
		cfg.MaxVolumesPerNode = 128
	}
	if mounter == nil {
		mounter = NewOSNodeMounter()
	}
	return &FileServer{
		cfg:     cfg,
		ctrl:    ctrl,
		mounter: mounter,
	}
}

// Register attaches IdentityServer plus ControllerServer and/or NodeServer onto grpcSrv according to cfg.Mode.
func (s *FileServer) Register(grpcSrv *grpc.Server) {
	csipb.RegisterIdentityServer(grpcSrv, s)
	mode := strings.ToLower(strings.TrimSpace(s.cfg.Mode))
	if mode == "" || mode == "all" || mode == "controller" {
		csipb.RegisterControllerServer(grpcSrv, s)
	}
	if mode == "" || mode == "all" || mode == "node" {
		csipb.RegisterNodeServer(grpcSrv, s)
	}
}

// --- CSI IdentityServer ---

func (s *FileServer) GetPluginInfo(_ context.Context, _ *csipb.GetPluginInfoRequest) (*csipb.GetPluginInfoResponse, error) {
	return &csipb.GetPluginInfoResponse{
		Name:          FileDriverName,
		VendorVersion: s.cfg.Version,
	}, nil
}

func (s *FileServer) GetPluginCapabilities(_ context.Context, _ *csipb.GetPluginCapabilitiesRequest) (*csipb.GetPluginCapabilitiesResponse, error) {
	return &csipb.GetPluginCapabilitiesResponse{
		Capabilities: []*csipb.PluginCapability{
			{
				Type: &csipb.PluginCapability_Service_{
					Service: &csipb.PluginCapability_Service{
						Type: csipb.PluginCapability_Service_CONTROLLER_SERVICE,
					},
				},
			},
			{
				Type: &csipb.PluginCapability_VolumeExpansion_{
					VolumeExpansion: &csipb.PluginCapability_VolumeExpansion{
						Type: csipb.PluginCapability_VolumeExpansion_ONLINE,
					},
				},
			},
		},
	}, nil
}

func (s *FileServer) Probe(_ context.Context, _ *csipb.ProbeRequest) (*csipb.ProbeResponse, error) {
	return &csipb.ProbeResponse{Ready: wrapperspb.Bool(true)}, nil
}

// --- CSI ControllerServer ---

func (s *FileServer) CreateVolume(ctx context.Context, req *csipb.CreateVolumeRequest) (*csipb.CreateVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "volume name is required")
	}
	if len(req.GetVolumeCapabilities()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "volume capabilities are required")
	}
	if err := validateFileVolumeCaps(req.GetVolumeCapabilities()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if req.GetVolumeContentSource() != nil {
		return nil, status.Error(codes.InvalidArgument, "volume_content_source is not supported on file.csi.grove.leaflow.cloud")
	}

	params := req.GetParameters()
	provMode := strings.ToLower(strings.TrimSpace(params["provisioningMode"]))
	if provMode == "" {
		provMode = strings.ToLower(strings.TrimSpace(params["provisioning_mode"]))
	}
	if provMode == "" {
		provMode = "file-system"
	}
	isAccessPoint := provMode == "access-point" || provMode == "access_point"
	if !isAccessPoint && provMode != "file-system" && provMode != "file_system" {
		return nil, status.Errorf(codes.InvalidArgument, "unsupported provisioningMode %q (expected file-system or access-point)", provMode)
	}

	transport := params["transport"]
	if isAccessPoint && transport == "" {
		transport = sessionTransport
	}
	if transport != "" && transport != sessionTransport {
		return nil, status.Error(codes.InvalidArgument, "unsupported file transport")
	}
	fileSystemID := firstParam(params, "fileSystemId", "file_system_id")
	if isAccessPoint && fileSystemID == "" {
		return nil, status.Error(codes.InvalidArgument, "fileSystemId parameter is required when provisioningMode is access-point")
	}

	sizeGiB, err := requestedFileSizeGiB(req.GetCapacityRange(), isAccessPoint)
	if err != nil {
		return nil, err
	}

	var posixUID, posixGID *int64
	if rawUID := firstParam(params, "uid", "posixUid", "posix_uid"); rawUID != "" {
		v, pErr := strconv.ParseInt(rawUID, 10, 64)
		if pErr != nil || v < 0 {
			return nil, status.Errorf(codes.InvalidArgument, "invalid uid parameter %q", rawUID)
		}
		posixUID = &v
	}
	if rawGID := firstParam(params, "gid", "posixGid", "posix_gid"); rawGID != "" {
		v, pErr := strconv.ParseInt(rawGID, 10, 64)
		if pErr != nil || v < 0 {
			return nil, status.Errorf(codes.InvalidArgument, "invalid gid parameter %q", rawGID)
		}
		posixGID = &v
	}

	out, err := s.ctrl.CreateFileVolume(ctx, CreateFileVolumeParams{
		Name:             name,
		ProvisioningMode: provMode,
		SizeGiB:          sizeGiB,
		FileSystemID:     fileSystemID,
		SubnetID:         firstParam(params, "subnetId", "subnet_id"),
		BasePath:         firstParam(params, "basePath", "base_path"),
		PosixUID:         posixUID,
		PosixGID:         posixGID,
		CreationMode:     firstParam(params, "creationMode", "creation_mode", "permissions"),
		PVCNamespace:     params["csi.storage.k8s.io/pvc/namespace"],
		PVCName:          params["csi.storage.k8s.io/pvc/name"],
	})
	if err != nil {
		return nil, mapConnectToCSIError("provision grove file volume", err)
	}

	volCtx := map[string]string{
		ctxKeyNFSServer:        out.NFSServer,
		ctxKeyNFSPort:          strconv.Itoa(int(out.NFSPort)),
		ctxKeyNFSExportPath:    out.ExportPath,
		ctxKeyFileSystemID:     out.FileSystemID,
		ctxKeyMountTargetID:    out.MountTargetID,
		ctxKeyProvisioningMode: out.ProvisioningMode,
	}
	if out.AccessPointID != "" {
		transport = sessionTransport
	}
	if transport != "" {
		if out.AccessPointID == "" || out.MountTargetID == "" || out.FileSystemID == "" || (isAccessPoint && out.FileSystemID != fileSystemID) {
			return nil, status.Error(codes.FailedPrecondition, "missing protected volume identity")
		}
		volCtx["transport"] = transport
	}
	if out.AccessPointID != "" {
		volCtx[ctxKeyAccessPointID] = out.AccessPointID
	}

	return &csipb.CreateVolumeResponse{
		Volume: &csipb.Volume{
			VolumeId:      out.ClusterFileVolumeID,
			CapacityBytes: out.SizeGiB * gibBytes,
			VolumeContext: volCtx,
		},
	}, nil
}

func (s *FileServer) DeleteVolume(ctx context.Context, req *csipb.DeleteVolumeRequest) (*csipb.DeleteVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if err := s.ctrl.DeleteFileVolume(ctx, volID); err != nil {
		return nil, mapConnectToCSIError("delete grove file volume", err)
	}
	return &csipb.DeleteVolumeResponse{}, nil
}

func (s *FileServer) ControllerExpandVolume(ctx context.Context, req *csipb.ControllerExpandVolumeRequest) (*csipb.ControllerExpandVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	targetGiB, err := requestedSizeGiB(req.GetCapacityRange(), false)
	if err != nil {
		return nil, err
	}
	newGiB, err := s.ctrl.ExpandFileVolume(ctx, volID, targetGiB)
	if err != nil {
		return nil, mapConnectToCSIError("expand grove file volume", err)
	}
	return &csipb.ControllerExpandVolumeResponse{
		CapacityBytes:         newGiB * gibBytes,
		NodeExpansionRequired: false,
	}, nil
}

func (s *FileServer) ValidateVolumeCapabilities(ctx context.Context, req *csipb.ValidateVolumeCapabilitiesRequest) (*csipb.ValidateVolumeCapabilitiesResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if len(req.GetVolumeCapabilities()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "volume_capabilities are required")
	}
	if err := validateFileVolumeCaps(req.GetVolumeCapabilities()); err != nil {
		return &csipb.ValidateVolumeCapabilitiesResponse{Message: err.Error()}, nil
	}

	volCtx := make(map[string]string, len(req.GetVolumeContext()))
	for k, v := range req.GetVolumeContext() {
		volCtx[k] = v
	}
	// For static PVs that specify fileSystemId without explicit server/exportPath, resolve
	// ownership and PrivateLink MountTarget coordinates via DataPlaneProxyService.
	if s.ctrl != nil && strings.TrimSpace(volCtx[ctxKeyFileSystemID]) != "" &&
		(strings.TrimSpace(volCtx[ctxKeyNFSServer]) == "" || strings.TrimSpace(volCtx[ctxKeyNFSExportPath]) == "") {
		resolved, err := s.ctrl.GetFileMount(ctx, GetFileMountParams{
			FileSystemID:  volCtx[ctxKeyFileSystemID],
			AccessPointID: volCtx[ctxKeyAccessPointID],
			MountTargetID: volCtx[ctxKeyMountTargetID],
			SubnetID:      firstParam(volCtx, "subnetId", "subnet_id"),
		})
		if err != nil {
			return nil, mapConnectToCSIError("validate grove file mount", err)
		}
		volCtx[ctxKeyNFSServer] = resolved.NFSServer
		volCtx[ctxKeyNFSPort] = strconv.Itoa(int(resolved.NFSPort))
		volCtx[ctxKeyNFSExportPath] = resolved.ExportPath
		volCtx[ctxKeyFileSystemID] = resolved.FileSystemID
		volCtx[ctxKeyMountTargetID] = resolved.MountTargetID
		if resolved.AccessPointID != "" {
			volCtx[ctxKeyAccessPointID] = resolved.AccessPointID
			volCtx["transport"] = sessionTransport
		}
	}

	return &csipb.ValidateVolumeCapabilitiesResponse{
		Confirmed: &csipb.ValidateVolumeCapabilitiesResponse_Confirmed{
			VolumeContext:      volCtx,
			VolumeCapabilities: req.GetVolumeCapabilities(),
			Parameters:         req.GetParameters(),
		},
	}, nil
}

func (s *FileServer) ControllerGetCapabilities(_ context.Context, _ *csipb.ControllerGetCapabilitiesRequest) (*csipb.ControllerGetCapabilitiesResponse, error) {
	capTypes := []csipb.ControllerServiceCapability_RPC_Type{
		csipb.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
		csipb.ControllerServiceCapability_RPC_EXPAND_VOLUME,
	}
	caps := make([]*csipb.ControllerServiceCapability, 0, len(capTypes))
	for _, ct := range capTypes {
		caps = append(caps, &csipb.ControllerServiceCapability{
			Type: &csipb.ControllerServiceCapability_Rpc{
				Rpc: &csipb.ControllerServiceCapability_RPC{Type: ct},
			},
		})
	}
	return &csipb.ControllerGetCapabilitiesResponse{Capabilities: caps}, nil
}

// --- CSI NodeServer (zero credentials) ---

func (s *FileServer) NodeStageVolume(ctx context.Context, req *csipb.NodeStageVolumeRequest) (*csipb.NodeStageVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if stagingPath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path is required")
	}
	if req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_capability is required")
	}
	if err := validateFileVolumeCaps([]*csipb.VolumeCapability{req.GetVolumeCapability()}); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	volCtx := req.GetVolumeContext()
	defer s.sessions.lock(req.GetVolumeId())()
	if volCtx["transport"] == sessionTransport {
		if err := s.stageSession(ctx, req, stagingPath); err != nil {
			return nil, err
		}
		return &csipb.NodeStageVolumeResponse{}, nil
	}
	if _, active := s.sessions.active.Load(req.GetVolumeId()); active || volCtx["transport"] != "" || volCtx[ctxKeyAccessPointID] != "" || len(req.GetSecrets()) > 0 {
		return nil, status.Error(codes.FailedPrecondition, "authenticated mount required")
	}
	server := strings.TrimSpace(volCtx[ctxKeyNFSServer])
	exportPath := strings.TrimSpace(volCtx[ctxKeyNFSExportPath])
	if server == "" || exportPath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_context must include server and exportPath")
	}
	var port int32 = 2049
	if rawPort := strings.TrimSpace(volCtx[ctxKeyNFSPort]); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p <= 0 || p > 65535 {
			return nil, status.Errorf(codes.InvalidArgument, "invalid NFS port %q in volume_context", rawPort)
		}
		port = int32(p)
	}

	var mountFlags []string
	if mnt := req.GetVolumeCapability().GetMount(); mnt != nil {
		mountFlags = mnt.GetMountFlags()
	}
	if err := s.mounter.MountNFS41(ctx, server, port, exportPath, stagingPath, false, mountFlags); err != nil {
		return nil, status.Errorf(codes.Internal, "stage file volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodeStageVolumeResponse{}, nil
}

func (s *FileServer) NodeUnstageVolume(ctx context.Context, req *csipb.NodeUnstageVolumeRequest) (*csipb.NodeUnstageVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if stagingPath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path is required")
	}
	defer s.sessions.lock(req.GetVolumeId())()
	value, active := s.sessions.active.Load(req.GetVolumeId())
	if active && value.(*stagedMount).path != stagingPath {
		return nil, status.Error(codes.FailedPrecondition, "staging path mismatch")
	}
	if err := s.mounter.Unmount(ctx, stagingPath); err != nil {
		return nil, status.Errorf(codes.Internal, "unstage file volume %s: %v", req.GetVolumeId(), err)
	}
	if active {
		st := value.(*stagedMount)
		st.cancel()
		if err := st.session.Revoke(ctx); err != nil {
			return nil, status.Error(codes.Unavailable, "revocation pending")
		}
		s.sessions.active.Delete(req.GetVolumeId())
	}
	return &csipb.NodeUnstageVolumeResponse{}, nil
}

func (s *FileServer) NodePublishVolume(ctx context.Context, req *csipb.NodePublishVolumeRequest) (*csipb.NodePublishVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	targetPath := strings.TrimSpace(req.GetTargetPath())
	if stagingPath == "" || targetPath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path and target_path are required")
	}
	if req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_capability is required")
	}
	if err := validateFileVolumeCaps([]*csipb.VolumeCapability{req.GetVolumeCapability()}); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	readOnly := req.GetReadonly()
	if mode := req.GetVolumeCapability().GetAccessMode().GetMode(); mode == csipb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY ||
		mode == csipb.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY {
		readOnly = true
	}
	defer s.sessions.lock(req.GetVolumeId())()
	if value, active := s.sessions.active.Load(req.GetVolumeId()); active {
		st := value.(*stagedMount)
		if st.path != stagingPath || st.session.Path() == "" || st.scope.ReadOnly && !readOnly {
			return nil, status.Error(codes.FailedPrecondition, "invalid staged session")
		}
		// Kubelet supplies the current node-publish Secret on each republish.
		if token := strings.TrimSpace(req.GetSecrets()["apiToken"]); token != "" {
			st.credential.Store(&token)
		}
	} else if req.GetVolumeContext()["transport"] != "" || req.GetVolumeContext()[ctxKeyAccessPointID] != "" {
		return nil, status.Error(codes.FailedPrecondition, "stage authenticated volume first")
	}
	if err := s.mounter.BindMount(ctx, stagingPath, targetPath, readOnly, nil); err != nil {
		return nil, status.Errorf(codes.Internal, "publish file volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodePublishVolumeResponse{}, nil
}

func (s *FileServer) NodeUnpublishVolume(ctx context.Context, req *csipb.NodeUnpublishVolumeRequest) (*csipb.NodeUnpublishVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	targetPath := strings.TrimSpace(req.GetTargetPath())
	if targetPath == "" {
		return nil, status.Error(codes.InvalidArgument, "target_path is required")
	}
	if err := s.mounter.Unmount(ctx, targetPath); err != nil {
		return nil, status.Errorf(codes.Internal, "unpublish file volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodeUnpublishVolumeResponse{}, nil
}

func (s *FileServer) NodeGetCapabilities(_ context.Context, _ *csipb.NodeGetCapabilitiesRequest) (*csipb.NodeGetCapabilitiesResponse, error) {
	capTypes := []csipb.NodeServiceCapability_RPC_Type{
		csipb.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
		csipb.NodeServiceCapability_RPC_GET_VOLUME_STATS,
	}
	caps := make([]*csipb.NodeServiceCapability, 0, len(capTypes))
	for _, ct := range capTypes {
		caps = append(caps, &csipb.NodeServiceCapability{
			Type: &csipb.NodeServiceCapability_Rpc{
				Rpc: &csipb.NodeServiceCapability_RPC{Type: ct},
			},
		})
	}
	return &csipb.NodeGetCapabilitiesResponse{Capabilities: caps}, nil
}

func (s *FileServer) NodeGetInfo(_ context.Context, _ *csipb.NodeGetInfoRequest) (*csipb.NodeGetInfoResponse, error) {
	nodeID := strings.TrimSpace(s.cfg.NodeID)
	if nodeID == "" {
		return nil, status.Error(codes.FailedPrecondition, "CSI node_id is not configured")
	}
	// File Store is regional; intentionally expose only topology.kubernetes.io/region (no zone lock).
	var topo *csipb.Topology
	if strings.TrimSpace(s.cfg.Region) != "" {
		topo = &csipb.Topology{
			Segments: map[string]string{
				topologyRegionKey: strings.TrimSpace(s.cfg.Region),
			},
		}
	}
	return &csipb.NodeGetInfoResponse{
		NodeId:             nodeID,
		MaxVolumesPerNode:  s.cfg.MaxVolumesPerNode,
		AccessibleTopology: topo,
	}, nil
}

func (s *FileServer) NodeGetVolumeStats(_ context.Context, req *csipb.NodeGetVolumeStatsRequest) (*csipb.NodeGetVolumeStatsResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" || strings.TrimSpace(req.GetVolumePath()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and volume_path are required")
	}
	stats, err := s.mounter.VolumeStats(req.GetVolumePath())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "stat file volume %s: %v", req.GetVolumePath(), err)
	}
	return &csipb.NodeGetVolumeStatsResponse{
		Usage: []*csipb.VolumeUsage{
			{
				Unit:      csipb.VolumeUsage_BYTES,
				Total:     stats.TotalBytes,
				Available: stats.AvailableBytes,
				Used:      stats.UsedBytes,
			},
			{
				Unit:      csipb.VolumeUsage_INODES,
				Total:     stats.TotalInodes,
				Available: stats.AvailableInodes,
				Used:      stats.UsedInodes,
			},
		},
	}, nil
}

func validateFileVolumeCaps(caps []*csipb.VolumeCapability) error {
	for _, vc := range caps {
		if vc == nil || vc.GetAccessMode() == nil {
			return fmt.Errorf("volume capability missing access_mode")
		}
		if vc.GetBlock() != nil {
			return fmt.Errorf("raw block volume mode is not supported on shared file storage (%s); use volumeMode: Filesystem", FileDriverName)
		}
		switch vc.GetAccessMode().GetMode() {
		case csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_MULTI_WRITER,
			csipb.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY,
			csipb.VolumeCapability_AccessMode_MULTI_NODE_SINGLE_WRITER,
			csipb.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER:
		default:
			return fmt.Errorf("unsupported access_mode %s for %s", vc.GetAccessMode().GetMode().String(), FileDriverName)
		}
	}
	return nil
}

func requestedFileSizeGiB(cr *csipb.CapacityRange, isAccessPoint bool) (int64, error) {
	if cr == nil || cr.GetRequiredBytes() == 0 {
		if isAccessPoint {
			return 0, nil
		}
		return defaultFileVolumeSizeGB, nil
	}
	return requestedSizeGiB(cr, isAccessPoint)
}

func firstParam(params map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(params[k]); v != "" {
			return v
		}
	}
	return ""
}
