// Package csi implements Leaflow Grove's CSI Controller and Node plugin (block.csi.grove.leaflow.cloud).
// All block-storage mutations proxy strictly through Grove's DataPlaneProxyService so tenant clusters
// never hold cloud infrastructure credentials.
package csi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	dataplanev1 "github.com/LeaflowNET/grove/api/grove/dataplane/v1"
	"github.com/LeaflowNET/grove/api/grove/dataplane/v1/dataplanev1connect"
)

// Version is reported by both Grove CSI drivers.
const Version = "1.1.0"

// DriverName is the registered Kubernetes CSIDriver name for Leaflow Grove block storage.
const DriverName = "block.csi.grove.leaflow.cloud"

// FileDriverName is the registered Kubernetes CSIDriver name for Leaflow File Store RWX/ROX NFSv4.1 storage.
const FileDriverName = "file.csi.grove.leaflow.cloud"

// CreateFileVolumeParams carries File Store RWX CSI Controller CreateVolume inputs.
type CreateFileVolumeParams struct {
	Name             string
	ProvisioningMode string
	SizeGiB          int64
	FileSystemID     string
	SubnetID         string
	BasePath         string
	PosixUID         *int64
	PosixGID         *int64
	CreationMode     string
	PVCNamespace     string
	PVCName          string
}

// ProvisionedFileVolume returns File Store identifiers and PrivateLink NFSv4.1 mount coordinates.
type ProvisionedFileVolume struct {
	ClusterFileVolumeID string
	FileSystemID        string
	MountTargetID       string
	AccessPointID       string
	NFSServer           string
	NFSPort             int32
	ExportPath          string
	SizeGiB             int64
	ProvisioningMode    string
}

// GetFileMountParams carries static PV mount resolution parameters for File Store.
type GetFileMountParams struct {
	FileSystemID  string
	AccessPointID string
	MountTargetID string
	SubnetID      string
}

// ResolvedFileMount holds validated NFSv4.1 connection coordinates for a static File Store PV.
type ResolvedFileMount struct {
	FileSystemID  string
	MountTargetID string
	AccessPointID string
	NFSServer     string
	NFSPort       int32
	ExportPath    string
}

// CreateVolumeParams carries CSI Controller CreateVolume inputs.
type CreateVolumeParams struct {
	Name               string
	AvailabilityZoneID string
	VolumeTypeID       string
	SizeGiB            int64
	PVCNamespace       string
	PVCName            string
	SourceSnapshotID   string
}

// CreateSnapshotParams carries CSI Controller CreateSnapshot inputs.
type CreateSnapshotParams struct {
	Name                  string
	SourceClusterVolumeID string
	SnapshotNamespace     string
	SnapshotName          string
}

// ProvisionedSnapshot returns identifiers and metadata for a CSI VolumeSnapshot.
type ProvisionedSnapshot struct {
	ClusterVolumeSnapshotID string
	SourceClusterVolumeID   string
	BlockStorageSnapshotID  string
	CSISnapshotName         string
	SizeGiB                 int64
	ReadyToUse              bool
	CreatedAt               time.Time
}

// ProvisionedVolume returns identifiers bound into the Kubernetes PersistentVolume spec.
type ProvisionedVolume struct {
	ClusterVolumeID      string
	BlockStorageVolumeID string
	DeviceSerial         string
	SizeGiB              int64
	AvailabilityZoneID   string
}

// Controller proxies CSI Controller RPCs to Grove's DataPlaneProxyService.
type Controller struct {
	clusterID string
	proxy     dataplanev1connect.DataPlaneProxyServiceClient
}

// NewController constructs a Grove CSI Controller bound to clusterID.
func NewController(clusterID string, proxy dataplanev1connect.DataPlaneProxyServiceClient) *Controller {
	return &Controller{clusterID: strings.TrimSpace(clusterID), proxy: proxy}
}

// CreateVolume idempotently provisions a block storage volume via Grove DataPlaneProxyService.
func (c *Controller) CreateVolume(ctx context.Context, in CreateVolumeParams) (*ProvisionedVolume, error) {
	sizeGiB := in.SizeGiB
	if sizeGiB <= 0 && strings.TrimSpace(in.SourceSnapshotID) == "" {
		sizeGiB = 1
	}
	req := &dataplanev1.ProvisionClusterVolumeRequest{
		ClusterId:          c.clusterID,
		CsiVolumeName:      strings.TrimSpace(in.Name),
		AvailabilityZoneId: strings.TrimSpace(in.AvailabilityZoneID),
		VolumeTypeId:       strings.TrimSpace(in.VolumeTypeID),
		SizeGib:            sizeGiB,
	}
	if strings.TrimSpace(in.PVCNamespace) != "" {
		ns := strings.TrimSpace(in.PVCNamespace)
		req.PvcNamespace = &ns
	}
	if strings.TrimSpace(in.PVCName) != "" {
		pvc := strings.TrimSpace(in.PVCName)
		req.PvcName = &pvc
	}
	if strings.TrimSpace(in.SourceSnapshotID) != "" {
		snap := strings.TrimSpace(in.SourceSnapshotID)
		req.SourceSnapshotId = &snap
	}
	resp, err := c.proxy.ProvisionClusterVolume(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return &ProvisionedVolume{
		ClusterVolumeID:      resp.Msg.GetClusterVolumeId(),
		BlockStorageVolumeID: resp.Msg.GetBlockstorageVolumeId(),
		DeviceSerial:         resp.Msg.GetDeviceSerial(),
		SizeGiB:              resp.Msg.GetSizeGib(),
		AvailabilityZoneID:   resp.Msg.GetAvailabilityZoneId(),
	}, nil
}

// DeleteVolume releases the block storage volume backing clusterVolumeID.
func (c *Controller) DeleteVolume(ctx context.Context, clusterVolumeID string) error {
	_, err := c.proxy.DeleteClusterVolume(ctx, connect.NewRequest(&dataplanev1.DeleteClusterVolumeRequest{
		ClusterId:       c.clusterID,
		ClusterVolumeId: strings.TrimSpace(clusterVolumeID),
	}))
	return err
}

// PublishVolume attaches clusterVolumeID to kubernetesNodeName and returns its virtio device serial.
func (c *Controller) PublishVolume(ctx context.Context, clusterVolumeID, kubernetesNodeName string) (string, error) {
	resp, err := c.proxy.AttachClusterVolume(ctx, connect.NewRequest(&dataplanev1.AttachClusterVolumeRequest{
		ClusterId:          c.clusterID,
		ClusterVolumeId:    strings.TrimSpace(clusterVolumeID),
		KubernetesNodeName: strings.TrimSpace(kubernetesNodeName),
	}))
	if err != nil {
		return "", err
	}
	return resp.Msg.GetDeviceSerial(), nil
}

// UnpublishVolume detaches clusterVolumeID from kubernetesNodeName.
func (c *Controller) UnpublishVolume(ctx context.Context, clusterVolumeID, kubernetesNodeName string) error {
	_, err := c.proxy.DetachClusterVolume(ctx, connect.NewRequest(&dataplanev1.DetachClusterVolumeRequest{
		ClusterId:          c.clusterID,
		ClusterVolumeId:    strings.TrimSpace(clusterVolumeID),
		KubernetesNodeName: strings.TrimSpace(kubernetesNodeName),
	}))
	return err
}

// ExpandVolume online-extends clusterVolumeID to sizeGiB via Grove DataPlaneProxyService.
func (c *Controller) ExpandVolume(ctx context.Context, clusterVolumeID string, sizeGiB int64) (int64, error) {
	resp, err := c.proxy.ExpandClusterVolume(ctx, connect.NewRequest(&dataplanev1.ExpandClusterVolumeRequest{
		ClusterId:       c.clusterID,
		ClusterVolumeId: strings.TrimSpace(clusterVolumeID),
		SizeGib:         sizeGiB,
	}))
	if err != nil {
		return 0, err
	}
	return resp.Msg.GetSizeGib(), nil
}

// CreateSnapshot idempotently creates a block storage volume snapshot via Grove DataPlaneProxyService.
func (c *Controller) CreateSnapshot(ctx context.Context, in CreateSnapshotParams) (*ProvisionedSnapshot, error) {
	req := &dataplanev1.CreateClusterVolumeSnapshotRequest{
		ClusterId:             c.clusterID,
		SourceClusterVolumeId: strings.TrimSpace(in.SourceClusterVolumeID),
		CsiSnapshotName:       strings.TrimSpace(in.Name),
	}
	if strings.TrimSpace(in.SnapshotNamespace) != "" {
		ns := strings.TrimSpace(in.SnapshotNamespace)
		req.SnapshotNamespace = &ns
	}
	if strings.TrimSpace(in.SnapshotName) != "" {
		sn := strings.TrimSpace(in.SnapshotName)
		req.SnapshotName = &sn
	}
	resp, err := c.proxy.CreateClusterVolumeSnapshot(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return fromProxySnapshot(resp.Msg.GetSnapshot()), nil
}

// DeleteSnapshot releases a block storage volume snapshot via Grove DataPlaneProxyService.
func (c *Controller) DeleteSnapshot(ctx context.Context, clusterVolumeSnapshotID string) error {
	_, err := c.proxy.DeleteClusterVolumeSnapshot(ctx, connect.NewRequest(&dataplanev1.DeleteClusterVolumeSnapshotRequest{
		ClusterId:               c.clusterID,
		ClusterVolumeSnapshotId: strings.TrimSpace(clusterVolumeSnapshotID),
	}))
	return err
}

// ListSnapshots lists active volume snapshots scoped to the cluster (with optional source volume or snapshot ID filter).
func (c *Controller) ListSnapshots(ctx context.Context, sourceClusterVolumeID, clusterVolumeSnapshotID string) ([]*ProvisionedSnapshot, error) {
	req := &dataplanev1.ListClusterVolumeSnapshotsRequest{
		ClusterId: c.clusterID,
	}
	if s := strings.TrimSpace(sourceClusterVolumeID); s != "" {
		req.SourceClusterVolumeId = &s
	}
	if id := strings.TrimSpace(clusterVolumeSnapshotID); id != "" {
		req.ClusterVolumeSnapshotId = &id
	}
	resp, err := c.proxy.ListClusterVolumeSnapshots(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	out := make([]*ProvisionedSnapshot, 0, len(resp.Msg.GetSnapshots()))
	for _, s := range resp.Msg.GetSnapshots() {
		out = append(out, fromProxySnapshot(s))
	}
	return out, nil
}

// CreateFileVolume provisions a dynamic RWX/ROX File Store volume via Grove DataPlaneProxyService.
func (c *Controller) CreateFileVolume(ctx context.Context, in CreateFileVolumeParams) (*ProvisionedFileVolume, error) {
	req := &dataplanev1.ProvisionClusterFileVolumeRequest{
		ClusterId:        c.clusterID,
		CsiVolumeName:    strings.TrimSpace(in.Name),
		ProvisioningMode: strings.TrimSpace(in.ProvisioningMode),
		SizeGib:          in.SizeGiB,
	}
	if v := strings.TrimSpace(in.FileSystemID); v != "" {
		req.FileSystemId = &v
	}
	if v := strings.TrimSpace(in.SubnetID); v != "" {
		req.SubnetId = &v
	}
	if v := strings.TrimSpace(in.BasePath); v != "" {
		req.BasePath = &v
	}
	if in.PosixUID != nil {
		uid := *in.PosixUID
		req.PosixUid = &uid
	}
	if in.PosixGID != nil {
		gid := *in.PosixGID
		req.PosixGid = &gid
	}
	if v := strings.TrimSpace(in.CreationMode); v != "" {
		req.CreationMode = &v
	}
	if v := strings.TrimSpace(in.PVCNamespace); v != "" {
		req.PvcNamespace = &v
	}
	if v := strings.TrimSpace(in.PVCName); v != "" {
		req.PvcName = &v
	}
	resp, err := c.proxy.ProvisionClusterFileVolume(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	port := resp.Msg.GetNfsPort()
	if port <= 0 {
		port = 2049
	}
	return &ProvisionedFileVolume{
		ClusterFileVolumeID: resp.Msg.GetClusterFileVolumeId(),
		FileSystemID:        resp.Msg.GetFileSystemId(),
		MountTargetID:       resp.Msg.GetMountTargetId(),
		AccessPointID:       resp.Msg.GetAccessPointId(),
		NFSServer:           resp.Msg.GetNfsServer(),
		NFSPort:             port,
		ExportPath:          resp.Msg.GetExportPath(),
		SizeGiB:             resp.Msg.GetSizeGib(),
		ProvisioningMode:    resp.Msg.GetProvisioningMode(),
	}, nil
}

// DeleteFileVolume releases the dynamic File Store resource backing clusterFileVolumeID.
func (c *Controller) DeleteFileVolume(ctx context.Context, clusterFileVolumeID string) error {
	_, err := c.proxy.DeleteClusterFileVolume(ctx, connect.NewRequest(&dataplanev1.DeleteClusterFileVolumeRequest{
		ClusterId:           c.clusterID,
		ClusterFileVolumeId: strings.TrimSpace(clusterFileVolumeID),
	}))
	return err
}

// ExpandFileVolume expands a file_system-mode File Store volume quota online.
func (c *Controller) ExpandFileVolume(ctx context.Context, clusterFileVolumeID string, sizeGiB int64) (int64, error) {
	resp, err := c.proxy.ExpandClusterFileVolume(ctx, connect.NewRequest(&dataplanev1.ExpandClusterFileVolumeRequest{
		ClusterId:           c.clusterID,
		ClusterFileVolumeId: strings.TrimSpace(clusterFileVolumeID),
		SizeGib:             sizeGiB,
	}))
	if err != nil {
		return 0, err
	}
	return resp.Msg.GetSizeGib(), nil
}

// GetFileMount validates ownership and returns PrivateLink NFSv4.1 mount coordinates for a static File Store PV.
func (c *Controller) GetFileMount(ctx context.Context, in GetFileMountParams) (*ResolvedFileMount, error) {
	req := &dataplanev1.GetClusterFileMountRequest{
		ClusterId:    c.clusterID,
		FileSystemId: strings.TrimSpace(in.FileSystemID),
	}
	if v := strings.TrimSpace(in.AccessPointID); v != "" {
		req.AccessPointId = &v
	}
	if v := strings.TrimSpace(in.MountTargetID); v != "" {
		req.MountTargetId = &v
	}
	if v := strings.TrimSpace(in.SubnetID); v != "" {
		req.SubnetId = &v
	}
	resp, err := c.proxy.GetClusterFileMount(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	port := resp.Msg.GetNfsPort()
	if port <= 0 {
		port = 2049
	}
	return &ResolvedFileMount{
		FileSystemID:  resp.Msg.GetFileSystemId(),
		MountTargetID: resp.Msg.GetMountTargetId(),
		AccessPointID: resp.Msg.GetAccessPointId(),
		NFSServer:     resp.Msg.GetNfsServer(),
		NFSPort:       port,
		ExportPath:    resp.Msg.GetExportPath(),
	}, nil
}

func fromProxySnapshot(s *dataplanev1.ClusterVolumeSnapshot) *ProvisionedSnapshot {
	if s == nil {
		return nil
	}
	var createdAt time.Time
	if s.GetCreatedAt() != nil {
		createdAt = s.GetCreatedAt().AsTime()
	}
	return &ProvisionedSnapshot{
		ClusterVolumeSnapshotID: s.GetClusterVolumeSnapshotId(),
		SourceClusterVolumeID:   s.GetSourceClusterVolumeId(),
		BlockStorageSnapshotID:  s.GetBlockstorageSnapshotId(),
		CSISnapshotName:         s.GetCsiSnapshotName(),
		SizeGiB:                 s.GetSizeGib(),
		ReadyToUse:              s.GetReadyToUse(),
		CreatedAt:               createdAt,
	}
}

const virtioDiskByIDDir = "/dev/disk/by-id"

// VirtioDevicePath maps a cloud block storage volume UUID serial to its Linux /dev/disk/by-id path.
func VirtioDevicePath(deviceSerial string) (string, error) {
	return virtioDevicePathInDir(virtioDiskByIDDir, deviceSerial)
}

// virtioDevicePathInDir resolves the device symlink under dir. It returns an explicit error when
// udev has not created the symlink yet so NodeStageVolume's locateDeviceWithRetry can poll for the
// hot-plugged device instead of invoking mkfs on a non-existent path.
func virtioDevicePathInDir(dir, deviceSerial string) (string, error) {
	clean := strings.TrimSpace(deviceSerial)
	if clean == "" {
		return "", fmt.Errorf("empty virtio device serial")
	}
	// Linux virtio-blk truncates serial numbers to 20 characters in /dev/disk/by-id/virtio-*.
	short := clean
	if len(short) > 20 {
		short = short[:20]
	}
	noHyphens := strings.ReplaceAll(clean, "-", "")
	shortNoHyphens := noHyphens
	if len(shortNoHyphens) > 20 {
		shortNoHyphens = shortNoHyphens[:20]
	}
	candidates := []string{
		filepath.Join(dir, "virtio-"+clean),
		filepath.Join(dir, "virtio-"+short),
		filepath.Join(dir, "virtio-"+noHyphens),
		filepath.Join(dir, "virtio-"+shortNoHyphens),
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	// Fallback scan on Linux when virtio-scsi exposes scsi-0QEMU_QEMU_HARDDISK_<serial>.
	if entries, err := os.ReadDir(dir); err == nil {
		prefix := short
		if len(prefix) > 16 {
			prefix = prefix[:16]
		}
		prefixNH := shortNoHyphens
		if len(prefixNH) > 16 {
			prefixNH = prefixNH[:16]
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.Contains(name, "-part") {
				continue
			}
			if (prefix != "" && strings.Contains(name, prefix)) || (prefixNH != "" && strings.Contains(name, prefixNH)) {
				return filepath.Join(dir, name), nil
			}
		}
	}
	return "", fmt.Errorf("virtio block device for serial %q not found under %s", clean, dir)
}
