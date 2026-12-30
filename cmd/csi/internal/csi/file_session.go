package csi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LeaflowNET/grove/cmd/csi/internal/mount"
	pb "github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const sessionTransport = "mount-session"

type fileSessions struct {
	life   context.Context
	locks  [64]sync.Mutex
	active sync.Map
}

type stagedMount struct {
	credential *atomic.Pointer[string]
	scope      mount.Scope
	session    *mount.Session
	cancel     context.CancelFunc
	path       string
}

func (s *fileSessions) lock(volume string) func() {
	m := &s.locks[sha256.Sum256([]byte(volume))[0]%64]
	m.Lock()
	return m.Unlock
}

// EnableMountSessions requires an isolated CSI Pod network namespace.
func (s *FileServer) EnableMountSessions(ctx context.Context) { s.sessions.life = ctx }

func (s *FileServer) stageSession(ctx context.Context, req *pb.NodeStageVolumeRequest, path string) error {
	v := req.GetVolumeId()
	a := req.GetVolumeContext()
	secrets := req.GetSecrets()
	if s.sessions.life == nil || s.sessions.life.Err() != nil || s.cfg.NodeID == "" {
		return status.Error(codes.FailedPrecondition, "isolated file transport required")
	}
	if a[ctxKeyFileSystemID] == "" || a[ctxKeyAccessPointID] == "" || a[ctxKeyMountTargetID] == "" || a[ctxKeyNFSExportPath] == "" {
		return status.Error(codes.InvalidArgument, "incomplete access point identity")
	}
	mode := req.GetVolumeCapability().GetAccessMode().GetMode()
	ro := mode == pb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY || mode == pb.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY
	flags := req.GetVolumeCapability().GetMount().GetMountFlags()
	for _, flag := range flags {
		for _, opt := range strings.Split(flag, ",") {
			key, _, _ := strings.Cut(opt, "=")
			switch key {
			case "ro":
				ro = true
			case "rw", "hard", "timeo", "rsize", "wsize", "retrans", "noresvport", "_netdev", "nosuid", "nodev", "noexec", "noatime":
			default:
				return status.Error(codes.InvalidArgument, "unsupported protected mount option")
			}
		}
	}
	digest := sha256.Sum256([]byte(s.cfg.NodeID + "\x00" + v))
	scope := mount.Scope{FileSystemID: a[ctxKeyFileSystemID], MountTargetID: a[ctxKeyMountTargetID], AccessPointID: a[ctxKeyAccessPointID], ReadOnly: ro, Subject: fmt.Sprintf("csi-%x", digest)}
	token := strings.TrimSpace(secrets["apiToken"])
	roots := x509.NewCertPool()
	if token == "" || !roots.AppendCertsFromPEM([]byte(secrets["ca.crt"])) {
		return status.Error(codes.Unauthenticated, "node stage secret requires apiToken and ca.crt")
	}
	mounted, err := s.mounter.IsMountPoint(path)
	if err != nil {
		return status.Error(codes.Internal, "cannot inspect staging directory")
	}
	if value, ok := s.sessions.active.Load(v); ok {
		st := value.(*stagedMount)
		if st.scope != scope || st.path != path || st.session.Path() != a[ctxKeyNFSExportPath] {
			return status.Error(codes.FailedPrecondition, "staged session differs or has expired")
		}
		if mounted {
			st.credential.Store(&token)
			return nil
		}
		return status.Error(codes.FailedPrecondition, "unstage stale session first")
	}
	if mounted {
		return status.Error(codes.FailedPrecondition, "unstage untracked mount first")
	}
	credential := new(atomic.Pointer[string])
	credential.Store(&token)
	auth := mount.ProjectAuthority{Token: func(context.Context) (string, error) { return *credential.Load(), nil }}
	lease, err := mount.Open(ctx, scope, roots, auth)
	if err != nil {
		return status.Error(codes.PermissionDenied, "mount session authorization failed")
	}
	life, cancel := context.WithCancel(s.sessions.life)
	success := false
	defer func() {
		if success {
			return
		}
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = lease.Revoke(cleanup)
	}()
	if lease.Path() != a[ctxKeyNFSExportPath] {
		return status.Error(codes.FailedPrecondition, "authorized export differs")
	}
	ip := net.IPv4(127, digest[0], digest[1], digest[2]).String()
	listener, err := net.Listen("tcp4", net.JoinHostPort(ip, "2049"))
	if err != nil {
		return status.Error(codes.Unavailable, "isolated listener unavailable")
	}
	go func() { _ = lease.Relay(life, listener) }()
	if err = s.mounter.MountNFS41(ctx, ip, 2049, lease.Path(), path, ro, flags); err != nil {
		return status.Error(codes.Internal, "protected NFS mount failed")
	}
	s.sessions.active.Store(v, &stagedMount{credential: credential, scope: scope, session: lease, path: path, cancel: cancel})
	success = true
	return nil
}
