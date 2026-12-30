// Package agent implements grove-cni-agent's root-only Unix Domain Socket HTTP server
// handling CNI ADD/DEL/CHECK calls with SO_PEERCRED UID 0 enforcement, context-cancel IPAM
// rollback, and dataplane coordination.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LeaflowNET/grove/internal/cni/dataplane"
	"github.com/LeaflowNET/grove/internal/cni/ipam"
	"github.com/LeaflowNET/grove/internal/cni/peercred"
	"github.com/LeaflowNET/grove/internal/cni/proto"
)

// PodPolicyHook applies/removes per-Pod eBPF NetworkPolicy state around CNI ADD/DEL. It is
// optional: when nil the agent behaves as a pure VPC-CNI without NetworkPolicy enforcement.
type PodPolicyHook interface {
	EnsurePod(ctx context.Context, req proto.AddRequest, lease ipam.Lease, hostVeth string) error
	RemovePod(hostVeth string)
}

// Config configures grove-cni-agent's local Unix Domain Socket server.
type Config struct {
	SocketPath      string
	RequireRootPeer bool
	Pool            *ipam.Pool
	Dataplane       dataplane.Dataplane
	Policy          PodPolicyHook
	Metrics         http.Handler
	ExtraReady      func() error
	Log             *slog.Logger
}

// Server serves /v1/add, /v1/del, and /v1/check over a root-only Unix domain socket.
type Server struct {
	socketPath      string
	requireRootPeer bool
	pool            *ipam.Pool
	dp              dataplane.Dataplane
	policy          PodPolicyHook
	metrics         http.Handler
	extraReady      func() error
	log             *slog.Logger
}

// NewServer constructs a grove-cni-agent UDS server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Pool == nil {
		return nil, errors.New("ipam pool is required")
	}
	if cfg.Dataplane == nil {
		return nil, errors.New("dataplane is required")
	}
	sock := strings.TrimSpace(cfg.SocketPath)
	if sock == "" {
		sock = proto.DefaultSocketPath
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		socketPath:      sock,
		requireRootPeer: cfg.RequireRootPeer,
		pool:            cfg.Pool,
		dp:              cfg.Dataplane,
		policy:          cfg.Policy,
		metrics:         cfg.Metrics,
		extraReady:      cfg.ExtraReady,
		log:             log,
	}, nil
}

// ListenUnix creates the parent directory (0700), binds the Unix domain socket (0600), and returns
// a listener optionally enforcing SO_PEERCRED UID 0 on every accepted connection.
func (s *Server) ListenUnix() (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(s.socketPath)
	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod unix socket 0600: %w", err)
	}
	if s.requireRootPeer {
		return &rootOnlyListener{Listener: ln, log: s.log}, nil
	}
	return ln, nil
}

// CleanupSocket removes the Unix socket file on clean shutdown.
func (s *Server) CleanupSocket() {
	_ = os.Remove(s.socketPath)
}

// HTTPServer constructs the http.Server serving /v1/add, /v1/del, and /v1/check.
func (s *Server) HTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/add", s.handleAdd)
	mux.HandleFunc("/v1/del", s.handleDel)
	mux.HandleFunc("/v1/check", s.handleCheck)
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// HealthHandler serves /healthz and /readyz (ready once GroveNodeNetwork CR status has synced).
func (s *Server) HealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.pool.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("waiting for GroveNodeNetwork status"))
			return
		}
		if s.extraReady != nil {
			if err := s.extraReady(); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(err.Error()))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})
	if s.metrics != nil {
		mux.Handle("/metrics", s.metrics)
	}
	return mux
}

func (s *Server) handleAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req proto.AddRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.ContainerID) == "" || strings.TrimSpace(req.NetNS) == "" {
		writeJSONError(w, http.StatusBadRequest, "container_id and netns are required")
		return
	}
	if strings.TrimSpace(req.IfName) == "" {
		req.IfName = "eth0"
	}

	lease, err := s.pool.Allocate(r.Context(), req)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusRequestTimeout
		}
		writeJSONError(w, status, err.Error())
		return
	}

	// If client already disconnected before dataplane programming starts, roll back lease immediately.
	if r.Context().Err() != nil {
		s.pool.RollbackLease(req.ContainerID, req.IfName)
		writeJSONError(w, http.StatusRequestTimeout, r.Context().Err().Error())
		return
	}

	dpRes, err := s.dp.SetupPod(dataplane.SetupPodInput{
		ContainerID: req.ContainerID,
		IfName:      req.IfName,
		NetNS:       req.NetNS,
		PodIP:       lease.IP,
		HostVeth:    lease.HostVeth,
	})
	if err != nil {
		s.pool.RollbackLease(req.ContainerID, req.IfName)
		s.log.WarnContext(r.Context(), "cni ADD dataplane setup failed; rolled back IP lease",
			"pod", req.PodNamespace+"/"+req.PodName, "ip", lease.IP, "error", err)
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Install NetworkPolicy eBPF state synchronously before CNI ADD returns so a Pod selected by
	// an existing policy never starts in default-allow. Errors fail closed and roll back the lease.
	if s.policy != nil {
		if pErr := s.policy.EnsurePod(r.Context(), req, lease, dpRes.HostVeth); pErr != nil {
			_ = s.dp.TeardownPod(dpRes.HostVeth, lease.IP, req.NetNS, req.IfName)
			s.pool.RollbackLease(req.ContainerID, req.IfName)
			s.policy.RemovePod(dpRes.HostVeth)
			s.log.WarnContext(r.Context(), "cni ADD network policy setup failed; rolled back IP lease",
				"pod", req.PodNamespace+"/"+req.PodName, "ip", lease.IP, "error", pErr)
			writeJSONError(w, http.StatusInternalServerError, pErr.Error())
			return
		}
	}

	// Guard against client disconnect right as SetupPod/NetworkPolicy finished: tear down & roll back cleanly!
	if r.Context().Err() != nil {
		_ = s.dp.TeardownPod(dpRes.HostVeth, lease.IP, req.NetNS, req.IfName)
		s.pool.RollbackLease(req.ContainerID, req.IfName)
		if s.policy != nil {
			s.policy.RemovePod(dpRes.HostVeth)
		}
		return
	}

	writeJSON(w, http.StatusOK, proto.AddResponse{
		IP:         lease.IP,
		CIDR:       lease.CIDR,
		Gateway:    proto.LinkLocalGateway,
		HostVeth:   dpRes.HostVeth,
		SandboxMAC: dpRes.SandboxMAC,
		MTU:        dpRes.MTU,
		SubnetID:   lease.SubnetID,
		AddressID:  lease.AddressID,
		Mode:       lease.Mode,
		VlanID:     lease.VlanID,
	})
}

func (s *Server) handleDel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req proto.DelRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.IfName) == "" {
		req.IfName = "eth0"
	}

	hostVeth := proto.HostVethName(req.ContainerID, req.IfName)
	var podIP string
	if lease, ok := s.pool.Lookup(req.ContainerID, req.IfName); ok {
		if lease.HostVeth != "" {
			hostVeth = lease.HostVeth
		}
		podIP = lease.IP
	}

	// Always tear down kernel dataplane (conntrack + host route + veth) first, then release IP lease,
	// then remove NetworkPolicy state; releasing the lease first prevents a concurrent reconcile
	// from re-applying policy to the disappearing Pod.
	if err := s.dp.TeardownPod(hostVeth, podIP, req.NetNS, req.IfName); err != nil {
		s.log.WarnContext(r.Context(), "cni DEL dataplane teardown warning",
			"container_id", req.ContainerID, "host_veth", hostVeth, "error", err)
	}
	s.pool.Release(req.ContainerID, req.IfName)
	if s.policy != nil && hostVeth != "" {
		s.policy.RemovePod(hostVeth)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req proto.CheckRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.IfName) == "" {
		req.IfName = "eth0"
	}
	lease, ok := s.pool.Lookup(req.ContainerID, req.IfName)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("no IPAM lease found for %s/%s", req.ContainerID, req.IfName))
		return
	}
	if err := s.dp.CheckPod(lease.HostVeth, lease.IP, req.NetNS, req.IfName); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

func decodeBody(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decode json request: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, proto.ErrorResponse{Error: msg})
}

type rootOnlyListener struct {
	net.Listener
	log *slog.Logger
}

func (l *rootOnlyListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := peercred.PeerUID(conn)
		if err != nil || uid != 0 {
			l.log.Warn("rejected non-root Unix socket client on grove-cni socket", "uid", uid, "error", err)
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}
