// csi runs the Leaflow Grove Kubernetes CSI v1 gRPC plugins:
//   - --driver=block (default): block.csi.grove.leaflow.cloud (RWO block storage + snapshots)
//   - --driver=file:            file.csi.grove.leaflow.cloud (RWX/ROX NFSv4.1 shared file storage)
//
// All cloud storage mutations proxy strictly through Grove's DataPlaneProxyService (zero credentials in tenant clusters).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/grpc"

	"github.com/LeaflowNET/grove/api/grove/dataplane/v1/dataplanev1connect"
	"github.com/LeaflowNET/grove/cmd/csi/internal/csi"
	rpc "github.com/LeaflowNET/grove/internal/rpcclient"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	hostName, _ := os.Hostname()

	driverKind := flag.String("driver", envOr("GROVE_CSI_DRIVER", "block"), "CSI driver personality: block (block.csi.grove.leaflow.cloud) or file (file.csi.grove.leaflow.cloud)")
	mode := flag.String("mode", envOr("GROVE_CSI_MODE", "all"), "CSI plugin mode: controller, node, or all")
	endpoint := flag.String("endpoint", envOr("GROVE_CSI_ENDPOINT", "unix:///var/lib/csi/sockets/pluginproxy/csi.sock"), "CSI gRPC Unix socket or TCP endpoint")
	clusterID := flag.String("cluster-id", envOr("GROVE_CLUSTER_ID", ""), "Target Grove Cluster TypeID")
	nodeID := flag.String("node-id", envOr("GROVE_NODE_ID", hostName), "Kubernetes Node name for CSI NodeGetInfo")
	region := flag.String("region", envOr("GROVE_CSI_REGION", ""), "Topology region label (topology.kubernetes.io/region)")
	zone := flag.String("zone", envOr("GROVE_CSI_ZONE", ""), "Topology zone label (topology.kubernetes.io/zone)")
	defaultAZ := flag.String("default-az-id", envOr("GROVE_CSI_DEFAULT_AZ_ID", ""), "Fallback AvailabilityZone TypeID when StorageClass omits topology")
	defaultVolType := flag.String("default-volume-type-id", envOr("GROVE_CSI_DEFAULT_VOLUME_TYPE_ID", ""), "Fallback block storage VolumeType TypeID")
	proxyURL := flag.String("edge-url", firstEnv("GROVE_PROXY_URL", "GROVE_EDGE_URL", "http://127.0.0.1:8083"), "Grove DataPlaneProxyService ConnectRPC URL")
	token := flag.String("token", firstEnv("GROVE_PROXY_TOKEN", "GROVE_EDGE_TOKEN", ""), "DataPlaneProxyService bearer token")
	healthAddr := flag.String("health-addr", envOr("GROVE_CSI_HEALTH_ADDR", ":8091"), "HTTP liveness/readiness probe listen address")
	sessions := flag.Bool("mount-sessions", false, "Enable file mount sessions in an isolated Pod network")
	flag.Parse()

	resolvedZone := strings.TrimSpace(*zone)
	if resolvedZone == "" {
		if rawZone, zErr := os.ReadFile("/etc/grove/node-zone"); zErr == nil {
			resolvedZone = strings.TrimSpace(string(rawZone))
		}
	}

	var ctrl *csi.Controller
	if !strings.EqualFold(strings.TrimSpace(*mode), "node") {
		// Exceeds upstream volume provisioning and snapshot waits so client cancellation
		// never aborts in-flight block volume/snapshot operations and orphans leases.
		httpClient := rpc.NewHTTPClient(rpc.WithTimeout(210 * time.Second))
		authInterceptor := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				if tok := strings.TrimSpace(*token); tok != "" {
					req.Header().Set("Authorization", "Bearer "+tok)
				}
				return next(ctx, req)
			}
		})
		proxyClient := dataplanev1connect.NewDataPlaneProxyServiceClient(httpClient, strings.TrimRight(*proxyURL, "/"), connect.WithInterceptors(authInterceptor))
		ctrl = csi.NewController(*clusterID, proxyClient)
	}

	lis, cleanupSock, err := csi.ListenEndpoint(*endpoint)
	if err != nil {
		log.Error("failed binding CSI gRPC endpoint", "endpoint", *endpoint, "error", err)
		os.Exit(1)
	}
	defer cleanupSock()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	grpcSrv := grpc.NewServer()
	pluginCfg := csi.PluginConfig{
		Mode:                      *mode,
		Version:                   csi.Version,
		NodeID:                    *nodeID,
		Region:                    *region,
		Zone:                      resolvedZone,
		DefaultAvailabilityZoneID: *defaultAZ,
		DefaultVolumeTypeID:       *defaultVolType,
	}
	var activeDriver string
	switch strings.ToLower(strings.TrimSpace(*driverKind)) {
	case "", "block":
		activeDriver = csi.DriverName
		csi.NewServer(pluginCfg, ctrl, csi.NewOSNodeMounter()).Register(grpcSrv)
	case "file":
		activeDriver = csi.FileDriverName
		file := csi.NewFileServer(pluginCfg, ctrl, csi.NewOSNodeMounter())
		if *sessions {
			file.EnableMountSessions(ctx)
		}
		file.Register(grpcSrv)
	default:
		log.Error("unsupported --driver flag (expected block or file)", "driver", *driverKind)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	probeHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"driver":     activeDriver,
			"mode":       *mode,
			"endpoint":   *endpoint,
			"cluster_id": *clusterID,
			"node_id":    *nodeID,
			"status":     "ok",
		})
	}
	mux.HandleFunc("/healthz", probeHandler)
	mux.HandleFunc("/readyz", probeHandler)

	healthSrv := &http.Server{Addr: *healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if hErr := healthSrv.ListenAndServe(); hErr != nil && !errors.Is(hErr, http.ErrServerClosed) {
			log.Warn("grove-csi health server stopped", "error", hErr)
		}
	}()
	go func() {
		<-ctx.Done()
		grpcSrv.GracefulStop()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutCtx)
	}()

	log.Info("grove-csi v1 gRPC plugin started",
		"driver", activeDriver, "mode", *mode, "endpoint", *endpoint,
		"proxy_url", *proxyURL, "cluster_id", *clusterID, "node_id", *nodeID, "health_addr", *healthAddr)
	if err := grpcSrv.Serve(lis); err != nil {
		log.Error("grove-csi gRPC server exited with error", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func firstEnv(primary, secondary, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(secondary)); v != "" {
		return v
	}
	return fallback
}
