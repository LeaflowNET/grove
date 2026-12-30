// Command grove-cni-agent is the node-local DaemonSet daemon for Grove's standalone Subnet-Native
// VPC-CNI (cni_type = grove_vpc). It holds ZERO Fabric or OIDC credentials: it communicates strictly
// with the tenant kube-apiserver (direct Private VIP) via two node-scoped Informers:
//   - GroveNodeNetwork CR filtered to metadata.name=<NODE_NAME>
//   - Pods filtered to spec.nodeName=<NODE_NAME>
//
// It installs /opt/cni/bin/grove-cni and /etc/cni/net.d/10-grove-vpc.conflist, configures host
// routing/sysctls + OpenStack Metadata SSRF block (169.254.169.254 drop), serves the root-only
// Unix socket /run/grove-cni/cni.sock (SO_PEERCRED UID 0), and runs fail-closed 2-sweep orphan GC.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/retry"

	"github.com/LeaflowNET/grove/internal/cni/agent"
	"github.com/LeaflowNET/grove/internal/cni/dataplane"
	"github.com/LeaflowNET/grove/internal/cni/ipam"
	"github.com/LeaflowNET/grove/internal/cni/policy"
	"github.com/LeaflowNET/grove/internal/cni/proto"
)

var groveNodeNetworkGVR = schema.GroupVersionResource{
	Group:    "grove.leaflow.cloud",
	Version:  "v1alpha1",
	Resource: "grovenodenetworks",
}

type agentConfig struct {
	NodeName          string
	PreferredSubnetID string
	SocketPath        string
	StateFile         string
	CNIBinSrc         string
	CNIBinDst         string
	CNIConfDst        string
	HealthAddr        string
	KubeconfigPath    string
	MinWarm           int
	MaxWarm           int
	SkipInstall       bool
	RequireRootPeer   bool
}

func loadConfig() agentConfig {
	var preferredSub string
	if rawSubs := strings.TrimSpace(os.Getenv("GROVE_POD_SUBNET_IDS")); rawSubs != "" {
		for _, part := range strings.Split(rawSubs, ",") {
			if s := strings.TrimSpace(part); s != "" {
				preferredSub = s
				break
			}
		}
	}
	return agentConfig{
		NodeName:          strings.TrimSpace(os.Getenv("NODE_NAME")),
		PreferredSubnetID: preferredSub,
		SocketPath:        envOr("GROVE_CNI_SOCKET", proto.DefaultSocketPath),
		StateFile:         envOr("GROVE_CNI_STATE_FILE", proto.DefaultStateFile),
		CNIBinSrc:         envOr("GROVE_CNI_BIN_SRC", "/usr/local/bin/grove-cni"),
		CNIBinDst:         envOr("GROVE_CNI_BIN_DST", "/opt/cni/bin/grove-cni"),
		CNIConfDst:        envOr("GROVE_CNI_CONF_DST", "/etc/cni/net.d/10-grove-vpc.conflist"),
		HealthAddr:        envOr("GROVE_CNI_HEALTH_ADDR", ":9092"),
		KubeconfigPath:    strings.TrimSpace(os.Getenv("KUBECONFIG")),
		MinWarm:           envInt("GROVE_CNI_MIN_WARM", 2),
		MaxWarm:           envInt("GROVE_CNI_MAX_WARM", 6),
		SkipInstall:       envBool("GROVE_CNI_SKIP_INSTALL", false),
		RequireRootPeer:   envBool("GROVE_CNI_REQUIRE_ROOT_PEER", runtime.GOOS == "linux"),
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	cfg := loadConfig()
	if cfg.NodeName == "" {
		log.Error("NODE_NAME environment variable is required")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, log); err != nil {
		log.Error("grove-cni-agent exited with error", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg agentConfig, log *slog.Logger) error {
	// 1. Atomically install CNI plugin binary and conflist before serving requests.
	if !cfg.SkipInstall {
		if err := installCNIBinary(cfg.CNIBinSrc, cfg.CNIBinDst); err != nil {
			return fmt.Errorf("install grove-cni binary: %w", err)
		}
		if err := writeCNIConflist(cfg.CNIConfDst, cfg.SocketPath); err != nil {
			return fmt.Errorf("write CNI conflist: %w", err)
		}
		log.Info("installed grove-cni plugin and conflist", "bin", cfg.CNIBinDst, "conflist", cfg.CNIConfDst)
	}

	// 2. Configure Linux host routing sysctls + OpenStack Metadata SSRF block.
	dp := dataplane.NewLinuxDataplane()
	if err := dp.ConfigureHost(); err != nil {
		return fmt.Errorf("configure host dataplane: %w", err)
	}
	log.Info("configured host dataplane and metadata SSRF block", "node", cfg.NodeName)

	// 3. Build in-cluster Kubernetes clients (uses direct Private VIP from KUBERNETES_SERVICE_HOST).
	restCfg, err := loadKubeConfig(cfg.KubeconfigPath)
	if err != nil {
		return err
	}
	coreCli, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes clientset: %w", err)
	}
	dynCli, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create dynamic client: %w", err)
	}

	// 4. Initialize coalescing GroveNodeNetwork.spec updater + warm IPAM pool.
	updater := newSpecUpdater(dynCli, cfg.NodeName, cfg.PreferredSubnetID, log)
	pool, err := ipam.NewPool(ipam.Config{
		StatePath:        cfg.StateFile,
		MinWarm:          cfg.MinWarm,
		MaxWarm:          cfg.MaxWarm,
		OnDesiredChanged: updater.Request,
	})
	if err != nil {
		return fmt.Errorf("initialize ipam pool: %w", err)
	}

	// 5. Ensure this node's GroveNodeNetwork CR exists so regional VPCCNIController pre-warms our pool.
	if err := ensureGroveNodeNetworkCR(ctx, dynCli, cfg.NodeName, cfg.MinWarm, cfg.PreferredSubnetID, log); err != nil {
		return fmt.Errorf("ensure GroveNodeNetwork/%s: %w", cfg.NodeName, err)
	}
	updater.Start(ctx)

	// Reconcile host /32 routes for persisted leases immediately so a restarted agent restores any
	// route that was removed by a host-network change without waiting for the next maintenance tick.
	reconcileHostPodRoutes(dp, pool, log)

	// 6. Start strictly node-scoped Informers (zero cluster-wide watch blast radius):
	//    a) GroveNodeNetwork filtered by metadata.name=<NODE_NAME>
	//    b) Pods filtered by spec.nodeName=<NODE_NAME>
	gnnFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(
		dynCli,
		2*time.Minute,
		metav1.NamespaceAll,
		func(opts *metav1.ListOptions) {
			opts.FieldSelector = "metadata.name=" + cfg.NodeName
		},
	)
	gnnInformer := gnnFactory.ForResource(groveNodeNetworkGVR).Informer()
	syncGNN := func(obj any) {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok || u == nil {
			return
		}
		addrs, maxPerPort := parseGNNStatus(u)
		pool.SyncFromCR(addrs, maxPerPort)
	}
	_, _ = gnnInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    syncGNN,
		UpdateFunc: func(_, newObj any) { syncGNN(newObj) },
	})
	gnnFactory.Start(ctx.Done())

	podFactory := informers.NewSharedInformerFactoryWithOptions(
		coreCli,
		2*time.Minute,
		informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.FieldSelector = "spec.nodeName=" + cfg.NodeName
		}),
	)
	podLister := podFactory.Core().V1().Pods().Lister()
	podInformer := podFactory.Core().V1().Pods().Informer()
	podFactory.Start(ctx.Done())

	// 6b. Always-on eBPF NetworkPolicy enforcement (grove_vpc stays the sole CNI; policy is
	// implemented in-tree in grove-cni-agent). Cluster-wide policy informers are separate from the
	// node-scoped pod informer above.
	var policyMgr *policyManager
	var policyEnforcer policy.Enforcer
	var policyUnavailableErr error
	if !networkPolicyRBACReady(ctx, coreCli) {
		policyUnavailableErr = errors.New("RBAC for NetworkPolicy watches (pods/namespaces/services/nodes/networkpolicies) is missing")
		log.Error("grove-cni-agent lacks RBAC for NetworkPolicy watches; NetworkPolicy engine unavailable", "error", policyUnavailableErr)
		_ = policy.CleanupNodeFilters(log)
	} else {
		enforcer, pErr := policy.NewEnforcer(log)
		if pErr != nil {
			policyUnavailableErr = pErr
			log.Error("grove-cni-agent failed initializing eBPF NetworkPolicy enforcer; NetworkPolicy engine unavailable", "error", pErr)
			_ = policy.CleanupNodeFilters(log)
		} else {
			policyEnforcer = enforcer
			pf := informers.NewSharedInformerFactoryWithOptions(coreCli, 2*time.Minute, informers.WithTransform(slimPolicyObject))
			nsInf := pf.Core().V1().Namespaces()
			svcInf := pf.Core().V1().Services()
			pPodInf := pf.Core().V1().Pods()
			nodeInf := pf.Core().V1().Nodes()
			npInf := pf.Networking().V1().NetworkPolicies()
			policyMgr = newPolicyManager(
				enforcer,
				pool,
				coreCli,
				pPodInf.Lister(),
				nsInf.Lister(),
				svcInf.Lister(),
				nodeInf.Lister(),
				cfg.NodeName,
				npInf.Lister(),
				func() bool {
					return nsInf.Informer().HasSynced() && svcInf.Informer().HasSynced() &&
						pPodInf.Informer().HasSynced() && nodeInf.Informer().HasSynced() &&
						npInf.Informer().HasSynced()
				},
				log,
			)
			notifyPolicy := func(any) { policyMgr.Trigger() }
			updatePolicy := func(oldObj, newObj any) {
				if oldObj == newObj {
					return
				}
				if oldMeta, ok := oldObj.(metav1.Object); ok {
					if newMeta, ok2 := newObj.(metav1.Object); ok2 && oldMeta.GetResourceVersion() == newMeta.GetResourceVersion() {
						return
					}
				}
				if policyObjectsRelevantEqual(oldObj, newObj) {
					return
				}
				notifyPolicy(newObj)
			}
			handler := cache.ResourceEventHandlerFuncs{
				AddFunc:    notifyPolicy,
				UpdateFunc: updatePolicy,
				DeleteFunc: notifyPolicy,
			}
			_, _ = nsInf.Informer().AddEventHandler(handler)
			_, _ = svcInf.Informer().AddEventHandler(handler)
			_, _ = pPodInf.Informer().AddEventHandler(handler)
			_, _ = nodeInf.Informer().AddEventHandler(handler)
			_, _ = npInf.Informer().AddEventHandler(handler)
			pf.Start(ctx.Done())
			syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
			synced := cache.WaitForCacheSync(
				syncCtx.Done(),
				nsInf.Informer().HasSynced,
				svcInf.Informer().HasSynced,
				pPodInf.Informer().HasSynced,
				nodeInf.Informer().HasSynced,
				npInf.Informer().HasSynced,
			)
			syncCancel()
			if !synced {
				log.Warn("grove-cni-agent NetworkPolicy informer caches not synced yet; continuing in background")
			}
			policyMgr.Start(ctx)
			policyMgr.Trigger()
			defer func() { _ = policyMgr.Close() }()
			log.Info("grove-cni-agent eBPF NetworkPolicy engine enabled", "node", cfg.NodeName)
		}
	}

	// 7. Start root-only Unix Domain Socket CNI server + health server.
	serverCfg := agent.Config{
		SocketPath:      cfg.SocketPath,
		RequireRootPeer: cfg.RequireRootPeer,
		Pool:            pool,
		Dataplane:       dp,
		Log:             log,
	}
	if policyMgr != nil {
		serverCfg.Policy = policyMgr
	}
	serverCfg.Metrics = policyMetricsHandler{
		enforcer: policyEnforcer,
		ready: func() bool {
			return policyMgr != nil && policyMgr.cachesReady()
		},
	}
	serverCfg.ExtraReady = func() error {
		if policyMgr == nil {
			if policyUnavailableErr != nil {
				return fmt.Errorf("NetworkPolicy engine unavailable: %w", policyUnavailableErr)
			}
			return errors.New("NetworkPolicy engine unavailable")
		}
		if !policyMgr.cachesReady() {
			return errors.New("NetworkPolicy informers not synced")
		}
		return nil
	}
	srv, err := agent.NewServer(serverCfg)
	if err != nil {
		return err
	}
	ln, err := srv.ListenUnix()
	if err != nil {
		return err
	}
	defer func() {
		_ = ln.Close()
		srv.CleanupSocket()
	}()

	udsSrv := srv.HTTPServer()
	healthSrv := &http.Server{
		Addr:              cfg.HealthAddr,
		Handler:           srv.HealthHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		log.Info("grove-cni-agent UDS listening", "socket", cfg.SocketPath, "node", cfg.NodeName, "require_root_peer", cfg.RequireRootPeer)
		if sErr := udsSrv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
	}()
	go func() {
		log.Info("grove-cni-agent health listening", "addr", cfg.HealthAddr)
		if sErr := healthSrv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
	}()

	// 8. Periodic 30s maintenance loop: fail-closed 2-sweep orphan GC, cooled scale-down push,
	//    and 60s metadata SSRF rule self-healing.
	maintTicker := time.NewTicker(30 * time.Second)
	defer maintTicker.Stop()
	tickCount := 0

	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down grove-cni-agent")
			shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = udsSrv.Shutdown(shutCtx)
			_ = healthSrv.Shutdown(shutCtx)
			return nil

		case sErr := <-errCh:
			return sErr

		case <-maintTicker.C:
			tickCount++
			if podInformer.HasSynced() {
				pods, lErr := podLister.List(labels.Everything())
				if lErr == nil {
					activePods := make(map[string]struct{}, len(pods))
					for _, p := range pods {
						if p == nil {
							continue
						}
						if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
							continue
						}
						activePods[p.Namespace+"/"+p.Name] = struct{}{}
					}
					veths, _ := dp.ListHostVeths()
					reclaimed := pool.GCOrphans(true, activePods, veths)
					for _, lease := range reclaimed {
						log.Warn("grove-cni-agent reclaimed confirmed orphan pod IP lease",
							"pod", lease.PodNamespace+"/"+lease.PodName, "ip", lease.IP, "host_veth", lease.HostVeth)
						_ = dp.TeardownPod(lease.HostVeth, lease.IP, "", lease.IfName)
						policyMgr.RemovePod(lease.HostVeth)
					}
				}
			}
			// Reconcile host /32 routes for all active leases (idempotent RouteReplace) so routes
			// removed by host address changes or external route flushes self-heal.
			reconcileHostPodRoutes(dp, pool, log)

			// Push any newly cooled-down excess IPs for scale-down release.
			desired, releaseIDs := pool.ComputeSpecUpdate()
			updater.Request(desired, releaseIDs)

			// Re-verify metadata SSRF firewall rule every 60s against accidental host rule flushes.
			if tickCount%2 == 0 {
				if err := dp.EnforceMetadataBlock(); err != nil {
					log.Warn("grove-cni-agent failed re-enforcing metadata SSRF block", "error", err)
				}
			}
		}
	}
}

func reconcileHostPodRoutes(dp *dataplane.LinuxDataplane, pool *ipam.Pool, log *slog.Logger) {
	if dp == nil || pool == nil {
		return
	}
	veths, err := dp.ListHostVeths()
	if err != nil {
		return
	}
	for _, lease := range pool.ActiveLeases() {
		if lease.HostVeth == "" || lease.IP == "" {
			continue
		}
		if _, ok := veths[lease.HostVeth]; !ok {
			continue
		}
		if err := dp.EnsureHostRoute(lease.HostVeth, lease.IP); err != nil {
			if log != nil {
				log.Debug("grove-cni-agent failed reconciling host Pod route",
					"pod", lease.PodNamespace+"/"+lease.PodName, "ip", lease.IP, "host_veth", lease.HostVeth, "error", err)
			}
		}
	}
}

// networkPolicyRBACReady probes the ClusterRole grants needed by the policy informers. On an
// existing cluster upgrading before the controller reconciles new RBAC, the agent keeps running
// as a plain VPC-CNI instead of failing every CNI ADD or hammering the API server with 403s.
func networkPolicyRBACReady(ctx context.Context, cli kubernetes.Interface) bool {
	if cli == nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	opts := metav1.ListOptions{Limit: 1}
	if _, err := cli.NetworkingV1().NetworkPolicies(metav1.NamespaceAll).List(pctx, opts); apierrors.IsForbidden(err) {
		return false
	}
	if _, err := cli.CoreV1().Services(metav1.NamespaceAll).List(pctx, opts); apierrors.IsForbidden(err) {
		return false
	}
	if _, err := cli.CoreV1().Namespaces().List(pctx, opts); apierrors.IsForbidden(err) {
		return false
	}
	if _, err := cli.CoreV1().Nodes().List(pctx, opts); apierrors.IsForbidden(err) {
		return false
	}
	if _, err := cli.CoreV1().Pods(metav1.NamespaceAll).List(pctx, opts); apierrors.IsForbidden(err) {
		return false
	}
	one := int64(1)
	wopts := metav1.ListOptions{TimeoutSeconds: &one}
	watchCtx, wCancel := context.WithTimeout(ctx, 2*time.Second)
	w, err := cli.NetworkingV1().NetworkPolicies(metav1.NamespaceAll).Watch(watchCtx, wopts)
	wCancel()
	if apierrors.IsForbidden(err) {
		return false
	}
	if w != nil {
		w.Stop()
	}
	watchCtx, wCancel = context.WithTimeout(ctx, 2*time.Second)
	w, err = cli.CoreV1().Services(metav1.NamespaceAll).Watch(watchCtx, wopts)
	wCancel()
	if apierrors.IsForbidden(err) {
		return false
	}
	if w != nil {
		w.Stop()
	}
	watchCtx, wCancel = context.WithTimeout(ctx, 2*time.Second)
	w, err = cli.CoreV1().Namespaces().Watch(watchCtx, wopts)
	wCancel()
	if apierrors.IsForbidden(err) {
		return false
	}
	if w != nil {
		w.Stop()
	}
	watchCtx, wCancel = context.WithTimeout(ctx, 2*time.Second)
	w, err = cli.CoreV1().Nodes().Watch(watchCtx, wopts)
	wCancel()
	if apierrors.IsForbidden(err) {
		return false
	}
	if w != nil {
		w.Stop()
	}
	watchCtx, wCancel = context.WithTimeout(ctx, 2*time.Second)
	w, err = cli.CoreV1().Pods(metav1.NamespaceAll).Watch(watchCtx, wopts)
	wCancel()
	if apierrors.IsForbidden(err) {
		return false
	}
	if w != nil {
		w.Stop()
	}
	return true
}

func loadKubeConfig(kubeconfigPath string) (*rest.Config, error) {
	if kubeconfigPath != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
		if err != nil {
			return nil, fmt.Errorf("load kubeconfig %s: %w", kubeconfigPath, err)
		}
		cfg.Timeout = 15 * time.Second
		return cfg, nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster kubeconfig: %w", err)
	}
	cfg.Timeout = 15 * time.Second
	return cfg, nil
}

func ensureGroveNodeNetworkCR(ctx context.Context, dynCli dynamic.Interface, nodeName string, minWarm int, preferredSub string, log *slog.Logger) error {
	res := dynCli.Resource(groveNodeNetworkGVR)
	backoff := 1 * time.Second
	for {
		if _, err := res.Get(ctx, nodeName, metav1.GetOptions{}); err == nil {
			return nil
		} else if !apierrors.IsNotFound(err) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if log != nil {
				log.WarnContext(ctx, "grove-cni-agent failed reading GroveNodeNetwork; retrying", "node", nodeName, "backoff", backoff, "error", err)
			}
		} else {
			spec := map[string]any{
				"desiredPoolSize": int64(minWarm),
			}
			if preferredSub != "" {
				spec["preferredSubnetID"] = preferredSub
			}
			obj := &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "grove.leaflow.cloud/v1alpha1",
					"kind":       "GroveNodeNetwork",
					"metadata": map[string]any{
						"name": nodeName,
					},
					"spec": spec,
				},
			}
			if _, cErr := res.Create(ctx, obj, metav1.CreateOptions{}); cErr == nil || apierrors.IsAlreadyExists(cErr) {
				return nil
			} else if log != nil {
				log.WarnContext(ctx, "grove-cni-agent failed creating GroveNodeNetwork; retrying", "node", nodeName, "backoff", backoff, "error", cErr)
			}
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		backoff = min(backoff*2, 15*time.Second)
	}
}

func parseGNNStatus(u *unstructured.Unstructured) ([]ipam.PoolAddress, int) {
	maxPerPort, _, _ := unstructured.NestedInt64(u.Object, "status", "maxAddressesPerPort")
	rawAddrs, _, _ := unstructured.NestedSlice(u.Object, "status", "addresses")
	out := make([]ipam.PoolAddress, 0, len(rawAddrs))
	for _, item := range rawAddrs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		vlan, _, _ := unstructured.NestedInt64(m, "vlanID")
		out = append(out, ipam.PoolAddress{
			AddressID:  stringField(m, "addressID"),
			PortID:     stringField(m, "portID"),
			SubnetID:   stringField(m, "subnetID"),
			IP:         stringField(m, "ip"),
			CIDR:       stringField(m, "cidr"),
			Gateway:    stringField(m, "gateway"),
			MACAddress: stringField(m, "macAddress"),
			Mode:       stringField(m, "mode"),
			VlanID:     int32(vlan),
		})
	}
	return out, int(maxPerPort)
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

type specUpdater struct {
	dynCli            dynamic.Interface
	nodeName          string
	preferredSubnetID string
	log               *slog.Logger

	mu      sync.Mutex
	desired int
	relIDs  []string
	hasReq  bool
	wake    chan struct{}
}

func newSpecUpdater(dynCli dynamic.Interface, nodeName, preferredSubnetID string, log *slog.Logger) *specUpdater {
	return &specUpdater{
		dynCli:            dynCli,
		nodeName:          nodeName,
		preferredSubnetID: preferredSubnetID,
		log:               log,
		wake:              make(chan struct{}, 1),
	}
}

func (u *specUpdater) Request(desired int, releaseIDs []string) {
	sorted := slices.Clone(releaseIDs)
	slices.Sort(sorted)

	u.mu.Lock()
	u.desired = desired
	u.relIDs = sorted
	u.hasReq = true
	u.mu.Unlock()

	select {
	case u.wake <- struct{}{}:
	default:
	}
}

func (u *specUpdater) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-u.wake:
				u.mu.Lock()
				if !u.hasReq {
					u.mu.Unlock()
					continue
				}
				desired := u.desired
				relIDs := slices.Clone(u.relIDs)
				u.mu.Unlock()

				if err := u.applySpec(ctx, desired, relIDs); err != nil && ctx.Err() == nil {
					u.log.WarnContext(ctx, "grove-cni-agent failed updating GroveNodeNetwork.spec", "node", u.nodeName, "error", err)
				}
			}
		}
	}()
}

func (u *specUpdater) applySpec(ctx context.Context, desired int, releaseIDs []string) error {
	res := u.dynCli.Resource(groveNodeNetworkGVR)
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur, err := res.Get(ctx, u.nodeName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		curDesired, _, _ := unstructured.NestedInt64(cur.Object, "spec", "desiredPoolSize")
		curRel, _, _ := unstructured.NestedStringSlice(cur.Object, "spec", "releaseAddressIDs")
		curSub, _, _ := unstructured.NestedString(cur.Object, "spec", "preferredSubnetID")

		sortedCurRel := slices.Clone(curRel)
		slices.Sort(sortedCurRel)
		wantSub := curSub
		if wantSub == "" && u.preferredSubnetID != "" {
			wantSub = u.preferredSubnetID
		}
		if curDesired == int64(desired) && slices.Equal(sortedCurRel, releaseIDs) && curSub == wantSub {
			return nil
		}

		upd := cur.DeepCopy()
		if err := unstructured.SetNestedField(upd.Object, int64(desired), "spec", "desiredPoolSize"); err != nil {
			return err
		}
		if wantSub != "" {
			if err := unstructured.SetNestedField(upd.Object, wantSub, "spec", "preferredSubnetID"); err != nil {
				return err
			}
		}
		if len(releaseIDs) > 0 {
			if err := unstructured.SetNestedStringSlice(upd.Object, releaseIDs, "spec", "releaseAddressIDs"); err != nil {
				return err
			}
		} else {
			unstructured.RemoveNestedField(upd.Object, "spec", "releaseAddressIDs")
		}
		_, err = res.Update(ctx, upd, metav1.UpdateOptions{})
		return err
	})
}

func installCNIBinary(srcPath, dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp := dstPath + ".tmp"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}

func writeCNIConflist(dstPath, socketPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	doc := map[string]any{
		"cniVersion": "1.0.0",
		"name":       "grove-vpc",
		"plugins": []any{
			map[string]any{
				"type":       "grove-cni",
				"socketPath": socketPath,
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}
