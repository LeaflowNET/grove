package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/LeaflowNET/grove/internal/cni/dataplane"
	"github.com/LeaflowNET/grove/internal/cni/ipam"
	"github.com/LeaflowNET/grove/internal/cni/proto"
)

type fakeDataplane struct {
	mu          sync.Mutex
	failSetup   bool
	setupCalls  []dataplane.SetupPodInput
	teardownIPs []string
	activeVeths map[string]string
}

func (f *fakeDataplane) ConfigureHost() error        { return nil }
func (f *fakeDataplane) EnforceMetadataBlock() error { return nil }
func (f *fakeDataplane) SetupPod(in dataplane.SetupPodInput) (*dataplane.SetupPodResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setupCalls = append(f.setupCalls, in)
	if f.failSetup {
		return nil, errors.New("simulated netlink failure")
	}
	if f.activeVeths == nil {
		f.activeVeths = make(map[string]string)
	}
	f.activeVeths[in.HostVeth] = in.PodIP
	return &dataplane.SetupPodResult{
		HostVeth:   in.HostVeth,
		SandboxMAC: "02:42:ac:11:00:02",
		MTU:        1450,
	}, nil
}

func (f *fakeDataplane) TeardownPod(hostVeth, podIP, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.activeVeths, hostVeth)
	f.teardownIPs = append(f.teardownIPs, podIP)
	return nil
}

func (f *fakeDataplane) CheckPod(hostVeth, podIP, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if got, ok := f.activeVeths[hostVeth]; !ok || got != podIP {
		return errors.New("veth missing")
	}
	return nil
}

func (f *fakeDataplane) ListHostVeths() (map[string]struct{}, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]struct{}, len(f.activeVeths))
	for k := range f.activeVeths {
		out[k] = struct{}{}
	}
	return out, nil
}

func postUnix(t *testing.T, sockPath, path string, body any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	resp, err := cli.Post("http://localhost"+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func TestAgentServer_AddCheckDelAndRollbackOnSetupError(t *testing.T) {
	// Keep Unix socket path short (< 104 bytes on macOS sun_path limit).
	dir, err := os.MkdirTemp("/tmp", "gcni-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "c.sock")
	pool, err := ipam.NewPool(ipam.Config{MinWarm: 1, MaxWarm: 4})
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	pool.SyncFromCR([]ipam.PoolAddress{
		{AddressID: "pad_1", IP: "10.10.1.11", CIDR: "10.10.1.0/24", Gateway: "10.10.1.1", SubnetID: "sub_1"},
	}, 4)

	dp := &fakeDataplane{}
	srv, err := NewServer(Config{
		SocketPath:      sockPath,
		RequireRootPeer: false,
		Pool:            pool,
		Dataplane:       dp,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ln, err := srv.ListenUnix()
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	httpSrv := srv.HTTPServer()
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		srv.CleanupSocket()
	})

	// 1. SetupPod error must atomically roll back IP lease without cooldown!
	dp.failSetup = true
	respFail := postUnix(t, sockPath, "/v1/add", proto.AddRequest{
		ContainerID: "ctr-fail", IfName: "net1", NetNS: "/var/run/netns/c1", PodNamespace: "default", PodName: "p1",
	})
	respFail.Body.Close()
	if respFail.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on dataplane failure, got %d", respFail.StatusCode)
	}
	if _, ok := pool.Lookup("ctr-fail", "net1"); ok {
		t.Fatal("failed ADD must roll back IPAM lease")
	}

	// 2. Subsequent ADD succeeds immediately with the rolled-back IP & custom IfName!
	dp.failSetup = false
	respAdd := postUnix(t, sockPath, "/v1/add", proto.AddRequest{
		ContainerID: "ctr-ok", IfName: "net1", NetNS: "/var/run/netns/c2", PodNamespace: "default", PodName: "p2",
	})
	defer respAdd.Body.Close()
	if respAdd.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on ADD, got %d", respAdd.StatusCode)
	}
	var addOut proto.AddResponse
	if err := json.NewDecoder(respAdd.Body).Decode(&addOut); err != nil {
		t.Fatalf("decode add response: %v", err)
	}
	if addOut.IP != "10.10.1.11" || addOut.Gateway != proto.LinkLocalGateway || addOut.MTU != 1450 {
		t.Fatalf("unexpected AddResponse: %+v", addOut)
	}

	// 3. CHECK verifies live lease + dataplane.
	respCheck := postUnix(t, sockPath, "/v1/check", proto.CheckRequest{
		ContainerID: "ctr-ok", IfName: "net1", NetNS: "/var/run/netns/c2",
	})
	respCheck.Body.Close()
	if respCheck.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on CHECK, got %d", respCheck.StatusCode)
	}

	// 4. DEL tears down dataplane and releases lease.
	respDel := postUnix(t, sockPath, "/v1/del", proto.DelRequest{
		ContainerID: "ctr-ok", IfName: "net1", NetNS: "/var/run/netns/c2",
	})
	respDel.Body.Close()
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on DEL, got %d", respDel.StatusCode)
	}
	if _, ok := pool.Lookup("ctr-ok", "net1"); ok {
		t.Fatal("expected lease to be removed after DEL")
	}
}

type fakePolicyHook struct {
	failEnsure bool
	ensured    []string
	removed    []string
}

func (f *fakePolicyHook) EnsurePod(_ context.Context, _ proto.AddRequest, _ ipam.Lease, hostVeth string) error {
	if f.failEnsure {
		return errors.New("simulated policy apply failure")
	}
	f.ensured = append(f.ensured, hostVeth)
	return nil
}

func (f *fakePolicyHook) RemovePod(hostVeth string) {
	f.removed = append(f.removed, hostVeth)
}

func TestAgentServer_PolicyHookFailureRollsBackAndDELRemoves(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gcni-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "c.sock")
	pool, err := ipam.NewPool(ipam.Config{MinWarm: 1, MaxWarm: 4})
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	pool.SyncFromCR([]ipam.PoolAddress{{AddressID: "pad_1", IP: "10.10.2.11", CIDR: "10.10.2.0/24", Gateway: "10.10.2.1", SubnetID: "sub_1"}}, 4)
	dp := &fakeDataplane{}
	hook := &fakePolicyHook{failEnsure: true}
	srv, err := NewServer(Config{
		SocketPath:      sockPath,
		RequireRootPeer: false,
		Pool:            pool,
		Dataplane:       dp,
		Policy:          hook,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ln, err := srv.ListenUnix()
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	httpSrv := srv.HTTPServer()
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		srv.CleanupSocket()
	})

	resp := postUnix(t, sockPath, "/v1/add", proto.AddRequest{
		ContainerID: "ctr-policy-fail", IfName: "eth0", NetNS: "/var/run/netns/c3", PodNamespace: "default", PodName: "p3",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on policy failure, got %d", resp.StatusCode)
	}
	if _, ok := pool.Lookup("ctr-policy-fail", "eth0"); ok {
		t.Fatal("policy failure must roll back IPAM lease")
	}
	if dp.activeVeths[proto.HostVethName("ctr-policy-fail", "eth0")] != "" {
		t.Fatal("policy failure must tear down host veth")
	}

	hook.failEnsure = false
	respAdd := postUnix(t, sockPath, "/v1/add", proto.AddRequest{
		ContainerID: "ctr-policy-ok", IfName: "eth0", NetNS: "/var/run/netns/c4", PodNamespace: "default", PodName: "p4",
	})
	respAdd.Body.Close()
	if respAdd.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on ADD, got %d", respAdd.StatusCode)
	}
	hostVeth := proto.HostVethName("ctr-policy-ok", "eth0")
	if len(hook.ensured) != 1 || hook.ensured[0] != hostVeth {
		t.Fatalf("expected policy EnsurePod for %s, got %v", hostVeth, hook.ensured)
	}
	respDel := postUnix(t, sockPath, "/v1/del", proto.DelRequest{
		ContainerID: "ctr-policy-ok", IfName: "eth0", NetNS: "/var/run/netns/c4",
	})
	respDel.Body.Close()
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on DEL, got %d", respDel.StatusCode)
	}
	if len(hook.removed) == 0 || hook.removed[len(hook.removed)-1] != hostVeth {
		t.Fatalf("expected policy RemovePod for %s, got %v", hostVeth, hook.removed)
	}
}
