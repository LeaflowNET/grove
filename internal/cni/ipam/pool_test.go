package ipam

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/LeaflowNET/grove/internal/cni/proto"
)

func TestPool_WarmAllocateCooldownScaleUpAndPersistence(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

	var (
		cbMu         sync.Mutex
		lastDesired  int
		lastReleases []string
	)
	pool, err := NewPool(Config{
		StatePath: stateFile,
		MinWarm:   2,
		MaxWarm:   3,
		Cooldown:  60 * time.Second,
		Now:       func() time.Time { return now },
		OnDesiredChanged: func(desired int, rel []string) {
			cbMu.Lock()
			lastDesired = desired
			lastReleases = rel
			cbMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}

	pool.SyncFromCR([]PoolAddress{
		{AddressID: "pad_1", IP: "10.10.1.11", CIDR: "10.10.1.0/24", Gateway: "10.10.1.1"},
		{AddressID: "pad_2", IP: "10.10.1.12", CIDR: "10.10.1.0/24", Gateway: "10.10.1.1"},
	}, 5)

	// 1. Allocate first pod -> gets pad_1, triggers warm scale-up (1 leased + 2 warm = 3).
	l1, err := pool.Allocate(context.Background(), proto.AddRequest{
		ContainerID:  "ctr-1",
		IfName:       "eth0",
		PodNamespace: "default",
		PodName:      "web-1",
	})
	if err != nil {
		t.Fatalf("allocate 1: %v", err)
	}
	if l1.AddressID != "pad_1" || l1.IP != "10.10.1.11" {
		t.Fatalf("unexpected lease 1: %+v", l1)
	}
	cbMu.Lock()
	gotDesired := lastDesired
	cbMu.Unlock()
	if gotDesired != 3 {
		t.Fatalf("expected desiredPoolSize=3 after 1 lease + 2 minWarm, got %d", gotDesired)
	}

	// 2. Release ctr-1 -> pad_1 enters 60s cooldown. Next allocate must pick pad_2 instead of pad_1!
	if _, ok := pool.Release("ctr-1", "eth0"); !ok {
		t.Fatal("expected release to succeed")
	}
	now = now.Add(10 * time.Second)
	l2, err := pool.Allocate(context.Background(), proto.AddRequest{
		ContainerID:  "ctr-2",
		IfName:       "eth0",
		PodNamespace: "default",
		PodName:      "web-2",
	})
	if err != nil {
		t.Fatalf("allocate 2: %v", err)
	}
	if l2.AddressID != "pad_2" {
		t.Fatalf("expected cooled-down pad_2 instead of cooling pad_1, got %s", l2.AddressID)
	}

	// 3. Reloading pool from persisted state file must retain ctr-2 lease and pad_1 cooldown!
	reloaded, err := NewPool(Config{
		StatePath: stateFile,
		MinWarm:   2,
		MaxWarm:   3,
		Cooldown:  60 * time.Second,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reload pool: %v", err)
	}
	if got, ok := reloaded.Lookup("ctr-2", "eth0"); !ok || got.IP != "10.10.1.12" {
		t.Fatalf("expected persisted lease for ctr-2, got ok=%v lease=%+v", ok, got)
	}

	// 4. Warm addresses must never be auto-released: an async Fabric release could race with a
	// concurrent Pod lease of the same address and retire an IP that is actively in use.
	now = now.Add(90 * time.Second)
	pool.SyncFromCR([]PoolAddress{
		{AddressID: "pad_1", IP: "10.10.1.11"},
		{AddressID: "pad_2", IP: "10.10.1.12"},
		{AddressID: "pad_3", IP: "10.10.1.13"},
		{AddressID: "pad_4", IP: "10.10.1.14"},
		{AddressID: "pad_5", IP: "10.10.1.15"},
	}, 5)
	cbMu.Lock()
	rels := append([]string(nil), lastReleases...)
	gotDesired = lastDesired
	cbMu.Unlock()
	if len(rels) != 0 {
		t.Fatalf("warm pool must not request release of allocated addresses, got %v", rels)
	}
	if gotDesired != 5 {
		t.Fatalf("expected desiredPoolSize to keep all 5 allocated addresses, got %d", gotDesired)
	}
}

func TestPool_AllocateWaitsAndCancelsCleanly(t *testing.T) {
	pool, err := NewPool(Config{MinWarm: 2, MaxWarm: 4})
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	pool.SyncFromCR(nil, 4)

	// Cancelled context returns immediately without leaking any lease.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := pool.Allocate(cancelCtx, proto.AddRequest{ContainerID: "ctr-timeout", IfName: "eth0"}); err == nil {
		t.Fatal("expected timeout error when pool is empty")
	}

	// Async SyncFromCR unblocks waiting Allocate immediately.
	go func() {
		time.Sleep(30 * time.Millisecond)
		pool.SyncFromCR([]PoolAddress{
			{AddressID: "pad_new", IP: "10.10.1.99", CIDR: "10.10.1.0/24", Gateway: "10.10.1.1"},
		}, 4)
	}()

	l, err := pool.Allocate(context.Background(), proto.AddRequest{ContainerID: "ctr-wait", IfName: "eth0"})
	if err != nil {
		t.Fatalf("expected blocked allocate to succeed once CR syncs: %v", err)
	}
	if l.AddressID != "pad_new" {
		t.Fatalf("expected pad_new, got %s", l.AddressID)
	}
}

func TestPool_FailClosedTwoSweepOrphanGC(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	pool, err := NewPool(Config{
		MinWarm:   1,
		MaxWarm:   4,
		OrphanAge: 120 * time.Second,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	pool.SyncFromCR([]PoolAddress{
		{AddressID: "pad_1", IP: "10.10.1.11"},
		{AddressID: "pad_2", IP: "10.10.1.12"},
	}, 4)

	l1, _ := pool.Allocate(context.Background(), proto.AddRequest{
		ContainerID: "ctr-alive", IfName: "eth0", PodNamespace: "default", PodName: "alive",
	})
	l2, _ := pool.Allocate(context.Background(), proto.AddRequest{
		ContainerID: "ctr-orphan", IfName: "eth0", PodNamespace: "default", PodName: "dead",
	})

	activePods := map[string]struct{}{"default/alive": {}}
	existingVeths := map[string]struct{}{l1.HostVeth: {}} // l2 veth missing and pod absent

	// 1. Fail-closed when Pod informer has NOT synced: MUST reclaim nothing!
	if got := pool.GCOrphans(false, nil, existingVeths); len(got) != 0 {
		t.Fatalf("fail-closed GC must reclaim 0 leases when podInformerSynced=false, got %d", len(got))
	}

	// 2. Sweep 1 (t=0s): marks ctr-orphan strike 1, reclaims nothing.
	if got := pool.GCOrphans(true, activePods, existingVeths); len(got) != 0 {
		t.Fatalf("sweep 1 must not reclaim immediately, got %d", len(got))
	}

	// 3. Sweep 2 too early (t=60s < 120s): still reclaims nothing!
	now = now.Add(60 * time.Second)
	if got := pool.GCOrphans(true, activePods, existingVeths); len(got) != 0 {
		t.Fatalf("must not reclaim before 120s orphanAge, got %d", len(got))
	}

	// 4. Sweep 3 at t=130s (>= 120s, >= 2 strikes): reclaims strictly ctr-orphan!
	now = now.Add(70 * time.Second)
	got := pool.GCOrphans(true, activePods, existingVeths)
	if len(got) != 1 || got[0].ContainerID != l2.ContainerID {
		t.Fatalf("expected strictly ctr-orphan reclaimed, got %+v", got)
	}
	if _, ok := pool.Lookup("ctr-alive", "eth0"); !ok {
		t.Fatal("alive lease must remain intact")
	}
}
