// Package ipam manages grove-cni-agent's node-local warm secondary-IP pool backed by the
// GroveNodeNetwork CR. It enforces 60s LRU conntrack cooldown on released IPs, atomic 0600 tmpfs
// lease persistence, immediate context-cancel rollback, and fail-closed 2-sweep orphan GC.
package ipam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LeaflowNET/grove/internal/cni/proto"
)

const (
	defaultMinWarm   = 2
	defaultMaxWarm   = 6
	defaultCooldown  = 60 * time.Second
	defaultOrphanAge = 120 * time.Second
)

// PoolAddress represents one authoritative Fabric secondary IPv4 address from GroveNodeNetwork.status.addresses[].
type PoolAddress struct {
	AddressID  string `json:"address_id"`
	PortID     string `json:"port_id"`
	SubnetID   string `json:"subnet_id"`
	IP         string `json:"ip"`
	CIDR       string `json:"cidr"`
	Gateway    string `json:"gateway"`
	MACAddress string `json:"mac_address"`
	Mode       string `json:"mode"`
	VlanID     int32  `json:"vlan_id"`
}

// Lease records one Pod interface's exclusive claim on a PoolAddress.
type Lease struct {
	ContainerID  string    `json:"container_id"`
	IfName       string    `json:"if_name"`
	PodNamespace string    `json:"pod_namespace"`
	PodName      string    `json:"pod_name"`
	PodUID       string    `json:"pod_uid"`
	AddressID    string    `json:"address_id"`
	IP           string    `json:"ip"`
	CIDR         string    `json:"cidr"`
	Gateway      string    `json:"gateway"`
	SubnetID     string    `json:"subnet_id"`
	HostVeth     string    `json:"host_veth"`
	Mode         string    `json:"mode"`
	VlanID       int32     `json:"vlan_id"`
	AllocatedAt  time.Time `json:"allocated_at"`
}

type orphanStrike struct {
	firstSeenAt time.Time
	strikes     int
}

type persistedState struct {
	Leases     map[string]Lease     `json:"leases"`
	ReleasedAt map[string]time.Time `json:"released_at"`
}

// Config configures a node-local warm IP Pool.
type Config struct {
	StatePath        string
	MinWarm          int
	MaxWarm          int
	Cooldown         time.Duration
	OrphanAge        time.Duration
	OnDesiredChanged func(desiredPoolSize int, releaseAddressIDs []string)
	Now              func() time.Time
}

// Pool coordinates node-local secondary IPv4 leasing, warm pool sizing, cooldown, and fail-closed GC.
type Pool struct {
	statePath        string
	minWarm          int
	maxWarm          int
	cooldown         time.Duration
	orphanAge        time.Duration
	onDesiredChanged func(desiredPoolSize int, releaseAddressIDs []string)
	now              func() time.Time

	mu            sync.Mutex
	addrs         map[string]PoolAddress // addressID -> PoolAddress
	maxPerPort    int
	crSynced      bool
	leases        map[string]Lease        // leaseKey(containerID, ifName) -> Lease
	addrToLease   map[string]string       // addressID -> leaseKey
	releasedAt    map[string]time.Time    // addressID -> release timestamp
	orphanStrikes map[string]orphanStrike // leaseKey -> 2-sweep strike state
	waiters       []chan struct{}
}

// NewPool constructs a warm IP Pool and restores any persisted lease state from StatePath.
func NewPool(cfg Config) (*Pool, error) {
	minWarm := cfg.MinWarm
	if minWarm <= 0 {
		minWarm = defaultMinWarm
	}
	maxWarm := cfg.MaxWarm
	if maxWarm < minWarm {
		maxWarm = max(defaultMaxWarm, minWarm)
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultCooldown
	}
	orphanAge := cfg.OrphanAge
	if orphanAge <= 0 {
		orphanAge = defaultOrphanAge
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	p := &Pool{
		statePath:        strings.TrimSpace(cfg.StatePath),
		minWarm:          minWarm,
		maxWarm:          maxWarm,
		cooldown:         cooldown,
		orphanAge:        orphanAge,
		onDesiredChanged: cfg.OnDesiredChanged,
		now:              nowFn,
		addrs:            make(map[string]PoolAddress),
		leases:           make(map[string]Lease),
		addrToLease:      make(map[string]string),
		releasedAt:       make(map[string]time.Time),
		orphanStrikes:    make(map[string]orphanStrike),
	}
	if err := p.loadState(); err != nil {
		return nil, err
	}
	return p, nil
}

func leaseKey(containerID, ifName string) string {
	iface := strings.TrimSpace(ifName)
	if iface == "" {
		iface = "eth0"
	}
	return strings.TrimSpace(containerID) + "\x00" + iface
}

// Ready reports whether GroveNodeNetwork status has been observed at least once.
func (p *Pool) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.crSynced
}

// SyncFromCR updates the authoritative address pool from GroveNodeNetwork.status and wakes
// any blocked Allocate calls.
func (p *Pool) SyncFromCR(addrs []PoolAddress, maxPerPort int) {
	p.mu.Lock()
	p.crSynced = true
	if maxPerPort > 0 {
		p.maxPerPort = maxPerPort
	}
	nextAddrs := make(map[string]PoolAddress, len(addrs))
	for _, a := range addrs {
		id := strings.TrimSpace(a.AddressID)
		ip := strings.TrimSpace(a.IP)
		if id == "" || ip == "" {
			continue
		}
		a.AddressID = id
		a.IP = ip
		if strings.TrimSpace(a.Mode) == "" {
			a.Mode = "secondary_ip"
		}
		nextAddrs[id] = a
	}
	p.addrs = nextAddrs
	// Prune cooldown entries for addresses no longer present on the port.
	for id := range p.releasedAt {
		if _, ok := nextAddrs[id]; !ok {
			delete(p.releasedAt, id)
		}
	}
	p.broadcastWaitersLocked()
	desired, releaseIDs := p.computeSpecLocked(0)
	cb := p.onDesiredChanged
	p.mu.Unlock()

	if cb != nil {
		cb(desired, releaseIDs)
	}
}

// Allocate claims an available secondary IPv4 address for (containerID, ifName).
// If no warm IP is immediately available, it requests scale-up via OnDesiredChanged and blocks
// until SyncFromCR supplies a fresh IP or ctx is cancelled.
func (p *Pool) Allocate(ctx context.Context, req proto.AddRequest) (Lease, error) {
	cid := strings.TrimSpace(req.ContainerID)
	if cid == "" {
		return Lease{}, errors.New("container_id is required")
	}
	ifName := strings.TrimSpace(req.IfName)
	if ifName == "" {
		ifName = "eth0"
	}
	key := leaseKey(cid, ifName)

	for {
		p.mu.Lock()
		if existing, ok := p.leases[key]; ok {
			if _, stillPresent := p.addrs[existing.AddressID]; stillPresent {
				p.mu.Unlock()
				return existing, nil
			}
			// Stale lease for an address already removed from the Fabric port: clear and reallocate.
			delete(p.leases, key)
			delete(p.addrToLease, existing.AddressID)
			delete(p.orphanStrikes, key)
		}

		if chosen, ok := p.pickFreeAddressLocked(); ok {
			lease := Lease{
				ContainerID:  cid,
				IfName:       ifName,
				PodNamespace: strings.TrimSpace(req.PodNamespace),
				PodName:      strings.TrimSpace(req.PodName),
				PodUID:       strings.TrimSpace(req.PodUID),
				AddressID:    chosen.AddressID,
				IP:           chosen.IP,
				CIDR:         chosen.CIDR,
				Gateway:      chosen.Gateway,
				SubnetID:     chosen.SubnetID,
				HostVeth:     proto.HostVethName(cid, ifName),
				Mode:         chosen.Mode,
				VlanID:       chosen.VlanID,
				AllocatedAt:  p.now().UTC(),
			}
			p.leases[key] = lease
			p.addrToLease[chosen.AddressID] = key
			delete(p.releasedAt, chosen.AddressID)
			delete(p.orphanStrikes, key)
			_ = p.persistLocked()
			desired, releaseIDs := p.computeSpecLocked(0)
			cb := p.onDesiredChanged
			p.mu.Unlock()

			if cb != nil {
				cb(desired, releaseIDs)
			}
			return lease, nil
		}

		// No free IP available right now: if we're already at the port hard cap, fail fast if all are leased.
		if p.crSynced && p.maxPerPort > 0 && len(p.leases) >= p.maxPerPort {
			maxCap := p.maxPerPort
			p.mu.Unlock()
			return Lease{}, fmt.Errorf("node secondary IP capacity exhausted (%d/%d allocated)", maxCap, maxCap)
		}

		// Trigger scale-up (request at least +1 beyond current pool size, topped up by minWarm)
		// and register a wakeup channel before releasing the mutex.
		desired, _ := p.computeSpecLocked(1)
		cb := p.onDesiredChanged
		ch := make(chan struct{}, 1)
		p.waiters = append(p.waiters, ch)
		p.mu.Unlock()

		if cb != nil {
			cb(desired, nil)
		}

		select {
		case <-ctx.Done():
			p.removeWaiter(ch)
			return Lease{}, fmt.Errorf("timed out waiting for warm secondary IP from GroveNodeNetwork: %w", ctx.Err())
		case <-ch:
		}
	}
}

// RollbackLease immediately releases a lease that failed during Pod NetNS setup (never exposed
// to running traffic), so it is immediately reusable without waiting the 60s conntrack cooldown.
func (p *Pool) RollbackLease(containerID, ifName string) {
	key := leaseKey(containerID, ifName)
	p.mu.Lock()
	lease, ok := p.leases[key]
	if ok {
		delete(p.leases, key)
		delete(p.addrToLease, lease.AddressID)
		delete(p.orphanStrikes, key)
		_ = p.persistLocked()
		p.broadcastWaitersLocked()
	}
	p.mu.Unlock()
}

// Release releases a Pod's IP lease, stamps a 60s LRU conntrack cooldown on the address, and
// returns the released lease (if found).
func (p *Pool) Release(containerID, ifName string) (Lease, bool) {
	key := leaseKey(containerID, ifName)
	p.mu.Lock()
	lease, ok := p.leases[key]
	if !ok {
		p.mu.Unlock()
		return Lease{}, false
	}
	delete(p.leases, key)
	delete(p.addrToLease, lease.AddressID)
	delete(p.orphanStrikes, key)
	p.releasedAt[lease.AddressID] = p.now().UTC()
	_ = p.persistLocked()
	p.broadcastWaitersLocked()
	desired, releaseIDs := p.computeSpecLocked(0)
	cb := p.onDesiredChanged
	p.mu.Unlock()

	if cb != nil {
		cb(desired, releaseIDs)
	}
	return lease, true
}

// Lookup returns the current active Lease for (containerID, ifName).
func (p *Pool) Lookup(containerID, ifName string) (Lease, bool) {
	key := leaseKey(containerID, ifName)
	p.mu.Lock()
	defer p.mu.Unlock()
	l, ok := p.leases[key]
	return l, ok
}

// ActiveLeases returns a stable snapshot of all active Pod leases.
func (p *Pool) ActiveLeases() []Lease {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Lease, 0, len(p.leases))
	for _, lease := range p.leases {
		out = append(out, lease)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].ContainerID < out[j].ContainerID
	})
	return out
}

// ComputeSpecUpdate returns the current desiredPoolSize and cooled-down excess releaseAddressIDs
// to write into GroveNodeNetwork.spec.
func (p *Pool) ComputeSpecUpdate() (int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.computeSpecLocked(0)
}

// GCOrphans implements fail-closed 2-sweep orphan lease garbage collection:
//   - If !podInformerSynced, returns immediately without mutating any strike or lease (fail-closed!).
//   - A lease is considered orphaned if its host veth is missing (when existingVeths != nil) OR
//     its Pod (<namespace>/<name>) is absent from activePodKeys.
//   - Requires >= 2 consecutive sweeps AND >= orphanAge (120s) since first missing observation
//     before reclaiming the lease (with 60s conntrack cooldown).
func (p *Pool) GCOrphans(podInformerSynced bool, activePodKeys map[string]struct{}, existingVeths map[string]struct{}) []Lease {
	if !podInformerSynced {
		return nil
	}
	now := p.now().UTC()

	p.mu.Lock()
	var reclaimed []Lease
	for key, lease := range p.leases {
		vethMissing := false
		if existingVeths != nil {
			_, vethExists := existingVeths[lease.HostVeth]
			vethMissing = !vethExists
		}
		podMissing := false
		if lease.PodNamespace != "" && lease.PodName != "" {
			podKey := lease.PodNamespace + "/" + lease.PodName
			_, podActive := activePodKeys[podKey]
			podMissing = !podActive
		}
		if !vethMissing && !podMissing {
			delete(p.orphanStrikes, key)
			continue
		}
		st, seen := p.orphanStrikes[key]
		if !seen {
			p.orphanStrikes[key] = orphanStrike{
				firstSeenAt: now,
				strikes:     1,
			}
			continue
		}
		st.strikes++
		p.orphanStrikes[key] = st
		if st.strikes >= 2 && now.Sub(st.firstSeenAt) >= p.orphanAge {
			delete(p.leases, key)
			delete(p.addrToLease, lease.AddressID)
			delete(p.orphanStrikes, key)
			p.releasedAt[lease.AddressID] = now
			reclaimed = append(reclaimed, lease)
		}
	}
	if len(reclaimed) > 0 {
		_ = p.persistLocked()
		p.broadcastWaitersLocked()
	}
	desired, releaseIDs := p.computeSpecLocked(0)
	cb := p.onDesiredChanged
	p.mu.Unlock()

	if len(reclaimed) > 0 && cb != nil {
		cb(desired, releaseIDs)
	}
	return reclaimed
}

func (p *Pool) pickFreeAddressLocked() (PoolAddress, bool) {
	now := p.now().UTC()
	type candidate struct {
		addr       PoolAddress
		releasedAt time.Time
		cooled     bool
	}
	var cooledList []candidate
	var hotList []candidate

	for id, addr := range p.addrs {
		if _, leased := p.addrToLease[id]; leased {
			continue
		}
		relAt, wasReleased := p.releasedAt[id]
		if !wasReleased || now.Sub(relAt) >= p.cooldown {
			cooledList = append(cooledList, candidate{addr: addr, releasedAt: relAt, cooled: true})
		} else {
			hotList = append(hotList, candidate{addr: addr, releasedAt: relAt, cooled: false})
		}
	}
	if len(cooledList) > 0 {
		// Prefer never-used or oldest-released IP (LRU) for maximum conntrack safety.
		sort.Slice(cooledList, func(i, j int) bool {
			if !cooledList[i].releasedAt.Equal(cooledList[j].releasedAt) {
				return cooledList[i].releasedAt.Before(cooledList[j].releasedAt)
			}
			return cooledList[i].addr.AddressID < cooledList[j].addr.AddressID
		})
		return cooledList[0].addr, true
	}
	// If we are already at the Fabric port's max_addresses_per_port cap and cannot allocate a fresh IP,
	// fall back to the oldest cooling IP rather than permanently failing Pod scheduling.
	if len(hotList) > 0 && p.maxPerPort > 0 && len(p.addrs) >= p.maxPerPort {
		sort.Slice(hotList, func(i, j int) bool {
			if !hotList[i].releasedAt.Equal(hotList[j].releasedAt) {
				return hotList[i].releasedAt.Before(hotList[j].releasedAt)
			}
			return hotList[i].addr.AddressID < hotList[j].addr.AddressID
		})
		return hotList[0].addr, true
	}
	return PoolAddress{}, false
}

func (p *Pool) computeSpecLocked(extraNeeded int) (int, []string) {
	leasedCount := len(p.leases)
	desired := leasedCount + p.minWarm + extraNeeded
	if desired < p.minWarm {
		desired = p.minWarm
	}
	if p.maxPerPort > 0 && desired > p.maxPerPort {
		desired = p.maxPerPort
	}
	// Never automatically ask Fabric to release warm addresses: releaseAddressIDs is applied
	// asynchronously after spec sync, so an address marked idle can be leased by a concurrent
	// Pod CNI ADD in between and then be retired under the running Pod (causing Fabric port
	// security to drop its traffic). Keeping allocated addresses until node teardown is safe;
	// the warm pool is already bounded by the port's Fabric max_ipv4 limit.
	if len(p.addrs) > desired {
		desired = len(p.addrs)
	}
	if p.maxPerPort > 0 && desired > p.maxPerPort {
		desired = p.maxPerPort
	}
	return desired, nil
}

func (p *Pool) broadcastWaitersLocked() {
	for _, ch := range p.waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	p.waiters = nil
}

func (p *Pool) removeWaiter(target chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.waiters[:0]
	for _, ch := range p.waiters {
		if ch != target {
			out = append(out, ch)
		}
	}
	p.waiters = out
}

func (p *Pool) persistLocked() error {
	if p.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p.statePath), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedState{
		Leases:     p.leases,
		ReleasedAt: p.releasedAt,
	})
	if err != nil {
		return err
	}
	tmp := p.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.statePath)
}

func (p *Pool) loadState() error {
	if p.statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(p.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read ipam state %s: %w", p.statePath, err)
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode ipam state %s: %w", p.statePath, err)
	}
	if st.Leases != nil {
		p.leases = st.Leases
		for k, l := range st.Leases {
			if l.AddressID != "" {
				p.addrToLease[l.AddressID] = k
			}
		}
	}
	if st.ReleasedAt != nil {
		p.releasedAt = st.ReleasedAt
	}
	return nil
}
