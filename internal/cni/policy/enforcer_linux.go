//go:build linux

package policy

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/LeaflowNET/grove/internal/cni/proto"
)

//go:embed bpf/policy.bpf.o
var policyBPFObject []byte

const (
	mapIngressPolicyV4 = "grove_ingress_policy_map_v4"
	mapIngressPolicyV6 = "grove_ingress_policy_map_v6"
	mapEgressPolicyV4  = "grove_egress_policy_map_v4"
	mapEgressPolicyV6  = "grove_egress_policy_map_v6"
	mapIngressState    = "grove_ingress_state_map"
	mapEgressState     = "grove_egress_state_map"
	mapConntrack       = "grove_conntrack_map"
	mapStats           = "grove_stats_map"

	progPodIngress = "grove_handle_pod_ingress"
	progPodEgress  = "grove_handle_pod_egress"

	tcFilterPriority = 1
	tcFilterHandle   = 1
)

// Wire layouts must match internal/cni/policy/bpf/policy.bpf.c exactly.
type wireRule struct {
	Protocol  uint32
	StartPort uint32
	EndPort   uint32
}

type wireRuleSet struct {
	Rules [MaxRulesPerPrefix]wireRule
}

type wireLPMKeyV4 struct {
	PrefixLen uint32
	Addr      [4]byte
}

type wireLPMKeyV6 struct {
	PrefixLen uint32
	Addr      [16]byte
}

type wirePodState struct {
	State      uint32
	Generation uint32
}

type wireConntrackKey struct {
	SrcAddr  [16]byte
	DstAddr  [16]byte
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
	Family   uint8
	Pad      [2]uint8
	IfIndex  uint32
}

type dirState struct {
	attached    bool
	policyMapV4 *ebpf.Map
	policyMapV6 *ebpf.Map
	stateMap    *ebpf.Map
	program     *ebpf.Program
	state       wirePodState
	valuesV4    map[wireLPMKeyV4]wireRuleSet
	valuesV6    map[wireLPMKeyV6]wireRuleSet
	parent      uint32
	filterName  string
	stateMapID  string
}

type podEntry struct {
	hostVeth string
	podIP    netip.Addr
	ifindex  int
	coll     *ebpf.Collection
	ingress  dirState
	egress   dirState
}

type linuxEnforcer struct {
	log       *slog.Logger
	spec      *ebpf.CollectionSpec
	btfCache  *btf.Cache
	conntrack *ebpf.Map
	stats     *ebpf.Map

	mu           sync.Mutex
	pods         map[string]*podEntry
	checked      map[string]struct{} // host veths already checked for stale filters from a prior agent
	ifindexOwner map[int]string      // ifindex -> host veth currently owning it
	dirtyIfindex map[int]struct{}    // ifindexes whose conntrack entries may be stale after pod removal
	gen          uint32
	closed       bool
}

func newPlatformEnforcer(log *slog.Logger) (Enforcer, error) {
	if log == nil {
		log = slog.Default()
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(policyBPFObject))
	if err != nil {
		return nil, fmt.Errorf("load policy BPF ELF: %w", err)
	}
	ctSpec := spec.Maps[mapConntrack]
	statsSpec := spec.Maps[mapStats]
	if ctSpec == nil || statsSpec == nil {
		return nil, errors.New("policy BPF ELF missing conntrack/stats maps")
	}
	conntrack, err := ebpf.NewMap(ctSpec.Copy())
	if err != nil {
		return nil, fmt.Errorf("create conntrack map: %w", err)
	}
	stats, err := ebpf.NewMap(statsSpec.Copy())
	if err != nil {
		_ = conntrack.Close()
		return nil, fmt.Errorf("create stats map: %w", err)
	}
	seed := uint32(time.Now().UnixNano())
	if seed == 0 {
		seed = 1
	}
	return &linuxEnforcer{
		log:          log,
		spec:         spec,
		btfCache:     btf.NewCache(),
		conntrack:    conntrack,
		stats:        stats,
		pods:         make(map[string]*podEntry),
		checked:      make(map[string]struct{}),
		ifindexOwner: make(map[int]string),
		dirtyIfindex: make(map[int]struct{}),
		gen:          seed,
	}, nil
}

func (e *linuxEnforcer) nextGen(prev uint32) uint32 {
	if prev != 0 {
		next := prev + 1
		if next == 0 {
			next = 1
		}
		return next
	}
	e.gen++
	if e.gen == 0 {
		e.gen = 1
	}
	return e.gen
}

func (e *linuxEnforcer) UpsertPod(target PodTarget, compiled CompiledPod) error {
	hostVeth := strings.TrimSpace(target.HostVeth)
	if hostVeth == "" {
		return errors.New("network policy: empty host veth")
	}
	if !target.PodIP.IsValid() || (!target.PodIP.Is4() && !target.PodIP.Is6()) {
		return fmt.Errorf("network policy: invalid pod address %q", target.PodIP)
	}
	wantIngress := compiled.IngressIsolated
	wantEgress := compiled.EgressIsolated

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("network policy enforcer is closed")
	}

	ent := e.pods[hostVeth]
	if !wantIngress && !wantEgress {
		if ent != nil {
			e.removeLocked(hostVeth, ent)
			return nil
		}
		// On the first time this agent process sees a Pod, sweep any grove policy filters left
		// attached by a previous agent process while the Pod was unselected/removed.
		if _, seen := e.checked[hostVeth]; !seen {
			e.checked[hostVeth] = struct{}{}
			if link, lErr := netlink.LinkByName(hostVeth); lErr == nil && link != nil {
				idx := link.Attrs().Index
				_ = detachTCFilter(idx, netlink.HANDLE_MIN_EGRESS, "grove_policy_ingress")
				_ = detachTCFilter(idx, netlink.HANDLE_MIN_INGRESS, "grove_policy_egress")
			}
		}
		return nil
	}

	ingV4, ingV6, err := encodeRuleSets(compiled.Ingress)
	if err != nil {
		return fmt.Errorf("network policy ingress: %w", err)
	}
	egrV4, egrV6, err := encodeRuleSets(compiled.Egress)
	if err != nil {
		return fmt.Errorf("network policy egress: %w", err)
	}

	if ent != nil {
		link, lErr := netlink.LinkByName(hostVeth)
		if lErr != nil || link == nil || link.Attrs().Index != ent.ifindex || ent.podIP != target.PodIP {
			// The veth was recreated (e.g. CNI ADD idempotent retry) or its identity changed.
			// Drop the stale entry without detaching by the old ifindex (it may already be
			// reused by another Pod) and load a fresh collection for the current veth.
			e.dropEntryLocked(hostVeth, ent)
			ent = nil
		}
	}
	if ent == nil {
		loaded, err := e.loadPodLocked(target, wantIngress, wantEgress)
		if err != nil {
			return err
		}
		ent = loaded
		e.pods[hostVeth] = ent
	}

	if err := e.applyDirectionLocked(ent, &ent.ingress, wantIngress, ingV4, ingV6); err != nil {
		return fmt.Errorf("network policy ingress for %s: %w", hostVeth, err)
	}
	if err := e.applyDirectionLocked(ent, &ent.egress, wantEgress, egrV4, egrV6); err != nil {
		return fmt.Errorf("network policy egress for %s: %w", hostVeth, err)
	}
	return nil
}

func (e *linuxEnforcer) loadPodLocked(target PodTarget, wantIngress, wantEgress bool) (*podEntry, error) {
	coll, err := ebpf.NewCollectionWithOptions(e.spec.Copy(), ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			mapConntrack: e.conntrack,
			mapStats:     e.stats,
		},
		Cache: e.btfCache,
	})
	if err != nil {
		return nil, fmt.Errorf("load per-pod policy collection: %w", err)
	}
	closeOnErr := func(e error) (*podEntry, error) {
		coll.Close()
		return nil, e
	}
	ingV4Map := coll.Maps[mapIngressPolicyV4]
	ingV6Map := coll.Maps[mapIngressPolicyV6]
	egrV4Map := coll.Maps[mapEgressPolicyV4]
	egrV6Map := coll.Maps[mapEgressPolicyV6]
	ingState := coll.Maps[mapIngressState]
	egrState := coll.Maps[mapEgressState]
	ingProg := coll.Programs[progPodIngress]
	egrProg := coll.Programs[progPodEgress]
	if ingV4Map == nil || ingV6Map == nil || egrV4Map == nil || egrV6Map == nil ||
		ingState == nil || egrState == nil || ingProg == nil || egrProg == nil {
		return closeOnErr(errors.New("policy BPF collection is missing expected maps/programs"))
	}
	link, err := netlink.LinkByName(target.HostVeth)
	if err != nil {
		return closeOnErr(fmt.Errorf("lookup host veth %s: %w", target.HostVeth, err))
	}
	ent := &podEntry{
		hostVeth: target.HostVeth,
		podIP:    target.PodIP,
		ifindex:  link.Attrs().Index,
		coll:     coll,
		ingress: dirState{
			policyMapV4: ingV4Map,
			policyMapV6: ingV6Map,
			stateMap:    ingState,
			program:     ingProg,
			stateMapID:  mapIngressState,
			valuesV4:    make(map[wireLPMKeyV4]wireRuleSet),
			valuesV6:    make(map[wireLPMKeyV6]wireRuleSet),
			parent:      netlink.HANDLE_MIN_EGRESS, // packets leaving host toward the Pod
			filterName:  "grove_policy_ingress",
		},
		egress: dirState{
			policyMapV4: egrV4Map,
			policyMapV6: egrV6Map,
			stateMap:    egrState,
			program:     egrProg,
			stateMapID:  mapEgressState,
			valuesV4:    make(map[wireLPMKeyV4]wireRuleSet),
			valuesV6:    make(map[wireLPMKeyV6]wireRuleSet),
			parent:      netlink.HANDLE_MIN_INGRESS, // packets entering host from the Pod
			filterName:  "grove_policy_egress",
		},
	}
	// Remove stale grove filters for directions that are no longer isolated. Desired directions
	// keep any previous-agent filter until FilterReplace atomically swaps in the new program after
	// maps/state are ready (avoids an unprotected default-allow window during take-over).
	if !wantIngress {
		_ = detachTCFilter(ent.ifindex, netlink.HANDLE_MIN_EGRESS, "grove_policy_ingress")
	}
	if !wantEgress {
		_ = detachTCFilter(ent.ifindex, netlink.HANDLE_MIN_INGRESS, "grove_policy_egress")
	}
	// Initialize both directions to shared-generation default-allow before any TC filter walks maps.
	gen := e.nextGen(0)
	ent.ingress.state = wirePodState{State: 0, Generation: gen}
	ent.egress.state = wirePodState{State: 0, Generation: gen}
	for _, st := range []*dirState{&ent.ingress, &ent.egress} {
		if err := st.stateMap.Update(uint32(0), &st.state, ebpf.UpdateAny); err != nil {
			return closeOnErr(fmt.Errorf("initialize %s: %w", st.stateMapID, err))
		}
	}
	// Only pay the O(conntrack) sweep when this ifindex was previously owned by another Pod
	// (kernel ifindex reuse) or marked dirty by removal; normal Pod ADD has no full-map scan.
	_, dirty := e.dirtyIfindex[ent.ifindex]
	prevOwner := e.ifindexOwner[ent.ifindex]
	if dirty || (prevOwner != "" && prevOwner != target.HostVeth) {
		e.purgeConntrackIfindexLocked(ent.ifindex)
		delete(e.dirtyIfindex, ent.ifindex)
	}
	e.ifindexOwner[ent.ifindex] = target.HostVeth
	return ent, nil
}

func boolState(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}

// writePodStateLocked writes the shared Pod-level generation into both direction state maps.
// Ingress and egress programs share one generation so reverse conntrack entries are invalidated
// by any policy change in either direction.
func (e *linuxEnforcer) writePodStateLocked(ent *podEntry, ingressIsolated, egressIsolated, bump bool) error {
	gen := ent.ingress.state.Generation
	if bump {
		gen = e.nextGen(gen)
	}
	ent.ingress.state = wirePodState{State: boolState(ingressIsolated), Generation: gen}
	ent.egress.state = wirePodState{State: boolState(egressIsolated), Generation: gen}
	if err := ent.ingress.stateMap.Update(uint32(0), &ent.ingress.state, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update ingress state map: %w", err)
	}
	if err := ent.egress.stateMap.Update(uint32(0), &ent.egress.state, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update egress state map: %w", err)
	}
	return nil
}

func (e *linuxEnforcer) applyDirectionLocked(ent *podEntry, st *dirState, isolated bool, rulesV4 map[wireLPMKeyV4]wireRuleSet, rulesV6 map[wireLPMKeyV6]wireRuleSet) error {
	if st.valuesV4 == nil {
		st.valuesV4 = make(map[wireLPMKeyV4]wireRuleSet)
	}
	if st.valuesV6 == nil {
		st.valuesV6 = make(map[wireLPMKeyV6]wireRuleSet)
	}
	isIngress := st == &ent.ingress
	otherIsolated := ent.egress.state.State == 1
	if !isIngress {
		otherIsolated = ent.ingress.state.State == 1
	}
	if isolated {
		changedV4, errV4 := syncPolicyMap(st.policyMapV4, st.valuesV4, rulesV4)
		changedV6, errV6 := syncPolicyMap(st.policyMapV6, st.valuesV6, rulesV6)
		if errV4 != nil || errV6 != nil {
			// Fail closed: bump the shared generation so stale conntrack entries cannot bypass
			// the partially applied rules, keep this direction isolated and let reconcile retry.
			_ = e.writePodStateLocked(ent, isIngress || otherIsolated, !isIngress || otherIsolated, true)
			if errV4 != nil {
				return fmt.Errorf("sync v4 policy map: %w", errV4)
			}
			return fmt.Errorf("sync v6 policy map: %w", errV6)
		}
		if changedV4 || changedV6 || st.state.State != 1 {
			ingWant := otherIsolated
			egrWant := otherIsolated
			if isIngress {
				ingWant = true
			} else {
				egrWant = true
			}
			if err := e.writePodStateLocked(ent, ingWant, egrWant, true); err != nil {
				return err
			}
		}
		if !st.attached {
			if err := e.ensureClsact(ent.ifindex); err != nil {
				return err
			}
			if err := attachTCFilter(ent.ifindex, st.parent, st.program, st.filterName); err != nil {
				return err
			}
			st.attached = true
		}
		return nil
	}

	// Direction is not isolated: already default-allow and detached is a true no-op.
	if st.state.State == 0 && !st.attached && len(st.valuesV4) == 0 && len(st.valuesV6) == 0 {
		return nil
	}
	if st.attached {
		if err := detachTCFilter(ent.ifindex, st.parent, st.filterName); err != nil {
			return err
		}
		st.attached = false
	}
	var clearErr error
	for k := range st.valuesV4 {
		if err := st.policyMapV4.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && clearErr == nil {
			clearErr = fmt.Errorf("clear v4 policy map: %w", err)
		}
		delete(st.valuesV4, k)
	}
	for k := range st.valuesV6 {
		if err := st.policyMapV6.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && clearErr == nil {
			clearErr = fmt.Errorf("clear v6 policy map: %w", err)
		}
		delete(st.valuesV6, k)
	}
	ingWant := otherIsolated
	egrWant := otherIsolated
	if isIngress {
		ingWant = false
	} else {
		egrWant = false
	}
	if err := e.writePodStateLocked(ent, ingWant, egrWant, true); err != nil {
		return err
	}
	return clearErr
}

// syncPolicyMap applies only added/changed/removed entries and reports whether anything changed.
func syncPolicyMap[K comparable](m *ebpf.Map, cur map[K]wireRuleSet, want map[K]wireRuleSet) (bool, error) {
	changed := false
	if maps.Equal(cur, want) {
		return false, nil
	}
	for k := range cur {
		if _, keep := want[k]; keep {
			continue
		}
		if err := m.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return changed, fmt.Errorf("delete policy prefix: %w", err)
		}
		delete(cur, k)
		changed = true
	}
	for k, v := range want {
		if old, ok := cur[k]; ok && old == v {
			continue
		}
		val := v
		if err := m.Update(&k, &val, ebpf.UpdateAny); err != nil {
			return changed, fmt.Errorf("update policy prefix: %w", err)
		}
		cur[k] = val
		changed = true
	}
	return changed, nil
}

func (e *linuxEnforcer) RemovePod(hostVeth string) error {
	hostVeth = strings.TrimSpace(hostVeth)
	e.mu.Lock()
	defer e.mu.Unlock()
	ent := e.pods[hostVeth]
	if ent == nil {
		delete(e.checked, hostVeth)
		return nil
	}
	e.removeLocked(hostVeth, ent)
	delete(e.checked, hostVeth)
	return nil
}

func (e *linuxEnforcer) dropEntryLocked(hostVeth string, ent *podEntry) {
	if ent.ifindex > 0 && e.ifindexOwner[ent.ifindex] == hostVeth {
		delete(e.ifindexOwner, ent.ifindex)
		e.dirtyIfindex[ent.ifindex] = struct{}{}
	}
	if ent.coll != nil {
		ent.coll.Close()
	}
	delete(e.pods, hostVeth)
}

func (e *linuxEnforcer) removeLocked(hostVeth string, ent *podEntry) {
	linkMatches := false
	if link, err := netlink.LinkByName(hostVeth); err == nil && link != nil && link.Attrs().Index == ent.ifindex {
		linkMatches = true
	}
	for _, st := range []*dirState{&ent.ingress, &ent.egress} {
		if st.attached {
			if linkMatches {
				if err := detachTCFilter(ent.ifindex, st.parent, st.filterName); err != nil && e.log != nil {
					e.log.Warn("failed detaching NetworkPolicy TC filter", "host_veth", hostVeth, "direction", st.filterName, "error", err)
				}
			}
			st.attached = false
		}
	}
	if ent.ifindex > 0 && e.ifindexOwner[ent.ifindex] == hostVeth {
		delete(e.ifindexOwner, ent.ifindex)
		e.dirtyIfindex[ent.ifindex] = struct{}{}
	}
	if ent.coll != nil {
		ent.coll.Close()
	}
	delete(e.pods, hostVeth)
}

func (e *linuxEnforcer) ActivePodCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.pods)
}

func (e *linuxEnforcer) purgeConntrackIfindexLocked(ifindex int) {
	if e.conntrack == nil || ifindex <= 0 {
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		var stale []wireConntrackKey
		iter := e.conntrack.Iterate()
		var key wireConntrackKey
		var gen uint32
		for iter.Next(&key, &gen) {
			if key.IfIndex == uint32(ifindex) {
				stale = append(stale, key)
			}
		}
		iterErr := iter.Err()
		for i := range stale {
			_ = e.conntrack.Delete(&stale[i])
		}
		if iterErr == nil {
			return
		}
	}
}

func (e *linuxEnforcer) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stats == nil || e.closed {
		return Stats{}
	}
	var out [4]uint64
	for i := 0; i < 4; i++ {
		var vals []uint64
		key := uint32(i)
		if err := e.stats.Lookup(&key, &vals); err != nil {
			continue
		}
		for _, v := range vals {
			out[i] += v
		}
	}
	return Stats{
		IngressAllowed: out[0],
		IngressDenied:  out[1],
		EgressAllowed:  out[2],
		EgressDenied:   out[3],
	}
}

func (e *linuxEnforcer) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	// Leave TC filters attached so running Pods keep enforcement across agent restart; the
	// kernel keeps the referenced programs/maps alive. A new agent replaces the filters for
	// each Pod during reconciliation.
	for _, ent := range e.pods {
		if ent.coll != nil {
			ent.coll.Close()
		}
	}
	e.pods = make(map[string]*podEntry)
	e.checked = make(map[string]struct{})
	e.ifindexOwner = make(map[int]string)
	e.dirtyIfindex = make(map[int]struct{})
	var errs []error
	if e.conntrack != nil {
		errs = append(errs, e.conntrack.Close())
	}
	if e.stats != nil {
		errs = append(errs, e.stats.Close())
	}
	return errors.Join(errs...)
}

func encodeRuleSets(sets []PrefixRuleSet) (map[wireLPMKeyV4]wireRuleSet, map[wireLPMKeyV6]wireRuleSet, error) {
	v4 := make(map[wireLPMKeyV4]wireRuleSet)
	v6 := make(map[wireLPMKeyV6]wireRuleSet)
	for _, set := range sets {
		if !set.Prefix.IsValid() {
			continue
		}
		prefix := set.Prefix.Masked()
		if len(set.Rules) > MaxRulesPerPrefix {
			return nil, nil, fmt.Errorf("prefix %s has %d rules (max %d)", set.Prefix, len(set.Rules), MaxRulesPerPrefix)
		}
		var val wireRuleSet
		for i, r := range set.Rules {
			if r.Protocol == 0 {
				return nil, nil, fmt.Errorf("prefix %s has zero protocol rule", set.Prefix)
			}
			val.Rules[i] = wireRule{Protocol: uint32(r.Protocol), StartPort: uint32(r.StartPort), EndPort: uint32(r.EndPort)}
		}
		switch {
		case prefix.Addr().Is4():
			if prefix.Bits() < 0 || prefix.Bits() > 32 {
				return nil, nil, fmt.Errorf("invalid IPv4 prefix %s", prefix)
			}
			v4[wireLPMKeyV4{PrefixLen: uint32(prefix.Bits()), Addr: prefix.Addr().As4()}] = val
		case prefix.Addr().Is6():
			if prefix.Bits() < 0 || prefix.Bits() > 128 {
				return nil, nil, fmt.Errorf("invalid IPv6 prefix %s", prefix)
			}
			v6[wireLPMKeyV6{PrefixLen: uint32(prefix.Bits()), Addr: prefix.Addr().As16()}] = val
		}
	}
	return v4, v6, nil
}

func (e *linuxEnforcer) ensureClsact(ifindex int) error {
	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: ifindex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	if err := netlink.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("add clsact qdisc on ifindex %d: %w", ifindex, err)
	}
	return nil
}

func tcFilterAttrs(ifindex int, parent uint32, _ string) netlink.FilterAttrs {
	return netlink.FilterAttrs{
		LinkIndex: ifindex,
		Parent:    parent,
		Handle:    netlink.MakeHandle(0, tcFilterHandle),
		Protocol:  unix.ETH_P_ALL,
		Priority:  uint16(tcFilterPriority),
	}
}

func attachTCFilter(ifindex int, parent uint32, prog *ebpf.Program, name string) error {
	filter := &netlink.BpfFilter{
		FilterAttrs:  tcFilterAttrs(ifindex, parent, name),
		Fd:           prog.FD(),
		Name:         name,
		DirectAction: true,
	}
	if err := netlink.FilterReplace(filter); err != nil {
		return fmt.Errorf("attach TC filter %s on ifindex %d: %w", name, ifindex, err)
	}
	return nil
}

func detachTCFilter(ifindex int, parent uint32, name string) error {
	filter := &netlink.BpfFilter{
		FilterAttrs: tcFilterAttrs(ifindex, parent, name),
		Fd:          -1,
		Name:        name,
	}
	err := netlink.FilterDel(filter)
	if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return fmt.Errorf("detach TC filter %s on ifindex %d: %w", name, ifindex, err)
}

// cleanupPlatformNodeFilters detaches grove NetworkPolicy filters from all local gve* veths.
// Used when the feature is disabled or the policy engine cannot initialize so stale filters
// from a previous agent never keep enforcing outdated policy.
func cleanupPlatformNodeFilters(log *slog.Logger) error {
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("list host links: %w", err)
	}
	var errs []error
	for _, link := range links {
		if link == nil || link.Attrs() == nil {
			continue
		}
		name := link.Attrs().Name
		if len(name) < len(proto.HostVethPrefix) || name[:len(proto.HostVethPrefix)] != proto.HostVethPrefix {
			continue
		}
		idx := link.Attrs().Index
		if dErr := detachTCFilter(idx, netlink.HANDLE_MIN_EGRESS, "grove_policy_ingress"); dErr != nil {
			errs = append(errs, dErr)
		}
		if dErr := detachTCFilter(idx, netlink.HANDLE_MIN_INGRESS, "grove_policy_egress"); dErr != nil {
			errs = append(errs, dErr)
		}
	}
	if len(errs) > 0 && log != nil {
		log.Warn("grove-cni-agent cleanup of stale NetworkPolicy filters had errors", "errors", errors.Join(errs...))
	}
	return errors.Join(errs...)
}
