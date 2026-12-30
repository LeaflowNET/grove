package policy

import (
	"net/netip"

	"log/slog"
)

// PodTarget identifies one Pod network interface on this node. HostVeth is the primary key used
// by the enforcer; PodIP is the leased IPv4 address.
type PodTarget struct {
	HostVeth string
	PodIP    netip.Addr
}

// Stats reports node-wide NetworkPolicy packet verdict counters.
type Stats struct {
	IngressAllowed uint64
	IngressDenied  uint64
	EgressAllowed  uint64
	EgressDenied   uint64
}

// Enforcer programs per-Pod NetworkPolicy state in the kernel. Implementations are platform
// specific (Linux eBPF TC dataplane, no-op stub elsewhere).
type Enforcer interface {
	UpsertPod(target PodTarget, compiled CompiledPod) error
	RemovePod(hostVeth string) error
	ActivePodCount() int
	Stats() Stats
	Close() error
}

// NewEnforcer constructs the platform enforcer. log may be nil.
func NewEnforcer(log *slog.Logger) (Enforcer, error) {
	return newPlatformEnforcer(log)
}

// CleanupNodeFilters removes stale grove NetworkPolicy TC filters from local Pod veths.
func CleanupNodeFilters(log *slog.Logger) error {
	return cleanupPlatformNodeFilters(log)
}
