//go:build !linux

package policy

import "log/slog"

type noopEnforcer struct{}

func newPlatformEnforcer(_ *slog.Logger) (Enforcer, error) {
	return &noopEnforcer{}, nil
}

func (*noopEnforcer) UpsertPod(PodTarget, CompiledPod) error { return nil }
func (*noopEnforcer) RemovePod(string) error                 { return nil }
func (*noopEnforcer) ActivePodCount() int                    { return 0 }
func (*noopEnforcer) Stats() Stats                           { return Stats{} }
func (*noopEnforcer) Close() error                           { return nil }

func cleanupPlatformNodeFilters(_ *slog.Logger) error { return nil }
