package dataplane

import (
	"strings"
	"testing"

	"github.com/LeaflowNET/grove/internal/cni/proto"
)

func TestHostVethName_DeterministicAndValidIfNameLength(t *testing.T) {
	a := proto.HostVethName("ctr-0123456789abcdef", "eth0")
	b := proto.HostVethName("ctr-0123456789abcdef", "eth0")
	c := proto.HostVethName("ctr-0123456789abcdef", "net1")

	if a != b {
		t.Fatalf("expected deterministic host veth name, got %q != %q", a, b)
	}
	if a == c {
		t.Fatalf("different ifNames must produce distinct host veth names, got %q", a)
	}
	if !strings.HasPrefix(a, proto.HostVethPrefix) {
		t.Fatalf("expected host veth %q to start with %q", a, proto.HostVethPrefix)
	}
	if len(a) != 14 {
		t.Fatalf("expected 14-char host veth (<= IFNAMSIZ 15), got len=%d (%q)", len(a), a)
	}
}
