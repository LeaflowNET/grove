// Package dataplane implements Grove's standalone Subnet-Native VPC-CNI Linux host/Pod NetNS
// dataplane: point-to-point /32 veth pairs (gve<11-hex>), permanent static ARP neighbor to
// 169.254.1.1 (zero proxy_arp), strict rp_filter=1 on pod veths (anti-spoofing), loose rp_filter=2
// on primary uplink, OpenStack Metadata SSRF block (169.254.169.254 drop via nftables),
// and deterministic conntrack/route/veth teardown.
package dataplane

// SetupPodInput configures a single Pod network interface inside its network namespace.
type SetupPodInput struct {
	ContainerID string
	IfName      string
	NetNS       string
	PodIP       string
	HostVeth    string
}

// SetupPodResult reports the live interface attributes configured inside the Pod network namespace.
type SetupPodResult struct {
	HostVeth   string
	SandboxMAC string
	MTU        int
}

// Dataplane abstracts host and Pod NetNS network programming (Linux netlink vs test doubles).
type Dataplane interface {
	ConfigureHost() error
	EnforceMetadataBlock() error
	SetupPod(in SetupPodInput) (*SetupPodResult, error)
	TeardownPod(hostVeth, podIP, netNS, ifName string) error
	CheckPod(hostVeth, podIP, netNS, ifName string) error
	ListHostVeths() (map[string]struct{}, error)
}
