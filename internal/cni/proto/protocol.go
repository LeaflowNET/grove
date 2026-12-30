// Package proto defines the local JSON-over-Unix-Domain-Socket RPC contract between the thin
// grove-cni plugin binary and the node-local grove-cni-agent daemon.
package proto

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	// DefaultSocketPath is the root-only Unix domain socket served by grove-cni-agent.
	DefaultSocketPath = "/run/grove-cni/cni.sock"
	// DefaultStateFile is the tmpfs atomic JSON persistence file for active IPAM leases.
	DefaultStateFile = "/run/grove-cni/state.json"
	// HostVethPrefix is the required prefix for all host-side pod veth interfaces.
	// Matches kube-proxy detectLocalMode: InterfaceNamePrefix ("gve").
	HostVethPrefix = "gve"
	// LinkLocalGateway is the fixed point-to-point /32 link-local next hop inside every Pod NetNS.
	LinkLocalGateway = "169.254.1.1"
)

// AddRequest is sent by grove-cni ADD to grove-cni-agent over Unix socket.
type AddRequest struct {
	ContainerID  string `json:"container_id"`
	IfName       string `json:"if_name"`
	NetNS        string `json:"netns"`
	PodNamespace string `json:"pod_namespace"`
	PodName      string `json:"pod_name"`
	PodUID       string `json:"pod_uid"`
}

// AddResponse is returned by grove-cni-agent once the IP is leased and Pod NetNS dataplane is configured.
type AddResponse struct {
	IP         string `json:"ip"`
	CIDR       string `json:"cidr"`
	Gateway    string `json:"gateway"`
	HostVeth   string `json:"host_veth"`
	SandboxMAC string `json:"sandbox_mac"`
	MTU        int    `json:"mtu"`
	SubnetID   string `json:"subnet_id"`
	AddressID  string `json:"address_id"`
	Mode       string `json:"mode"`
	VlanID     int32  `json:"vlan_id"`
}

// DelRequest is sent by grove-cni DEL to grove-cni-agent over Unix socket.
type DelRequest struct {
	ContainerID  string `json:"container_id"`
	IfName       string `json:"if_name"`
	NetNS        string `json:"netns"`
	PodNamespace string `json:"pod_namespace"`
	PodName      string `json:"pod_name"`
	PodUID       string `json:"pod_uid"`
}

// CheckRequest is sent by grove-cni CHECK to grove-cni-agent over Unix socket.
type CheckRequest struct {
	ContainerID  string `json:"container_id"`
	IfName       string `json:"if_name"`
	NetNS        string `json:"netns"`
	PodNamespace string `json:"pod_namespace"`
	PodName      string `json:"pod_name"`
	PodUID       string `json:"pod_uid"`
}

// ErrorResponse is returned by grove-cni-agent on non-2xx HTTP responses over UDS.
type ErrorResponse struct {
	Error string `json:"error"`
}

// HostVethName returns the deterministic 14-character Linux interface name ("gve" + 11 hex chars)
// derived from (containerID, ifName) so DEL can always tear down the host veth even if agent state is lost.
func HostVethName(containerID, ifName string) string {
	cid := strings.TrimSpace(containerID)
	iface := strings.TrimSpace(ifName)
	if iface == "" {
		iface = "eth0"
	}
	sum := sha256.Sum256([]byte(cid + "\x00" + iface))
	return HostVethPrefix + hex.EncodeToString(sum[:])[:11]
}
