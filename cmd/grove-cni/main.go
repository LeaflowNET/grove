// Command grove-cni is the thin CNI 1.0.0 plugin binary invoked by containerd/kubelet for
// Grove's standalone Subnet-Native VPC-CNI (cni_type = grove_vpc). It delegates IPAM and Linux
// netlink dataplane programming over a root-only Unix socket to grove-cni-agent, respects args.IfName,
// and falls back to deterministic local host-veth teardown if the agent is unreachable during DEL.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	cnitypes "github.com/containernetworking/cni/pkg/types"
	types100 "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"

	"github.com/LeaflowNET/grove/internal/cni/dataplane"
	"github.com/LeaflowNET/grove/internal/cni/proto"
)

func init() {
	runtime.LockOSThread()
}

type pluginConf struct {
	cnitypes.NetConf
	SocketPath string `json:"socketPath,omitempty"`
}

func (c *pluginConf) socketPath() string {
	if c != nil && strings.TrimSpace(c.SocketPath) != "" {
		return strings.TrimSpace(c.SocketPath)
	}
	return proto.DefaultSocketPath
}

type k8sCNIArgs struct {
	PodNamespace string
	PodName      string
	PodUID       string
}

func parseCNIArgs(raw string) k8sCNIArgs {
	var out k8sCNIArgs
	for _, part := range strings.Split(raw, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "K8S_POD_NAMESPACE":
			out.PodNamespace = strings.TrimSpace(v)
		case "K8S_POD_NAME":
			out.PodName = strings.TrimSpace(v)
		case "K8S_POD_UID":
			out.PodUID = strings.TrimSpace(v)
		}
	}
	return out
}

func callAgent(ctx context.Context, socketPath, path string, reqBody, respBody any) error {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal grove-cni request: %w", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dialCtx, "unix", socketPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost"+path, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build agent request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("grove-cni-agent %s failed: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return fmt.Errorf("read agent response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp proto.ErrorResponse
		if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("grove-cni-agent error (%d): %s", resp.StatusCode, errResp.Error)
		}
		return fmt.Errorf("grove-cni-agent returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if respBody != nil && len(body) > 0 {
		if err := json.Unmarshal(body, respBody); err != nil {
			return fmt.Errorf("decode agent response: %w", err)
		}
	}
	return nil
}

func cmdAdd(args *skel.CmdArgs) error {
	conf := &pluginConf{}
	if err := json.Unmarshal(args.StdinData, conf); err != nil {
		return fmt.Errorf("parse grove-cni netconf: %w", err)
	}
	k8sArgs := parseCNIArgs(args.Args)
	ifName := strings.TrimSpace(args.IfName)
	if ifName == "" {
		ifName = "eth0"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()

	var addResp proto.AddResponse
	if err := callAgent(ctx, conf.socketPath(), "/v1/add", proto.AddRequest{
		ContainerID:  args.ContainerID,
		IfName:       ifName,
		NetNS:        args.Netns,
		PodNamespace: k8sArgs.PodNamespace,
		PodName:      k8sArgs.PodName,
		PodUID:       k8sArgs.PodUID,
	}, &addResp); err != nil {
		return err
	}

	podIP := net.ParseIP(strings.TrimSpace(addResp.IP)).To4()
	if podIP == nil {
		return fmt.Errorf("agent returned invalid IPv4 address %q", addResp.IP)
	}
	gwIP := net.ParseIP(proto.LinkLocalGateway).To4()

	res := &types100.Result{
		CNIVersion: types100.ImplementedSpecVersion,
		Interfaces: []*types100.Interface{
			{
				Name: addResp.HostVeth,
			},
			{
				Name:    ifName,
				Mac:     addResp.SandboxMAC,
				Sandbox: args.Netns,
			},
		},
		IPs: []*types100.IPConfig{
			{
				Interface: types100.Int(1),
				Address: net.IPNet{
					IP:   podIP,
					Mask: net.CIDRMask(32, 32),
				},
				Gateway: gwIP,
			},
		},
		Routes: []*cnitypes.Route{
			{
				Dst: net.IPNet{
					IP:   net.IPv4zero,
					Mask: net.CIDRMask(0, 32),
				},
				GW: gwIP,
			},
		},
	}

	cniVer := strings.TrimSpace(conf.CNIVersion)
	if cniVer == "" {
		cniVer = types100.ImplementedSpecVersion
	}
	return cnitypes.PrintResult(res, cniVer)
}

func cmdDel(args *skel.CmdArgs) error {
	conf := &pluginConf{}
	if err := json.Unmarshal(args.StdinData, conf); err != nil {
		return fmt.Errorf("parse grove-cni netconf: %w", err)
	}
	k8sArgs := parseCNIArgs(args.Args)
	ifName := strings.TrimSpace(args.IfName)
	if ifName == "" {
		ifName = "eth0"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := callAgent(ctx, conf.socketPath(), "/v1/del", proto.DelRequest{
		ContainerID:  args.ContainerID,
		IfName:       ifName,
		NetNS:        args.Netns,
		PodNamespace: k8sArgs.PodNamespace,
		PodName:      k8sArgs.PodName,
		PodUID:       k8sArgs.PodUID,
	}, nil)
	if err != nil {
		// Following VPC CNI DEL resilience rules: if grove-cni-agent is temporarily
		// restarting, perform deterministic local host-veth cleanup and return nil so kubelet Pod
		// termination & node drain never deadlock; agent's 2-sweep fail-closed orphan GC reclaims the IP.
		hostVeth := proto.HostVethName(args.ContainerID, ifName)
		_ = dataplane.NewLinuxDataplane().TeardownPod(hostVeth, "", args.Netns, ifName)
		fmt.Fprintf(os.Stderr, "grove-cni: warning: agent DEL failed for %s/%s (%s); performed deterministic local veth cleanup (%s): %v\n",
			k8sArgs.PodNamespace, k8sArgs.PodName, ifName, hostVeth, err)
	}
	return nil
}

func cmdCheck(args *skel.CmdArgs) error {
	conf := &pluginConf{}
	if err := json.Unmarshal(args.StdinData, conf); err != nil {
		return fmt.Errorf("parse grove-cni netconf: %w", err)
	}
	k8sArgs := parseCNIArgs(args.Args)
	ifName := strings.TrimSpace(args.IfName)
	if ifName == "" {
		ifName = "eth0"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	return callAgent(ctx, conf.socketPath(), "/v1/check", proto.CheckRequest{
		ContainerID:  args.ContainerID,
		IfName:       ifName,
		NetNS:        args.Netns,
		PodNamespace: k8sArgs.PodNamespace,
		PodName:      k8sArgs.PodName,
		PodUID:       k8sArgs.PodUID,
	}, nil)
}

func main() {
	skel.PluginMainFuncs(
		skel.CNIFuncs{
			Add:   cmdAdd,
			Del:   cmdDel,
			Check: cmdCheck,
		},
		version.PluginSupports("0.3.1", "0.4.0", "1.0.0"),
		"Leaflow grove-cni: standalone Subnet-Native VPC-CNI plugin",
	)
}
