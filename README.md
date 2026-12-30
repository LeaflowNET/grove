# Leaflow Grove Cluster Components

Open-source Kubernetes runtime components for Leaflow Grove Managed Kubernetes:

- **CNI (`cmd/grove-cni`, `cmd/grove-cni-agent`)**: Standalone subnet-native VPC CNI plugin and credential-free node agent.
- **CSI (`cmd/csi`)**: Grove manages the `grove-block` StorageClass with `block.csi.grove.leaflow.cloud` and the `grove-file` StorageClass with `file.csi.grove.leaflow.cloud`. Use `--driver=block` for block volumes and snapshots or `--driver=file` for shared NFSv4.1 volumes.
- **CCM (`cmd/ccm`)**: Cloud Controller Manager for node lifecycle/topology synchronization, LoadBalancer provisioning, and Pod-driven node pool autoscaling via `grove.dataplane.v1.DataPlaneProxyService`.
- **Pod Identity (`cmd/podidentity`)**: Mutating admission webhook injecting projected ServiceAccount tokens and Leaflow Workload Identity environment variables.

## Container Images

Published to GitHub Container Registry on every version tag:

- `ghcr.io/leaflownet/grove/cni`
- `ghcr.io/leaflownet/grove/csi`
- `ghcr.io/leaflownet/grove/ccm`
- `ghcr.io/leaflownet/grove/podidentity`

### Protected access points

Run the file node plugin with `--mount-sessions` in a dedicated Pod network
namespace. The controller provisions access points with `transport: mount-session`.
A StorageClass must specify `csi.storage.k8s.io/node-stage-secret-name` and
`csi.storage.k8s.io/node-stage-secret-namespace`, plus the corresponding
`node-publish-secret-name` and `node-publish-secret-namespace` for credential
rotation on republish. The referenced Secret contains
a tenant mount credential (`apiToken`) and the regional mount server trust bundle
(`ca.crt`). Grant mount read and, only if needed, mount write access.
Keep credentials out of StorageClass parameters and PV attributes.

The node plugin generates a new key for each lease renewal, checks the authorized
export, and relays NFSv4.1 over mutual TLS. Missing authorization stops staging.
After a node plugin restart, unstage and restage existing protected volumes to
establish a new local relay. Plan maintenance for workloads using these volumes.
