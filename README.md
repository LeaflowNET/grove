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
