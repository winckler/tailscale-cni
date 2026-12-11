# Setup Guide

Step-by-step setup instructions for running `tailscale-cni` with K3s (tested), Kata Containers microVMs (tested), and `kind` / `kubeadm` (untested).

## 1. Quickstart with K3s

### Install the binary and CNI config

K3s with `--flannel-backend=none` expects CNI binaries in `/opt/cni/bin`, including the standard `loopback` plugin:

```bash
sudo mkdir -p /opt/cni/bin /etc/cni/net.d
sudo install -m 0755 tailscale-cni /opt/cni/bin/tailscale-cni
sudo ln -sf /var/lib/rancher/k3s/data/cni/loopback /opt/cni/bin/loopback

sudo tee /etc/cni/net.d/10-tailscale.conflist <<'EOF'
{
  "cniVersion": "1.0.0",
  "name": "tailscale",
  "plugins": [
    {
      "type": "tailscale-cni",
      "socketPath": "/run/tailscale-cni/cni.sock"
    }
  ]
}
EOF
```

### Start the daemon

Run `tailscale-cni` with either:
- a reusable, ephemeral, pre-authorized **auth key** (`-auth-key-file` or `TS_AUTHKEY`, which also accepts `file:/path`), or
- an **OAuth client secret** (`-client-secret-file` or `TS_CLIENT_SECRET`, plus `-tags=tag:pod`).

Optional flags:
- `-namespace-tag-prefix=tag:pod-` (`TS_NAMESPACE_TAG_PREFIX`): tags each pod by its Kubernetes namespace (`K8S_POD_NAMESPACE` from `CNI_ARGS`), e.g. pods in namespace `egress` receive `tag:pod-egress`. Requires an OAuth client secret so tags aren't fixed in an auth key.
- `-exit-node` (`TS_EXIT_NODE`): enables controlled pod internet egress via a Tailscale exit node (accepts an exit node IP, MagicDNS base name, or `auto:any`), with `ExitNodeAllowLANAccess: false`.
- `-l2` (`TS_L2=true`): switches from `tun` (L3) to `veth` (L2) mode (required for Kata Containers / gVisor; standard `runc` pods also work on it).

```bash
# Recommended: keep the key in a root-only 0600 file
sudo /opt/cni/bin/tailscale-cni -auth-key-file=/etc/tailscale-cni/authkey

# Or via environment variable (accepts a literal key or file:/path):
# sudo TS_AUTHKEY="file:/etc/tailscale-cni/authkey" /opt/cni/bin/tailscale-cni

# Optional: per-namespace tags (requires OAuth client secret) + exit node:
# sudo /opt/cni/bin/tailscale-cni \
#   -client-secret-file=/etc/tailscale-cni/oauth-secret \
#   -tags=tag:pod \
#   -namespace-tag-prefix=tag:pod- \
#   -exit-node=auto:any

# Optional: veth (L2) mode for Kata Containers / gVisor:
# sudo /opt/cni/bin/tailscale-cni -auth-key-file=/etc/tailscale-cni/authkey -l2
```

### Start K3s

Start K3s without Flannel, `kube-proxy`, or CoreDNS, pointing pod DNS directly at MagicDNS (`100.100.100.100`) and your tailnet's MagicDNS suffix:

```bash
sudo k3s server \
  --flannel-backend=none \
  --disable-kube-proxy \
  --disable-network-policy \
  --disable=coredns,traefik,servicelb,metrics-server,local-storage \
  --cluster-dns=100.100.100.100 \
  --cluster-domain=<your-tailnet>.ts.net
```

## 2. Tailscale ACL and grants policy

If you tag cluster hosts as `tag:k8s-node` and pods as `tag:pod` (via a tagged auth key or `TS_CLIENT_SECRET` + `-tags=tag:pod`), here is a complete starter policy file (HuJSON). It keeps normal traffic between your own devices working while preventing pods from initiating connections back to your personal devices or LAN:

```jsonc
{
  "tagOwners": {
    "tag:k8s-node": ["autogroup:admin"],
    "tag:pod":      ["autogroup:admin"],
  },
  "grants": [
    // Default rule for your own (untagged) devices: lets them talk to each
    // other, cluster hosts, and pods. Replaces Tailscale's factory default
    // ("src": ["*"], "dst": ["*"]) so tag:pod stays isolated from your devices.
    {
      "src": ["autogroup:member"],
      "dst": ["*"],
      "ip":  ["*"],
    },
    // Pod-to-pod traffic and kubelet HTTP/TCP probes from cluster hosts
    {
      "src": ["tag:k8s-node", "tag:pod"],
      "dst": ["tag:pod"],
      "ip":  ["*"],
    },
    // Multi-node cluster traffic between hosts (e.g. K3s server <-> agents)
    {
      "src": ["tag:k8s-node"],
      "dst": ["tag:k8s-node"],
      "ip":  ["*"],
    },
    // Optional: allow pod internet egress when using -exit-node / TS_EXIT_NODE
    // {
    //   "src": ["tag:pod"],
    //   "dst": ["autogroup:internet"],
    //   "ip":  ["*"],
    // },
  ],
  "ssh": [
    // Default Tailscale SSH rule: allow members to SSH into their own devices
    {
      "action": "check",
      "src":    ["autogroup:member"],
      "dst":    ["autogroup:self"],
      "users":  ["autogroup:nonroot", "root"],
    },
  ],
}
```

If you already have other tagged devices on your tailnet (e.g. servers or subnet routers), merge these `tagOwners` and `grants` into your existing policy rather than replacing it. If you just want to try `tailscale-cni` without isolating pods yet, keeping Tailscale's factory default (`"src": ["*"], "dst": ["*"], "ip": ["*"]`) plus `tagOwners` is enough.

To give only *some* pods internet egress (or access to a specific service), run `tailscale-cni` with an OAuth client secret and `-namespace-tag-prefix=tag:pod-`, add the namespace tags to `tagOwners` (and the OAuth client's tag scope), and scope the `autogroup:internet` grant to `tag:pod-egress` instead of `tag:pod`.

## 3. Kata Containers microVMs on K3s

VM and sandbox runtimes such as **Kata Containers** (which bridges pod `eth0` into a KVM microVM via `tcfilter`) and **gVisor** (`runsc`) require a Layer-2 Ethernet interface with a MAC address.

Run `tailscale-cni` with `-l2` (or `TS_L2=true`). Both standard `runc` pods and Kata microVM pods work on the same `-l2` daemon.

Because `tailscale-cni` runs K3s with `--disable-kube-proxy`, in-cluster `ClusterIP` (`10.43.0.1:443`) is not available and Helm-based `kata-deploy` jobs that call the in-cluster API will fail to connect. On a single-node K3s host with `/dev/kvm`, install the official Kata static release tarball directly:

```bash
# 1. Install Kata Containers static release under /opt/kata (requires zstd)
VERSION=4.4.0
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fL "https://github.com/kata-containers/kata-containers/releases/download/${VERSION}/kata-static-${VERSION}-${ARCH}.tar.zst" \
  -o /tmp/kata-static.tar.zst
sudo tar --zstd -xf /tmp/kata-static.tar.zst -C /
rm -f /tmp/kata-static.tar.zst

# 2. Register the kata-qemu runtime with K3s's containerd (v3 drop-in)
sudo mkdir -p /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d
sudo tee /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/kata.toml >/dev/null <<'EOF'
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.kata-qemu]
  runtime_type = "io.containerd.kata.v2"
  runtime_path = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
  privileged_without_host_devices = true
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.kata-qemu.options]
    ConfigPath = "/opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-runtime-rs.toml"
EOF
sudo systemctl restart k3s
```

Then create the `RuntimeClass` and schedule a pod onto it:

```bash
kubectl apply -f - <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: kata-qemu
handler: kata-qemu
---
apiVersion: v1
kind: Pod
metadata:
  name: kata-demo
spec:
  runtimeClassName: kata-qemu
  containers:
    - name: app
      image: alpine
      command: ["sleep", "3600"]
EOF
```

Verify the pod is running in a separate KVM guest kernel with only `lo` + `eth0`:

```bash
uname -r && kubectl exec kata-demo -- uname -r
kubectl exec kata-demo -- ip -br addr
kubectl exec kata-demo -- ip route
```

## 4. kind and kubeadm

> **TODO:** Both setups below are derived from the K3s configuration and have not been end-to-end tested yet.

### `kind`

1. Create a cluster with the default CNI and `kube-proxy` disabled, and kubelet pointed at MagicDNS:

```yaml
# kind-config.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  kubeProxyMode: "none"
nodes:
  - role: control-plane
  - role: worker
kubeadmConfigPatches:
  - |
    kind: InitConfiguration
    skipPhases:
      - addon/coredns
  - |
    kind: KubeletConfiguration
    clusterDNS:
      - "100.100.100.100"
    clusterDomain: "<your-tailnet>.ts.net"
```

```bash
kind create cluster --config kind-config.yaml
```

2. On each `kind` node container (`kind` nodes already run privileged with `/dev/net/tun` and include `/opt/cni/bin/loopback`), install `tailscale-cni`, write `/etc/cni/net.d/10-tailscale.conflist`, and start the daemon:

```bash
for node in $(kind get nodes); do
  docker cp tailscale-cni "$node:/opt/cni/bin/tailscale-cni"
  docker exec "$node" sh -c 'cat >/etc/cni/net.d/10-tailscale.conflist <<EOF
{
  "cniVersion": "1.0.0",
  "name": "tailscale",
  "plugins": [
    {
      "type": "tailscale-cni",
      "socketPath": "/run/tailscale-cni/cni.sock"
    }
  ]
}
EOF'
  docker exec -d -e TS_AUTHKEY="$TS_AUTHKEY" "$node" /opt/cni/bin/tailscale-cni
done
```

### Vanilla Kubernetes (`kubeadm`)

1. On every node (control-plane and workers), install `tailscale-cni` (plus the standard `loopback` plugin from `containernetworking-plugins`) into `/opt/cni/bin`, write `/etc/cni/net.d/10-tailscale.conflist` as above, and start the `tailscale-cni` daemon.
2. Initialize the control-plane node without `kube-proxy` or CoreDNS, and configure kubelet DNS:

```yaml
# kubeadm-config.yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
skipPhases:
  - addon/kube-proxy
  - addon/coredns
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
clusterDNS:
  - "100.100.100.100"
clusterDomain: "<your-tailnet>.ts.net"
```

```bash
sudo kubeadm init --config kubeadm-config.yaml
```

3. Join workers with `kubeadm join` (adding `--skip-phases=addon/kube-proxy` if needed, or letting the cluster-wide `kubelet-config` ConfigMap propagate `clusterDNS` and `clusterDomain`).
