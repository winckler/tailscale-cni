# tailscale-cni

Experimental host-level split-netns CNI 1.0.0 plugin + daemon that puts unmodified Linux containers and Kubernetes pods directly onto a Tailscale network.

## How it works

`tailscale-cni` is a single dual-mode Linux binary:

- **Daemon mode** (`tailscale-cni -socket /run/tailscale-cni/cni.sock`): runs in the host network namespace, owning one ephemeral `tsnet.Server` per container. Outer WireGuard/control sockets stay in the host network namespace; each container gets only a `tun` (`eth0`) moved into its network namespace (or an IP-less-host-side L2 `veth` with virtual ARP/NDP when `-l2` / `TS_L2=true` is enabled for Kata Containers / gVisor) with Tailscale IPv4/IPv6 addresses and `100.64.0.0/10` + `fd7a:115c:a1e0::/48` routes. Containers have no host underlay route, no Tailscale credentials, and no default internet route unless `-exit-node` / `TS_EXIT_NODE` is set.
- **CNI shim mode** (invoked automatically when `CNI_COMMAND` is set by containerd / K3s / Podman): forwards `ADD`/`DEL`/`CHECK` to the host daemon over the `0600` Unix socket.

## Build & test

```bash
go build -o tailscale-cni .
go test -race -v ./...

# End-to-end split-netns WireGuard + MagicDNS test (in-process testcontrol + DERP, requires root):
go test -race -c -o tailscale-cni.test .
sudo ./tailscale-cni.test -test.v
```

## Quickstart with K3s

1. Install the binary and CNI conflist (K3s with `--flannel-backend=none` also expects the standard `loopback` CNI binary in `/opt/cni/bin`):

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

2. Run the daemon with a reusable, ephemeral, pre-authorized auth key (`-auth-key-file` or `TS_AUTHKEY`, which also accepts `file:/path`) or an OAuth client secret (`-client-secret-file` / `TS_CLIENT_SECRET` + `-tags=tag:pod`). Pass `-namespace-tag-prefix=tag:pod-` (or `TS_NAMESPACE_TAG_PREFIX`) with an OAuth client secret to tag each pod by its Kubernetes namespace (e.g. pods in namespace `egress` receive `tag:pod-egress`). Pass `-exit-node` (or `TS_EXIT_NODE`, accepting an exit node IP, MagicDNS base name, or `auto:any`) if pods need internet egress through a Tailscale exit node:

```bash
# Recommended: keep the key in a root-only 0600 file
sudo /opt/cni/bin/tailscale-cni -auth-key-file=/etc/tailscale-cni/authkey
# Or via environment variable (accepts a literal key or file:/path):
# sudo TS_AUTHKEY="file:/etc/tailscale-cni/authkey" /opt/cni/bin/tailscale-cni
# Optional: per-namespace tags (requires OAuth client secret) + exit node
# sudo /opt/cni/bin/tailscale-cni -client-secret-file=/etc/tailscale-cni/oauth-secret -tags=tag:pod -namespace-tag-prefix=tag:pod- -exit-node=auto:any
# Optional: Layer-2 veth mode for VM/sandbox runtimes (Kata Containers, gVisor)
# sudo /opt/cni/bin/tailscale-cni -auth-key-file=/etc/tailscale-cni/authkey -l2
```

3. Start K3s without Flannel, `kube-proxy`, or CoreDNS, pointing pod DNS directly at MagicDNS (`100.100.100.100`) and your tailnet's MagicDNS suffix:

```bash
sudo k3s server \
  --flannel-backend=none \
  --disable-kube-proxy \
  --disable-network-policy \
  --disable=coredns,traefik,servicelb,metrics-server,local-storage \
  --cluster-dns=100.100.100.100 \
  --cluster-domain=<your-tailnet>.ts.net
```

## Tailscale ACL / policy example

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

To give only *some* pods internet egress (or access to a specific database/service), run `tailscale-cni` with an OAuth client secret and `-namespace-tag-prefix=tag:pod-`, add the namespace tags to `tagOwners` (and the OAuth client's tag scope), and scope the `autogroup:internet` grant to `tag:pod-egress` instead of `tag:pod`.

## Layer-2 mode (`-l2`) for Kata Containers / gVisor

By default, `tailscale-cni` places a raw L3 `tun` device (`eth0`) in each pod's network namespace. VM and sandbox runtimes such as **Kata Containers** (which bridges pod `eth0` into a microVM via `tcfilter`) and **gVisor** (`runsc`) require a Layer-2 Ethernet interface with a MAC address.

Pass `-l2` (or `TS_L2=true`) to the daemon to switch to L2 `veth` mode:

- The pod netns gets an Ethernet `veth` (`eth0`) with a MAC address and routes via virtual link-local gateways (`169.254.1.1` / `fe80::1`).
- The host end (`tsvh<hex>`) has no IPv4 address and `disable_ipv6=1`, so pod traffic never enters host routing; an `AF_PACKET` socket translates Ethernet frames (and answers ARP / IPv6 NDP locally) directly into `tsnet`'s `tun.Device`.
- Regular `runc` pods and Kata microVM pods can coexist on the same `-l2` daemon.

## Using with `kind` and vanilla Kubernetes (`kubeadm`)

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

## Design, differences & limitations

This experiment explores the **pod = tailnet node** model where Tailscale *replaces* `eth0` (rather than node-level pod-CIDR subnet routing like K3s's Tailscale backend, or adding a secondary `ts0` interface via sidecar/Multus).

### How it differs from earlier prototypes

- **Public `tsnet.Server.Tun` + real kernel `eth0`:** Uses `tailscale.com`'s exported `tsnet.Server.Tun` and `wireguard-go`'s `TUNGETDEVNETNS` (`followAfterDelLink`) instead of internal `ipnlocal.LocalBackend` or gVisor-only networking. Containers get normal kernel TCP/UDP/ICMP on `eth0` with no `veth` or bridge.
- **Hard underlay isolation:** The container netns has only `lo` + `eth0` with Tailscale CIDR routes — no host underlay route, no cloud metadata IP access, and no Tailscale keys inside the container.
- **Tailnet-native cluster networking:** Designed to run without `kube-proxy` or CoreDNS (`--cluster-dns=100.100.100.100 --cluster-domain=<tailnet>`), avoiding ClusterIP/conntrack/split-DNS conflicts at the cost of not supporting standard `ClusterIP` Services.

### Structural limitations

- **Per-pod overhead:** Each pod runs its own `tsnet.Server` (~15–20 MB RSS, control-plane connection, and a tailnet device slot). Suited to low/moderate density and isolated sandboxes, not high-density Kubernetes clusters (for standard cluster networking, a node-level subnet-router CNI scales with nodes instead of pods).
- **Daemon restart:** Because the userspace daemon owns the TUN file descriptors and `tsnet` instances, restarting it drops active pod connections until pods are recreated or recovered.
- **Non-standard Kubernetes semantics:** No `ClusterIP`, `kube-proxy`, or Kubernetes `NetworkPolicy`; access control and service discovery move to Tailscale ACLs/grants, MagicDNS, and Tailscale Services.

### Current v0 gaps

- Ephemeral in-memory `tsnet` state (`mem.Store`) only; no restart recovery or orphan GC.
- Static daemon-level exit node (`-exit-node` / `TS_EXIT_NODE`) and static/namespace tags (`-tags`, `-namespace-tag-prefix`) rather than per-pod configuration derived from Kubernetes Pod annotations/ServiceAccounts.
