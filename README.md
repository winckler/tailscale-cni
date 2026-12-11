# tailscale-cni

> **Disclaimer:** This is a personal proof-of-concept. It is **not** an official Tailscale product and is **not** intended for production use.

**What if Tailscale *is* `eth0`?**

`tailscale-cni` is a minimal (~1.5k LoC) host-level split-netns CNI 1.0.0 plugin and daemon that puts unmodified Linux containers, Kubernetes pods, and Kata Containers KVM microVMs directly onto a Tailscale network — with zero Tailscale binaries, keys, `/dev/net/tun`, or `CAP_NET_ADMIN` inside the workload.

## Why

- **Unmodified workloads:** Containers and microVMs run stock images with normal kernel sockets on `eth0`.
- **Hard underlay isolation:** Because WireGuard stays in the host network namespace, the workload network namespace only has `lo` + `eth0` (`100.x` / `fd7a:...`). There is no host bridge, no underlay/LAN route, no cloud metadata IP access (`169.254.169.254`), and no internet egress unless explicitly routed through a host-configured `-exit-node` (with `ExitNodeAllowLANAccess: false`).
- **Less Kubernetes:** In K3s / Kubernetes, Tailscale WireGuard replaces Flannel and `kube-proxy`, and MagicDNS (`100.100.100.100`) replaces CoreDNS.
- **VM-level isolation for untrusted code:** In `veth` (L2) mode (`-l2`), standard containers and hardware-isolated **Kata Containers** (QEMU/KVM) microVMs run side by side on the same node.

## How it works

```text
[ Host netns: tailscale-cni daemon + tsnet + WireGuard (UDP) ]
                           │
                           ▼  eth0 (tun or veth)
[ Workload netns: only lo + eth0 (100.x / fd7a:...) — no underlay, no keys ]
```

`tailscale-cni` is a **single Go binary** built on stock public `tailscale.com/tsnet` (`tsnet.Server.Tun`, zero forks) with dual execution modes:

- **Daemon mode** (`tailscale-cni -socket /run/tailscale-cni/cni.sock`): runs in the host network namespace, managing one ephemeral `tsnet.Server` per container/pod and all Tailscale control-plane / WireGuard connections.
- **CNI shim mode** (invoked automatically when `CNI_COMMAND` is set by containerd / K3s / Podman): handles the one-shot CNI 1.0.0 protocol (`VERSION`/`ADD`/`DEL`/`CHECK`) and forwards requests to the daemon over a `0600` Unix socket.

### Two network modes

Choose one mode per host daemon:

- **`tun` (L3) — default:** Places a raw IP `tun` device (`eth0`) in the workload netns (using `wireguard-go`'s `TUNGETDEVNETNS` / `followAfterDelLink`). Smallest path with no Ethernet/ARP overhead; works for standard Linux containers and pods.
- **`veth` (L2) — `-l2` / `TS_L2=true`:** Places a virtual Ethernet `veth` (`eth0`) with a MAC address and virtual link-local gateways (`169.254.1.1` / `fe80::1`) in the workload netns. The host end (`tsvh<hex>`) has no IPv4 address and `disable_ipv6=1` so pod traffic never enters host routing; an `AF_PACKET` socket handles Ethernet framing and answers ARP / IPv6 NDP locally before passing IP packets into `tsnet`. Required for VM/sandbox runtimes (Kata Containers, gVisor) and also works for standard `runc` pods.

## Build & test

```bash
go build -o tailscale-cni .
go test -race -v ./...

# End-to-end split-netns WireGuard + MagicDNS + exit-node tests (in-process testcontrol + DERP, requires root):
go test -race -c -o tailscale-cni.test .
sudo ./tailscale-cni.test -test.v
```

## Setup guides

See **[SETUP.md](./SETUP.md)** for full instructions:

- [Quickstart with K3s](./SETUP.md#1-quickstart-with-k3s)
- [Tailscale ACL and grants policy](./SETUP.md#2-tailscale-acl-and-grants-policy) (including per-namespace tags and `-exit-node`)
- [Kata Containers microVMs on K3s](./SETUP.md#3-kata-containers-microvms-on-k3s) (`-l2` / `veth` mode)
- [`kind` and vanilla Kubernetes (`kubeadm`)](./SETUP.md#4-kind-and-kubeadm) *(untested)*

## Design trade-offs & current v0 limitations

This prototype explores the **workload = tailnet node** model where Tailscale *replaces* `eth0` (rather than node-level pod-CIDR subnet routing, or adding a sidecar `tailscale0` alongside Docker's underlay `eth0`).

- **Per-pod overhead:** Each pod runs its own `tsnet.Server` (~15–20 MB RSS, control-plane connection, and a tailnet device slot). Well suited to low/moderate density, appliances, and isolated sandboxes — not high-density Kubernetes clusters.
- **Daemon restart:** All `tsnet.Server` instances live in-process with ephemeral in-memory state (`mem.Store`). Stopping the daemon removes active pod interfaces until pods are recreated (and `SIGKILL` in `veth` mode leaves orphaned `tsvh*` interfaces until cleaned up). Productionizing this would move the data plane to a per-pod shim process, kernel WireGuard, or `FDSTORE`-style fd handoff + persisted state.
- **Non-standard Kubernetes semantics:** No `ClusterIP`, `kube-proxy`, or Kubernetes `NetworkPolicy`; access control and service discovery move to Tailscale ACLs/grants, MagicDNS, and Tailscale Services.
- **Tagging & egress scope:** Exit node (`-exit-node` / `TS_EXIT_NODE`) is daemon-wide; tags are static (`-tags`) or per Kubernetes namespace (`-namespace-tag-prefix` with an OAuth client secret) rather than derived from arbitrary Pod annotations/ServiceAccounts.
