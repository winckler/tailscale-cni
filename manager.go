// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"
)

const (
	podMTU          = 1280
	magicDNSIP      = "100.100.100.100"
	tailscaleCIDRv4 = "100.64.0.0/10"
	tailscaleCIDRv6 = "fd7a:115c:a1e0::/48"
	defaultCIDRv4   = "0.0.0.0/0"
	defaultCIDRv6   = "::/0"
)

type managerConfig struct {
	ControlURL         string
	AuthKey            string
	ClientSecret       string
	Tags               []string
	NamespaceTagPrefix string
	ExitNode           string
	L2                 bool
	Verbose            bool
}

type podNode struct {
	srv      *tsnet.Server
	stateDir string
}

type Manager struct {
	cfg      managerConfig
	stateDir string

	mu    sync.Mutex
	nodes map[string]*podNode
}

func newManager(cfg managerConfig) (*Manager, error) {
	if cfg.NamespaceTagPrefix != "" && !strings.HasPrefix(cfg.NamespaceTagPrefix, "tag:") {
		return nil, fmt.Errorf("namespace-tag-prefix %q must start with \"tag:\"", cfg.NamespaceTagPrefix)
	}
	dir, err := os.MkdirTemp("", "tailscale-cni-*")
	if err != nil {
		return nil, err
	}
	return &Manager{
		cfg:      cfg,
		stateDir: dir,
		nodes:    make(map[string]*podNode),
	}, nil
}

func (m *Manager) Close() error {
	m.mu.Lock()
	nodes := m.nodes
	m.nodes = make(map[string]*podNode)
	m.mu.Unlock()

	var errs error
	for _, n := range nodes {
		errs = errors.Join(errs, n.srv.Close())
		_ = os.RemoveAll(n.stateDir)
	}
	_ = os.RemoveAll(m.stateDir)
	return errs
}

func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /cni", m.handleCNI)
	return mux
}

func (m *Manager) handleCNI(w http.ResponseWriter, r *http.Request) {
	var req cniRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeCNIError(w, 7, "invalid request JSON", err.Error())
		return
	}
	switch req.Command {
	case "ADD":
		res, err := m.Add(r.Context(), req)
		if err != nil {
			writeCNIError(w, 100, err.Error(), "")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	case "DEL":
		if err := m.Del(r.Context(), req); err != nil {
			writeCNIError(w, 100, err.Error(), "")
			return
		}
		w.WriteHeader(http.StatusOK)
	case "CHECK":
		if err := m.Check(r.Context(), req); err != nil {
			writeCNIError(w, 100, err.Error(), "")
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		writeCNIError(w, 4, "unsupported CNI_COMMAND: "+req.Command, "")
	}
}

func writeCNIError(w http.ResponseWriter, code uint, msg, details string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(cniError{
		CNIVersion: cniVersion,
		Code:       code,
		Msg:        msg,
		Details:    details,
	})
}

func nodeKey(containerID, ifName string) string {
	return containerID + "\x00" + ifName
}

func (m *Manager) Add(ctx context.Context, req cniRequest) (*cniResult, error) {
	if req.ContainerID == "" || req.NetNS == "" || req.IfName == "" {
		return nil, errors.New("CNI ADD requires containerID, netns, and ifname")
	}
	key := nodeKey(req.ContainerID, req.IfName)

	m.mu.Lock()
	if _, exists := m.nodes[key]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("container %q interface %q already registered", req.ContainerID, req.IfName)
	}
	m.mu.Unlock()

	var (
		dev    tun.Device
		podMAC string
		err    error
	)
	if m.cfg.L2 {
		dev, podMAC, err = createPodVethL2(req.NetNS, req.IfName, podMTU)
	} else {
		dev, err = createPodTUN(req.NetNS, req.IfName, podMTU)
	}
	if err != nil {
		return nil, fmt.Errorf("create pod device: %w", err)
	}

	podStateDir, err := os.MkdirTemp(m.stateDir, "pod-*")
	if err != nil {
		_ = dev.Close()
		return nil, err
	}

	hostname := podHostname(req.Args, req.ContainerID)
	// shortcut: ephemeral in-memory state and static daemon-level tags; upgrade
	// to persistent StateStore + k8s Pod annotation/label tag lookup and orphan
	// GC when pods need stable identity across daemon restarts or per-pod ACLs.
	srv := &tsnet.Server{
		Dir:           podStateDir,
		Store:         new(mem.Store),
		Hostname:      hostname,
		Ephemeral:     true,
		ControlURL:    m.cfg.ControlURL,
		AuthKey:       m.cfg.AuthKey,
		ClientSecret:  m.cfg.ClientSecret,
		AdvertiseTags: podTags(m.cfg.Tags, m.cfg.NamespaceTagPrefix, req.Args),
		Tun:           dev,
	}
	if m.cfg.Verbose {
		srv.Logf = func(format string, args ...any) {
			log.Printf("[%s] "+format, append([]any{hostname}, args...)...)
		}
	} else {
		srv.Logf = func(string, ...any) {}
	}

	cleanup := func() {
		_ = srv.Close()
		_ = os.RemoveAll(podStateDir)
	}

	status, err := srv.Up(ctx)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("tsnet up (%s): %w", hostname, err)
	}
	if len(status.TailscaleIPs) == 0 {
		cleanup()
		return nil, fmt.Errorf("tsnet up (%s): no Tailscale IPs assigned", hostname)
	}

	useExitNode := m.cfg.ExitNode != ""
	if useExitNode {
		if err := configureExitNode(ctx, srv, status, m.cfg.ExitNode); err != nil {
			cleanup()
			return nil, fmt.Errorf("configure exit node (%s): %w", m.cfg.ExitNode, err)
		}
	}

	if err := configurePodNet(req.NetNS, req.IfName, status.TailscaleIPs, useExitNode, m.cfg.L2); err != nil {
		cleanup()
		return nil, fmt.Errorf("configure pod net: %w", err)
	}

	m.mu.Lock()
	if _, exists := m.nodes[key]; exists {
		m.mu.Unlock()
		cleanup()
		return nil, fmt.Errorf("container %q interface %q already registered", req.ContainerID, req.IfName)
	}
	m.nodes[key] = &podNode{
		srv:      srv,
		stateDir: podStateDir,
	}
	m.mu.Unlock()

	return buildCNIResult(req, podMAC, status.TailscaleIPs, status.MagicDNSSuffix, useExitNode, m.cfg.L2), nil
}

func configureExitNode(ctx context.Context, srv *tsnet.Server, st *ipnstate.Status, exitNode string) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			// Never bypass the exit node to reach the host's LAN/underlay.
			ExitNodeAllowLANAccess: false,
		},
		ExitNodeAllowLANAccessSet: true,
	}
	if expr, ok := ipn.ParseAutoExitNodeString(exitNode); ok {
		mp.AutoExitNode = expr
		mp.AutoExitNodeSet = true
	} else {
		if err := mp.Prefs.SetExitNodeIP(exitNode, st); err != nil {
			return err
		}
		mp.ExitNodeIPSet = true
		mp.ExitNodeIDSet = true
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func (m *Manager) Del(_ context.Context, req cniRequest) error {
	if req.ContainerID == "" || req.IfName == "" {
		return nil
	}
	key := nodeKey(req.ContainerID, req.IfName)

	m.mu.Lock()
	node, ok := m.nodes[key]
	if ok {
		delete(m.nodes, key)
	}
	m.mu.Unlock()

	if !ok {
		// CNI spec: DEL must be idempotent if already removed.
		return nil
	}
	err := node.srv.Close()
	_ = os.RemoveAll(node.stateDir)
	return err
}

func (m *Manager) Check(_ context.Context, req cniRequest) error {
	if req.ContainerID == "" || req.NetNS == "" || req.IfName == "" {
		return errors.New("CNI CHECK requires containerID, netns, and ifname")
	}
	m.mu.Lock()
	_, ok := m.nodes[nodeKey(req.ContainerID, req.IfName)]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("container %q interface %q not found", req.ContainerID, req.IfName)
	}
	return withNetNSPath(req.NetNS, func() error {
		_, err := netlink.LinkByName(req.IfName)
		return err
	})
}

func buildCNIResult(req cniRequest, mac string, ips []netip.Addr, magicDNSSuffix string, defaultRoute, l2 bool) *cniResult {
	ver := req.CNIVersion
	if ver == "" {
		ver = cniVersion
	}
	ifIdx := 0
	res := &cniResult{
		CNIVersion: ver,
		Interfaces: []cniInterface{{Name: req.IfName, Mac: mac, Sandbox: req.NetNS}},
		DNS:        cniDNS{Nameservers: []string{magicDNSIP}},
	}
	if magicDNSSuffix != "" {
		res.DNS.Search = []string{strings.TrimSuffix(magicDNSSuffix, ".")}
	}
	var hasV4, hasV6 bool
	for _, ip := range ips {
		bits := 32
		if ip.Is6() {
			bits = 128
			hasV6 = true
		} else {
			hasV4 = true
		}
		res.IPs = append(res.IPs, cniIP{
			Interface: &ifIdx,
			Address:   netip.PrefixFrom(ip, bits).String(),
		})
	}
	gw4, gw6 := "", ""
	if l2 {
		gw4, gw6 = l2GatewayIPv4, l2GatewayIPv6
	}
	if hasV4 {
		if l2 {
			res.Routes = append(res.Routes, cniRoute{Dst: l2GatewayIPv4 + "/32"})
		}
		res.Routes = append(res.Routes, cniRoute{Dst: tailscaleCIDRv4, GW: gw4})
		if defaultRoute {
			res.Routes = append(res.Routes, cniRoute{Dst: defaultCIDRv4, GW: gw4})
		}
	}
	if hasV6 {
		res.Routes = append(res.Routes, cniRoute{Dst: tailscaleCIDRv6, GW: gw6})
		if defaultRoute {
			res.Routes = append(res.Routes, cniRoute{Dst: defaultCIDRv6, GW: gw6})
		}
	}
	return res
}

// createPodTUN creates a TUN device in the host netns and moves it into podNS
// so wireguard-go's followAfterDelLink attaches its netlink/ioctl handles to
// podNS automatically while outer WireGuard sockets stay in the host netns.
func createPodTUN(netnsPath, ifName string, mtu int) (tun.Device, error) {
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmpName := "tscni" + hex.EncodeToString(rnd[:])

	dev, err := tun.CreateTUN(tmpName, mtu)
	if err != nil {
		return nil, err
	}

	nsFD, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("open netns %s: %w", netnsPath, err)
	}
	defer unix.Close(nsFD)

	link, err := netlink.LinkByName(tmpName)
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("lookup tun %s: %w", tmpName, err)
	}
	if err := netlink.LinkSetNsFd(link, nsFD); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("move tun %s to netns %s: %w", tmpName, netnsPath, err)
	}

	// Wait for wireguard-go's netlink listener to follow the moved TUN into
	// podNS before renaming to ifName (which could collide with a host eth0).
	deadline := time.Now().Add(3 * time.Second)
	for {
		if got, err := dev.MTU(); err == nil && got > 0 {
			break
		}
		if time.Now().After(deadline) {
			_ = dev.Close()
			return nil, fmt.Errorf("timed out waiting for wireguard-go to follow %s into %s", tmpName, netnsPath)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := inNetNSFD(nsFD, func() error {
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		moved, err := netlink.LinkByName(tmpName)
		if err != nil {
			return err
		}
		if tmpName != ifName {
			if err := netlink.LinkSetName(moved, ifName); err != nil {
				return fmt.Errorf("rename %s -> %s: %w", tmpName, ifName, err)
			}
			moved, err = netlink.LinkByName(ifName)
			if err != nil {
				return err
			}
		}
		return netlink.LinkSetUp(moved)
	}); err != nil {
		_ = dev.Close()
		return nil, err
	}

	return dev, nil
}

func configurePodNet(netnsPath, ifName string, ips []netip.Addr, defaultRoute, l2 bool) error {
	return withNetNSPath(netnsPath, func() error {
		link, err := netlink.LinkByName(ifName)
		if err != nil {
			return err
		}
		var hasV4, hasV6 bool
		for _, ip := range ips {
			bits := 32
			if ip.Is6() {
				bits = 128
				hasV6 = true
			} else {
				hasV4 = true
			}
			addr, err := netlink.ParseAddr(netip.PrefixFrom(ip, bits).String())
			if err != nil {
				return err
			}
			if ip.Is6() && l2 {
				addr.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrReplace(link, addr); err != nil {
				return fmt.Errorf("add %s to %s: %w", addr, ifName, err)
			}
		}
		if hasV4 {
			if l2 {
				_, gwDst, _ := net.ParseCIDR(l2GatewayIPv4 + "/32")
				if err := netlink.RouteReplace(&netlink.Route{
					LinkIndex: link.Attrs().Index,
					Scope:     netlink.SCOPE_LINK,
					Dst:       gwDst,
				}); err != nil {
					return err
				}
				if err := addGatewayRoute(link, tailscaleCIDRv4, l2GatewayIPv4); err != nil {
					return err
				}
				if defaultRoute {
					if err := addGatewayRoute(link, defaultCIDRv4, l2GatewayIPv4); err != nil {
						return err
					}
				}
			} else {
				if err := addLinkRoute(link, tailscaleCIDRv4); err != nil {
					return err
				}
				if defaultRoute {
					if err := addLinkRoute(link, defaultCIDRv4); err != nil {
						return err
					}
				}
			}
		}
		if hasV6 {
			if l2 {
				if err := addGatewayRoute(link, tailscaleCIDRv6, l2GatewayIPv6); err != nil {
					return err
				}
				if defaultRoute {
					if err := addGatewayRoute(link, defaultCIDRv6, l2GatewayIPv6); err != nil {
						return err
					}
				}
			} else {
				if err := addLinkRoute(link, tailscaleCIDRv6); err != nil {
					return err
				}
				if defaultRoute {
					if err := addLinkRoute(link, defaultCIDRv6); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func addLinkRoute(link netlink.Link, cidr string) error {
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	return netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       dst,
	})
}

func addGatewayRoute(link netlink.Link, cidr, gw string) error {
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	return netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       dst,
		Gw:        net.ParseIP(gw),
	})
}

func withNetNSPath(path string, fn func() error) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open netns %s: %w", path, err)
	}
	defer unix.Close(fd)
	return inNetNSFD(fd, fn)
}

// inNetNSFD runs fn on a dedicated OS thread temporarily switched to nsFD,
// restoring the original namespace before unlocking the thread.
func inNetNSFD(nsFD int, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := unix.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer unix.Close(orig)
		if err := unix.Setns(nsFD, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("setns: %w", err)
			return
		}
		fnErr := fn()
		if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
			// Leave the thread locked so the runtime won't reuse it in podNS.
			errc <- errors.Join(fnErr, fmt.Errorf("restore netns: %w", err))
			return
		}
		runtime.UnlockOSThread()
		errc <- fnErr
	}()
	return <-errc
}

func podHostname(cniArgs, containerID string) string {
	args := parseCNIArgs(cniArgs)
	raw := args["K8S_POD_NAME"]
	if raw == "" {
		short := containerID
		if len(short) > 12 {
			short = short[:12]
		}
		raw = "cni-" + short
	}
	return sanitizeDNSLabel(raw)
}

func podTags(baseTags []string, nsPrefix, cniArgs string) []string {
	var out []string
	for _, t := range baseTags {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	if nsPrefix != "" {
		if ns := sanitizeSlug(parseCNIArgs(cniArgs)["K8S_POD_NAMESPACE"]); ns != "" {
			tag := nsPrefix + ns
			if !slices.Contains(out, tag) {
				out = append(out, tag)
			}
		}
	}
	return out
}

func parseCNIArgs(s string) map[string]string {
	out := make(map[string]string)
	for pair := range strings.SplitSeq(s, ";") {
		k, v, ok := strings.Cut(pair, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func sanitizeDNSLabel(s string) string {
	out := sanitizeSlug(s)
	if out == "" {
		return "cni-pod"
	}
	return out
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}
