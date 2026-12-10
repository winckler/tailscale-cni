// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	tsnetns "tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

func TestPodHostname(t *testing.T) {
	tests := []struct {
		args        string
		containerID string
		want        string
	}{
		{"IgnoreUnknown=1;K8S_POD_NAMESPACE=default;K8S_POD_NAME=web-0", "abcdef1234567890", "web-0"},
		{"K8S_POD_NAME=My_Weird.Pod!", "abcdef", "my-weird-pod"},
		{"", "0123456789abcdef9999", "cni-0123456789ab"},
		{"K8S_POD_NAME=___", "x", "cni-pod"},
	}
	for _, tt := range tests {
		if got := podHostname(tt.args, tt.containerID); got != tt.want {
			t.Errorf("podHostname(%q, %q) = %q, want %q", tt.args, tt.containerID, got, tt.want)
		}
	}
}

func TestShimVersion(t *testing.T) {
	var out bytes.Buffer
	if err := runShim("VERSION", strings.NewReader(""), &out); err != nil {
		t.Fatalf("runShim VERSION: %v", err)
	}
	var got struct {
		CNIVersion        string   `json:"cniVersion"`
		SupportedVersions []string `json:"supportedVersions"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal VERSION output: %v", err)
	}
	if got.CNIVersion != cniVersion || len(got.SupportedVersions) == 0 {
		t.Fatalf("unexpected VERSION output: %+v", got)
	}
}

func TestBuildCNIResultRoutes(t *testing.T) {
	req := cniRequest{IfName: "eth0", NetNS: "/run/netns/p1", CNIVersion: cniVersion}
	ips := []netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")}

	noExit := buildCNIResult(req, "", ips, "example.ts.net.", false, false)
	if len(noExit.Routes) != 2 {
		t.Fatalf("without exit node: got routes %+v, want 2 Tailscale CIDRs", noExit.Routes)
	}

	withExit := buildCNIResult(req, "", ips, "example.ts.net.", true, false)
	var dsts []string
	for _, r := range withExit.Routes {
		dsts = append(dsts, r.Dst)
	}
	for _, want := range []string{tailscaleCIDRv4, defaultCIDRv4, tailscaleCIDRv6, defaultCIDRv6} {
		if !slices.Contains(dsts, want) {
			t.Errorf("with exit node: missing route %q in %v", want, dsts)
		}
	}

	l2Res := buildCNIResult(req, "02:aa:bb:cc:dd:ee", ips, "example.ts.net.", true, true)
	if l2Res.Interfaces[0].Mac != "02:aa:bb:cc:dd:ee" {
		t.Fatalf("l2 mac = %q, want 02:aa:bb:cc:dd:ee", l2Res.Interfaces[0].Mac)
	}
	wantL2 := []cniRoute{
		{Dst: l2GatewayIPv4 + "/32"},
		{Dst: tailscaleCIDRv4, GW: l2GatewayIPv4},
		{Dst: defaultCIDRv4, GW: l2GatewayIPv4},
		{Dst: tailscaleCIDRv6, GW: l2GatewayIPv6},
		{Dst: defaultCIDRv6, GW: l2GatewayIPv6},
	}
	if !slices.Equal(l2Res.Routes, wantL2) {
		t.Fatalf("l2 routes = %+v, want %+v", l2Res.Routes, wantL2)
	}
}

func TestReadSecret(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authkey")
	if err := os.WriteFile(keyPath, []byte("tskey-auth-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyPath, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got, err := readSecret(keyPath, "tskey-ignored"); err != nil || got != "tskey-auth-from-file" {
		t.Fatalf("flag file = (%q, %v), want tskey-auth-from-file", got, err)
	}
	if got, err := readSecret("", "file:"+keyPath); err != nil || got != "tskey-auth-from-file" {
		t.Fatalf("env file: = (%q, %v), want tskey-auth-from-file", got, err)
	}
	if got, err := readSecret("", "tskey-literal\n"); err != nil || got != "tskey-literal" {
		t.Fatalf("env literal = (%q, %v), want tskey-literal", got, err)
	}
	if got, err := readSecret("", ""); err != nil || got != "" {
		t.Fatalf("empty = (%q, %v), want empty", got, err)
	}
	if _, err := readSecret(emptyPath, ""); err == nil {
		t.Fatal("expected error for empty secret file")
	}
	if _, err := readSecret("", "file:"+filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing secret file")
	}
}

func TestPodTags(t *testing.T) {
	tests := []struct {
		name     string
		base     []string
		nsPrefix string
		args     string
		want     []string
	}{
		{
			name: "base only",
			base: []string{"tag:pod"},
			args: "K8S_POD_NAMESPACE=egress;K8S_POD_NAME=web",
			want: []string{"tag:pod"},
		},
		{
			name:     "base plus namespace",
			base:     []string{"tag:pod"},
			nsPrefix: "tag:pod-",
			args:     "K8S_POD_NAMESPACE=egress;K8S_POD_NAME=web",
			want:     []string{"tag:pod", "tag:pod-egress"},
		},
		{
			name:     "namespace only deduplicated",
			base:     []string{"tag:pod-default"},
			nsPrefix: "tag:pod-",
			args:     "K8S_POD_NAMESPACE=Default",
			want:     []string{"tag:pod-default"},
		},
		{
			name:     "no k8s namespace",
			base:     []string{"tag:pod"},
			nsPrefix: "tag:pod-",
			args:     "",
			want:     []string{"tag:pod"},
		},
	}
	for _, tt := range tests {
		got := podTags(tt.base, tt.nsPrefix, tt.args)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: podTags = %v, want %v", tt.name, got, tt.want)
		}
	}
	if _, err := newManager(managerConfig{NamespaceTagPrefix: "pod-"}); err == nil {
		t.Fatal("expected error for namespace-tag-prefix without tag: prefix")
	}
}

func TestL2ARPAndNDP(t *testing.T) {
	podMAC := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}

	// ARP request for 169.254.1.1 from 100.64.0.2
	arpReq := make([]byte, ethHeaderLen+arpHeaderLen)
	copy(arpReq[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(arpReq[6:12], podMAC[:])
	binary.BigEndian.PutUint16(arpReq[12:14], ethTypeARP)
	binary.BigEndian.PutUint16(arpReq[14:16], 1)
	binary.BigEndian.PutUint16(arpReq[16:18], ethTypeIPv4)
	arpReq[18], arpReq[19] = 6, 4
	binary.BigEndian.PutUint16(arpReq[20:22], 1)
	copy(arpReq[22:28], podMAC[:])
	copy(arpReq[28:32], []byte{100, 64, 0, 2})
	copy(arpReq[38:42], []byte{169, 254, 1, 1})

	arpReply := buildARPReply(arpReq)
	if arpReply == nil {
		t.Fatal("buildARPReply returned nil")
	}
	if !bytes.Equal(arpReply[0:6], podMAC[:]) || !bytes.Equal(arpReply[6:12], routerMAC[:]) {
		t.Fatalf("unexpected ARP reply MACs: dst=%x src=%x", arpReply[0:6], arpReply[6:12])
	}
	if binary.BigEndian.Uint16(arpReply[20:22]) != 2 || !bytes.Equal(arpReply[28:32], []byte{169, 254, 1, 1}) {
		t.Fatalf("unexpected ARP reply payload: op=%d spa=%v", binary.BigEndian.Uint16(arpReply[20:22]), arpReply[28:32])
	}

	// NDP Neighbor Solicitation for fe80::1 from fe80::2
	ns := make([]byte, ethHeaderLen+ipv6HdrLen+icmpv6NSLen)
	copy(ns[6:12], podMAC[:])
	binary.BigEndian.PutUint16(ns[12:14], ethTypeIPv6)
	ns[14] = 0x60
	ns[20] = 58
	copy(ns[22:38], net.ParseIP("fe80::2").To16())
	copy(ns[38:54], net.ParseIP("ff02::1:ff00:1").To16())
	ns[54] = 135 // NS
	copy(ns[62:78], net.ParseIP("fe80::1").To16())

	na := buildNDPAdvertisement(ns)
	if na == nil {
		t.Fatal("buildNDPAdvertisement returned nil")
	}
	if na[54] != 136 || na[21] != 255 || !bytes.Equal(na[80:86], routerMAC[:]) {
		t.Fatalf("unexpected NA: type=%d hopLimit=%d tlla=%x", na[54], na[21], na[80:86])
	}

	// DAD probe (src == ::) must be ignored.
	clear(ns[22:38])
	if got := buildNDPAdvertisement(ns); got != nil {
		t.Fatalf("expected nil for DAD probe, got %d bytes", len(got))
	}
}

// TestSplitNetNSWireGuardAndMagicDNS spins up an in-process Tailscale control
// server + DERP, runs the CNI daemon over a Unix socket, attaches two isolated
// Linux network namespaces via CNI ADD, and verifies both L3 TUN and L2 veth:
//   - each netns gets only lo + eth0 with a 100.x IP (no host underlay route)
//   - MagicDNS (100.100.100.100:53) resolves peer pods from inside the netns
//   - HTTP traffic flows between the two isolated netnses over WireGuard (IPv4+IPv6)
//   - host underlay IP is unreachable from inside the pod netns
//   - CNI CHECK and idempotent CNI DEL succeed
func TestSplitNetNSWireGuardAndMagicDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_ADMIN) to create Linux netns and TUN devices")
	}

	tsnetns.SetEnabled(false)
	t.Cleanup(func() { tsnetns.SetEnabled(true) })

	for _, tc := range []struct {
		name string
		l2   bool
	}{
		{name: "tun", l2: false},
		{name: "l2-veth", l2: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSplitNetNSWireGuardAndMagicDNS(t, tc.l2)
		})
	}
}

func runSplitNetNSWireGuardAndMagicDNS(t *testing.T, l2 bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derpMap,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "cni.ts.net",
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)

	mgr, err := newManager(managerConfig{
		ControlURL: control.HTTPTestServer.URL,
		L2:         l2,
	})
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	sockPath := filepath.Join(t.TempDir(), "cni.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	daemonSrv := &http.Server{Handler: mgr.Handler()}
	go daemonSrv.Serve(ln)
	t.Cleanup(func() { _ = daemonSrv.Close() })

	nsA := createTestNetNS(t, "server")
	nsB := createTestNetNS(t, "client")

	resA := mustCNIAdd(t, ctx, sockPath, "cid-server-1", nsA, "eth0", "K8S_POD_NAME=server-pod")
	resB := mustCNIAdd(t, ctx, sockPath, "cid-client-1", nsB, "eth0", "K8S_POD_NAME=client-pod")
	t.Logf("server-pod CNI result: %+v", resA)
	t.Logf("client-pod CNI result: %+v", resB)

	if len(resA.IPs) == 0 || len(resB.IPs) == 0 {
		t.Fatalf("missing IPs: A=%+v B=%+v", resA, resB)
	}
	if l2 && (len(resA.Interfaces) == 0 || resA.Interfaces[0].Mac == "") {
		t.Fatalf("L2 mode expected non-empty MAC in CNI result: %+v", resA.Interfaces)
	}

	// Verify isolation in nsA: only lo and eth0 exist (and eth0 is a veth with MAC in L2 mode).
	if err := withNetNSPath(nsA, func() error {
		links, err := netlink.LinkList()
		if err != nil {
			return err
		}
		if len(links) != 2 {
			return fmt.Errorf("expected 2 links (lo, eth0) in pod netns, got %d", len(links))
		}
		if l2 {
			eth0, err := netlink.LinkByName("eth0")
			if err != nil {
				return err
			}
			if eth0.Type() != "veth" || len(eth0.Attrs().HardwareAddr) != 6 {
				return fmt.Errorf("expected veth with 6-byte MAC, got type=%s mac=%v", eth0.Type(), eth0.Attrs().HardwareAddr)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Start an unmodified HTTP server inside nsA on :8080.
	const wantBody = "hello from unmodified container netns"
	wantLarge := strings.Repeat("0123456789abcdef", 4096) // 64 KiB to exercise segmentation/checksums
	var podLn net.Listener
	if err := withNetNSPath(nsA, func() error {
		var lerr error
		podLn, lerr = net.Listen("tcp", ":8080")
		return lerr
	}); err != nil {
		t.Fatalf("listen in nsA: %v", err)
	}
	podSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			fmt.Fprint(w, wantLarge)
			return
		}
		fmt.Fprint(w, wantBody)
	})}
	go podSrv.Serve(podLn)
	t.Cleanup(func() { _ = podSrv.Close() })

	// Dial server-pod.cni.ts.net:8080 from inside nsB using MagicDNS 100.100.100.100:53.
	nsDialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var conn net.Conn
		err := withNetNSPath(nsB, func() error {
			var derr error
			conn, derr = (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
			return derr
		})
		return conn, err
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return nsDialer(ctx, network, magicDNSIP+":53")
		},
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := resolver.LookupHost(ctx, host)
				if err != nil {
					return nil, fmt.Errorf("MagicDNS lookup %q: %w", host, err)
				}
				return nsDialer(ctx, network, net.JoinHostPort(ips[0], port))
			},
		},
		Timeout: 10 * time.Second,
	}

	var gotBody string
	var lastErr error
	for range 20 {
		resp, err := httpClient.Get("http://server-pod.cni.ts.net:8080/")
		if err != nil {
			lastErr = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		gotBody = string(b)
		lastErr = nil
		break
	}
	if lastErr != nil {
		t.Fatalf("GET http://server-pod.cni.ts.net:8080/ from nsB failed: %v", lastErr)
	}
	if gotBody != wantBody {
		t.Fatalf("got body %q, want %q", gotBody, wantBody)
	}

	// Verify multi-segment (>MTU) TCP transfer over both TUN and L2 veth.
	resp, err := httpClient.Get("http://server-pod.cni.ts.net:8080/large")
	if err != nil {
		t.Fatalf("GET /large failed: %v", err)
	}
	largeBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(largeBody) != wantLarge {
		t.Fatalf("GET /large: err=%v len=%d want=%d", err, len(largeBody), len(wantLarge))
	}

	// Verify IPv6 WireGuard traffic too if server-pod received a Tailscale IPv6.
	for _, ip := range resA.IPs {
		host, _, _ := strings.Cut(ip.Address, "/")
		if strings.Contains(host, ":") {
			resp, err := httpClient.Get("http://" + net.JoinHostPort(host, "8080") + "/")
			if err != nil {
				t.Fatalf("IPv6 GET http://[%s]:8080/ failed: %v", host, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != wantBody {
				t.Fatalf("IPv6 got body %q, want %q", string(b), wantBody)
			}
		}
	}

	// Verify host underlay and internet isolation from inside nsB.
	for _, blocked := range []string{
		control.HTTPTestServer.Listener.Addr().String(),
		"169.254.169.254:80",
		"1.1.1.1:80",
	} {
		if conn, err := nsDialer(ctx, "tcp", blocked); err == nil {
			conn.Close()
			t.Fatalf("expected %s to be unreachable from pod netns", blocked)
		}
	}

	// Verify CNI CHECK, idempotent DEL, and that eth0 is removed on DEL.
	for _, cid := range []struct{ id, ns string }{{"cid-server-1", nsA}, {"cid-client-1", nsB}} {
		if err := callDaemon(ctx, sockPath, cniRequest{
			Command:     "CHECK",
			ContainerID: cid.id,
			NetNS:       cid.ns,
			IfName:      "eth0",
		}, io.Discard); err != nil {
			t.Fatalf("CNI CHECK %s: %v", cid.id, err)
		}
		for range 2 {
			if err := callDaemon(ctx, sockPath, cniRequest{
				Command:     "DEL",
				ContainerID: cid.id,
				NetNS:       cid.ns,
				IfName:      "eth0",
			}, io.Discard); err != nil {
				t.Fatalf("CNI DEL %s: %v", cid.id, err)
			}
		}
		if err := withNetNSPath(cid.ns, func() error {
			if _, err := netlink.LinkByName("eth0"); err == nil {
				return fmt.Errorf("eth0 still present in %s after DEL", cid.id)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := callDaemon(ctx, sockPath, cniRequest{
			Command:     "CHECK",
			ContainerID: cid.id,
			NetNS:       cid.ns,
			IfName:      "eth0",
		}, io.Discard); err == nil {
			t.Fatalf("expected CNI CHECK %s to fail after DEL", cid.id)
		}
	}
	if l2 {
		links, err := netlink.LinkList()
		if err != nil {
			t.Fatalf("list host links: %v", err)
		}
		for _, l := range links {
			if strings.HasPrefix(l.Attrs().Name, "tsvh") {
				t.Fatalf("leaked host veth %q after CNI DEL", l.Attrs().Name)
			}
		}
	}
}

func mustCNIAdd(t *testing.T, _ context.Context, sock, cid, nsPath, ifName, args string) cniResult {
	t.Helper()
	t.Setenv("CNI_CONTAINERID", cid)
	t.Setenv("CNI_NETNS", nsPath)
	t.Setenv("CNI_IFNAME", ifName)
	t.Setenv("CNI_ARGS", args)
	conf := fmt.Sprintf(`{"cniVersion":%q,"name":"tailscale","type":"tailscale-cni","socketPath":%q}`, cniVersion, sock)
	var out bytes.Buffer
	if err := runShim("ADD", strings.NewReader(conf), &out); err != nil {
		t.Fatalf("CNI ADD %s: %v", cid, err)
	}
	var res cniResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal CNI ADD result: %v (raw=%s)", err, out.String())
	}
	return res
}

// createTestNetNS creates a fresh isolated Linux network namespace bind-mounted
// to a path in t.TempDir() so it can be opened by path just like containerd's
// /var/run/netns/<id>.
func createTestNetNS(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "netns-"+name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer orig.Close()

		newNS, err := netns.New()
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer newNS.Close()

		tidPath := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
		mountErr := unix.Mount(tidPath, path, "", unix.MS_BIND, "")
		restoreErr := netns.Set(orig)
		if restoreErr == nil {
			runtime.UnlockOSThread()
		}
		if mountErr != nil {
			errc <- mountErr
			return
		}
		errc <- restoreErr
	}()
	if err := <-errc; err != nil {
		t.Fatalf("create netns %s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = unix.Unmount(path, unix.MNT_DETACH)
	})
	return path
}

// TestExitNodeEgress verifies that setting ExitNode installs IPv4/IPv6 default
// routes in the pod netns and routes non-Tailscale traffic through the selected
// Tailscale exit node over WireGuard without exposing host loopback/underlay.
func TestExitNodeEgress(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_ADMIN) to create Linux netns and TUN devices")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tsnetns.SetEnabled(false)
	t.Cleanup(func() { tsnetns.SetEnabled(true) })

	const wantBody = "hello from internet via exit node"

	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derpMap,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "cni.ts.net",
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)

	// Start an in-process exit node backed by a real TUN in its own netns,
	// serving RFC 5737 / RFC 3849 public IPs on lo inside that netns so the
	// test exercises the full Linux kernel -> WireGuard -> exit-node -> reply
	// path without needing real internet access.
	nsExit := createTestNetNS(t, "exit-gw")
	exitTun, err := createPodTUN(nsExit, "eth0", podMTU)
	if err != nil {
		t.Fatalf("createPodTUN(exit-gw): %v", err)
	}
	exitSrv := &tsnet.Server{
		Dir:        t.TempDir(),
		Store:      new(mem.Store),
		Hostname:   "exit-gw",
		Ephemeral:  true,
		ControlURL: control.HTTPTestServer.URL,
		Tun:        exitTun,
		Logf:       logger.Discard,
	}
	t.Cleanup(func() { _ = exitSrv.Close() })

	exitSt, err := exitSrv.Up(ctx)
	if err != nil {
		t.Fatalf("exit-gw Up: %v", err)
	}
	if err := configurePodNet(nsExit, "eth0", exitSt.TailscaleIPs, false, false); err != nil {
		t.Fatalf("configurePodNet(exit-gw): %v", err)
	}
	exitLC, err := exitSrv.LocalClient()
	if err != nil {
		t.Fatalf("exit-gw LocalClient: %v", err)
	}
	mp := &ipn.MaskedPrefs{AdvertiseRoutesSet: true}
	mp.Prefs.SetAdvertiseExitNode(true)
	if _, err := exitLC.EditPrefs(ctx, mp); err != nil {
		t.Fatalf("exit-gw advertise exit node: %v", err)
	}
	control.SetSubnetRoutes(exitSt.Self.PublicKey, []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()})

	mockHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, wantBody)
	})
	if err := withNetNSPath(nsExit, func() error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(lo); err != nil {
			return err
		}
		for _, cidr := range []string{"198.51.100.1/32", "2001:db8::1/128"} {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				return err
			}
			if addr.IP.To4() == nil {
				addr.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(lo, addr); err != nil {
				return err
			}
		}
		for _, listenAddr := range []string{"198.51.100.1:8080", "[2001:db8::1]:8080"} {
			ln, err := net.Listen("tcp", listenAddr)
			if err != nil {
				return err
			}
			srv := &http.Server{Handler: mockHandler}
			go srv.Serve(ln)
			t.Cleanup(func() { _ = srv.Close() })
		}
		return nil
	}); err != nil {
		t.Fatalf("setup mock internet in nsExit: %v", err)
	}

	mgr, err := newManager(managerConfig{
		ControlURL: control.HTTPTestServer.URL,
		ExitNode:   "exit-gw",
	})
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	sockPath := filepath.Join(t.TempDir(), "cni.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	daemonSrv := &http.Server{Handler: mgr.Handler()}
	go daemonSrv.Serve(ln)
	t.Cleanup(func() { _ = daemonSrv.Close() })

	nsPod := createTestNetNS(t, "egress-pod")
	res := mustCNIAdd(t, ctx, sockPath, "cid-egress-1", nsPod, "eth0", "K8S_POD_NAME=egress-pod")
	t.Logf("egress-pod CNI result: %+v", res)

	var routeDsts []string
	for _, r := range res.Routes {
		routeDsts = append(routeDsts, r.Dst)
	}
	if !slices.Contains(routeDsts, defaultCIDRv4) || !slices.Contains(routeDsts, defaultCIDRv6) {
		t.Fatalf("expected IPv4 and IPv6 default routes in %v", routeDsts)
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var conn net.Conn
				err := withNetNSPath(nsPod, func() error {
					var derr error
					conn, derr = (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
					return derr
				})
				return conn, err
			},
		},
		Timeout: 3 * time.Second,
	}

	for _, url := range []string{"http://198.51.100.1:8080/", "http://[2001:db8::1]:8080/"} {
		var gotBody string
		var lastErr error
		for range 10 {
			resp, err := httpClient.Get(url)
			if err != nil {
				lastErr = err
				time.Sleep(200 * time.Millisecond)
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			gotBody = string(b)
			lastErr = nil
			break
		}
		if lastErr != nil {
			t.Fatalf("GET %s via exit node failed: %v", url, lastErr)
		}
		if gotBody != wantBody {
			t.Fatalf("GET %s got %q, want %q", url, gotBody, wantBody)
		}
		t.Logf("GET %s -> %q", url, gotBody)
	}

	// Host loopback (testcontrol) must remain unreachable from inside the pod netns.
	if resp, err := httpClient.Get(control.HTTPTestServer.URL); err == nil {
		resp.Body.Close()
		t.Fatalf("expected host testcontrol %s to be unreachable from pod netns", control.HTTPTestServer.URL)
	}
}
