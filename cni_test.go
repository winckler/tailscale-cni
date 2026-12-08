// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	tsnetns "tailscale.com/net/netns"
	"tailscale.com/tailcfg"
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

// TestSplitNetNSWireGuardAndMagicDNS spins up an in-process Tailscale control
// server + DERP, runs the CNI daemon over a Unix socket, attaches two isolated
// Linux network namespaces via CNI ADD, and verifies:
//   - each netns gets only lo + eth0 with a 100.x IP (no host underlay route)
//   - MagicDNS (100.100.100.100:53) resolves peer pods from inside the netns
//   - HTTP traffic flows between the two isolated netnses over WireGuard
//   - host underlay IP is unreachable from inside the pod netns
//   - CNI CHECK and idempotent CNI DEL succeed
func TestSplitNetNSWireGuardAndMagicDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_ADMIN) to create Linux netns and TUN devices")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tsnetns.SetEnabled(false)
	t.Cleanup(func() { tsnetns.SetEnabled(true) })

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

	// Verify isolation in nsA: only lo and eth0 exist.
	if err := withNetNSPath(nsA, func() error {
		links, err := netlink.LinkList()
		if err != nil {
			return err
		}
		if len(links) != 2 {
			return fmt.Errorf("expected 2 links (lo, eth0) in pod netns, got %d", len(links))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Start an unmodified HTTP server inside nsA on :8080.
	const wantBody = "hello from unmodified container netns"
	var podLn net.Listener
	if err := withNetNSPath(nsA, func() error {
		var lerr error
		podLn, lerr = net.Listen("tcp", ":8080")
		return lerr
	}); err != nil {
		t.Fatalf("listen in nsA: %v", err)
	}
	podSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
