// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// Command tailscale-cni is a split-netns CNI plugin and host daemon that puts
// unmodified Linux containers onto a Tailscale network.
//
// When invoked with CNI_COMMAND set (by containerd, K3s, Podman, etc.), it
// acts as a short-lived CNI 1.0.0 plugin forwarding ADD/DEL/CHECK to the host
// daemon over a Unix socket. Otherwise it runs the host daemon, which owns
// per-container tsnet.Server instances in the host network namespace and wires
// each container's network namespace with a dedicated TUN interface.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	defaultSocketPath = "/run/tailscale-cni/cni.sock"
	cniVersion        = "1.0.0"
)

type cniNetConf struct {
	CNIVersion string `json:"cniVersion"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	SocketPath string `json:"socketPath,omitempty"`
}

type cniRequest struct {
	Command     string `json:"command"`
	ContainerID string `json:"containerID"`
	NetNS       string `json:"netns"`
	IfName      string `json:"ifname"`
	Args        string `json:"args,omitempty"`
	CNIVersion  string `json:"cniVersion,omitempty"`
}

type cniResult struct {
	CNIVersion string         `json:"cniVersion"`
	Interfaces []cniInterface `json:"interfaces,omitempty"`
	IPs        []cniIP        `json:"ips,omitempty"`
	Routes     []cniRoute     `json:"routes,omitempty"`
	DNS        cniDNS         `json:"dns,omitempty"`
}

type cniInterface struct {
	Name    string `json:"name"`
	Mac     string `json:"mac,omitempty"`
	Sandbox string `json:"sandbox,omitempty"`
}

type cniIP struct {
	Interface *int   `json:"interface,omitempty"`
	Address   string `json:"address"`
}

type cniRoute struct {
	Dst string `json:"dst"`
	GW  string `json:"gw,omitempty"`
}

type cniDNS struct {
	Nameservers []string `json:"nameservers,omitempty"`
	Search      []string `json:"search,omitempty"`
}

type cniError struct {
	CNIVersion string `json:"cniVersion"`
	Code       uint   `json:"code"`
	Msg        string `json:"msg"`
	Details    string `json:"details,omitempty"`
}

func main() {
	if cmd := os.Getenv("CNI_COMMAND"); cmd != "" {
		if err := runShim(cmd, os.Stdin, os.Stdout); err != nil {
			var ce *cniError
			if !errors.As(err, &ce) {
				ce = &cniError{CNIVersion: cniVersion, Code: 100, Msg: err.Error()}
			}
			_ = json.NewEncoder(os.Stdout).Encode(ce)
			os.Exit(1)
		}
		return
	}
	if err := runDaemon(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func (e *cniError) Error() string { return e.Msg }

func runShim(cmd string, stdin io.Reader, stdout io.Writer) error {
	if cmd == "VERSION" {
		return json.NewEncoder(stdout).Encode(map[string]any{
			"cniVersion":        cniVersion,
			"supportedVersions": []string{cniVersion},
		})
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
	if err != nil {
		return fmt.Errorf("read cni config: %w", err)
	}
	var conf cniNetConf
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &conf); err != nil {
			return &cniError{CNIVersion: cniVersion, Code: 7, Msg: "invalid CNI config", Details: err.Error()}
		}
	}
	sock := conf.SocketPath
	if sock == "" {
		sock = defaultSocketPath
	}

	req := cniRequest{
		Command:     cmd,
		ContainerID: os.Getenv("CNI_CONTAINERID"),
		NetNS:       os.Getenv("CNI_NETNS"),
		IfName:      os.Getenv("CNI_IFNAME"),
		Args:        os.Getenv("CNI_ARGS"),
		CNIVersion:  conf.CNIVersion,
	}
	return callDaemon(context.Background(), sock, req, stdout)
}

func callDaemon(ctx context.Context, sock string, req cniRequest, stdout io.Writer) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
		Timeout: 60 * time.Second,
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/cni", bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("contact tailscale-cni daemon at %s: %w", sock, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var ce cniError
		if json.Unmarshal(respBody, &ce) == nil && ce.Msg != "" {
			return &ce
		}
		return fmt.Errorf("daemon error (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if len(respBody) > 0 {
		_, err = stdout.Write(respBody)
		return err
	}
	return nil
}

func runDaemon(args []string) error {
	fs := flag.NewFlagSet("tailscale-cni", flag.ExitOnError)
	sock := fs.String("socket", defaultSocketPath, "Unix socket path for CNI RPC")
	controlURL := fs.String("control-url", "", "optional Tailscale control server URL")
	authKeyFile := fs.String("auth-key-file", "", "path to file containing a Tailscale auth key (overrides TS_AUTHKEY)")
	clientSecretFile := fs.String("client-secret-file", "", "path to file containing a Tailscale OAuth client secret (overrides TS_CLIENT_SECRET)")
	tagsFlag := fs.String("tags", os.Getenv("TS_TAGS"), "comma-separated Tailscale tags for pod nodes (e.g. tag:pod)")
	nsTagPrefix := fs.String("namespace-tag-prefix", os.Getenv("TS_NAMESPACE_TAG_PREFIX"), "optional Tailscale tag prefix appended with K8S_POD_NAMESPACE (e.g. tag:pod- -> tag:pod-default)")
	exitNode := fs.String("exit-node", os.Getenv("TS_EXIT_NODE"), "optional Tailscale exit node (IP, MagicDNS base name, or auto:any) for pod internet egress")
	l2Default := os.Getenv("TS_L2") == "1" || strings.EqualFold(os.Getenv("TS_L2"), "true")
	l2 := fs.Bool("l2", l2Default, "expose a Layer-2 Ethernet veth (with MAC/ARP/NDP) instead of an L3 TUN in pod netns (required for Kata Containers and gVisor)")
	verbose := fs.Bool("verbose", false, "enable verbose tsnet logging")
	if err := fs.Parse(args); err != nil {
		return err
	}

	authKey, err := readSecret(*authKeyFile, os.Getenv("TS_AUTHKEY"))
	if err != nil {
		return fmt.Errorf("read auth key: %w", err)
	}
	clientSecret, err := readSecret(*clientSecretFile, os.Getenv("TS_CLIENT_SECRET"))
	if err != nil {
		return fmt.Errorf("read client secret: %w", err)
	}

	var tags []string
	for t := range strings.SplitSeq(*tagsFlag, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}

	mgr, err := newManager(managerConfig{
		ControlURL:         *controlURL,
		AuthKey:            authKey,
		ClientSecret:       clientSecret,
		Tags:               tags,
		NamespaceTagPrefix: strings.TrimSpace(*nsTagPrefix),
		ExitNode:           strings.TrimSpace(*exitNode),
		L2:                 *l2,
		Verbose:            *verbose,
	})
	if err != nil {
		return err
	}
	defer mgr.Close()

	if err := os.MkdirAll(filepath.Dir(*sock), 0o700); err != nil {
		return err
	}
	_ = os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		return err
	}
	defer os.Remove(*sock)
	// Trust boundary: only root/container runtime should invoke CNI ADD/DEL.
	if err := os.Chmod(*sock, 0o600); err != nil {
		ln.Close()
		return err
	}

	srv := &http.Server{Handler: mgr.Handler()}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Printf("tailscale-cni daemon listening on %s", *sock)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// readSecret resolves a secret from a file flag, a "file:/path" env value, or a
// literal env value so callers can keep keys out of shell history and cmdlines.
func readSecret(flagPath, envVal string) (string, error) {
	path := flagPath
	if path == "" {
		if p, ok := strings.CutPrefix(envVal, "file:"); ok {
			path = p
		} else {
			return strings.TrimSpace(envVal), nil
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("secret file %q is empty", path)
	}
	return v, nil
}
