// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package orchestrator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ai-on-gke/grain/pkg/capability/portforward"
	"github.com/ai-on-gke/grain/pkg/dispatch"
	"github.com/ai-on-gke/grain/pkg/model"
)

// shortTempDir creates a short temporary directory under /tmp so AF_UNIX socket
// paths stay well under Linux's 108-byte sockaddr_un limit even when t.Name()
// is long.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gr-pf-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

type recordingRootRunner struct {
	mu      sync.Mutex
	calls   []recordedRootCall
	handler func(ctx context.Context, argv []string, stdin string) (string, string, int)
}

type recordedRootCall struct {
	argv  []string
	stdin string
}

func (r *recordingRootRunner) Run(ctx context.Context, argv []string, stdin string) (string, string, int) {
	r.mu.Lock()
	r.calls = append(r.calls, recordedRootCall{argv: append([]string(nil), argv...), stdin: stdin})
	h := r.handler
	r.mu.Unlock()
	if h != nil {
		return h(ctx, argv, stdin)
	}
	return "", "", 0
}

func (r *recordingRootRunner) snapshot() []recordedRootCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedRootCall(nil), r.calls...)
}

// startRealPythonBridge executes the real containerProxyBridgeScript using
// python3 against sockDir (simulating RunAsRootInSandbox inside a container
// where host/container UIDs differ) and schedules cleanup of the forked daemon.
func startRealPythonBridge(t *testing.T, sockDir, secret string, egressPort int, svcPorts []int) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available in test environment")
	}
	args := []string{"-c", containerProxyBridgeScript, sockDir, strconv.Itoa(egressPort)}
	for _, p := range svcPorts {
		args = append(args, strconv.Itoa(p))
	}
	cmd := exec.Command("python3", args...)
	cmd.Stdin = strings.NewReader(secret + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("python3 containerProxyBridgeScript failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	if pidStr := strings.TrimSpace(stdout.String()); pidStr != "" {
		if pid, err := strconv.Atoi(pidStr); err == nil && pid > 0 {
			t.Cleanup(func() {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			})
		}
	}
}

func TestContainerFenceProxyModeStatusAndHealth(t *testing.T) {
	if !ContainerFenceProxyAvailable {
		t.Fatal("ContainerFenceProxyAvailable = false, want true")
	}
	mode, err := ParseContainerFenceMode("proxy")
	if err != nil || mode != ContainerFenceProxy {
		t.Fatalf("ParseContainerFenceMode(\"proxy\") = %q, %v; want %q, nil", mode, err, ContainerFenceProxy)
	}

	root := shortTempDir(t)
	c := NewContainerSandboxes(ContainerConfig{
		Image:          "img",
		Workspace:      "/home/agent",
		Fence:          ContainerFenceProxy,
		ProxySocketDir: filepath.Join(root, "net"),
		ProxyServicePorts: func() []int {
			return []int{9728, 9729, 9731}
		},
	})
	if !c.IsolatesNetwork() {
		t.Error("ContainerSandboxes.IsolatesNetwork() = false under ContainerFenceProxy, want true")
	}
	if why := c.OpenNetworkUnfenced(t.Context()); why != "" {
		t.Errorf("OpenNetworkUnfenced() = %q under healthy ContainerFenceProxy, want empty", why)
	}
	st := ContainerFenceStatusFor(t.Context(), c)
	if st == nil {
		t.Fatal("ContainerFenceStatusFor = nil, want status")
	}
	if st.Backend != "container" || st.Mode != "proxy" || !st.Active || st.Mechanism != "proxy" || st.Reason != "" || st.Remediation != nil {
		t.Errorf("FenceStatus(proxy) = %+v, want active proxy status with no remediation", st)
	}

	// Verify parent socket root was created with mode 0700.
	fi, err := os.Stat(filepath.Join(root, "net"))
	if err != nil {
		t.Fatalf("stat socket root: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Errorf("socket root perm = %#o, want 0700", perm)
	}

	// ReservedGuestPorts includes bridged daemon services and egress proxy port.
	wantReserved := []int{defaultContainerEgressPort, 9728, 9729, 9731}
	if got := c.ReservedGuestPorts(); !slices.Equal(got, wantReserved) {
		t.Errorf("ReservedGuestPorts() = %v, want %v", got, wantReserved)
	}

	// Unhealthy proxy socket root (file instead of directory) fails closed.
	badFile := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(badFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := NewContainerSandboxes(ContainerConfig{
		Image:          "img",
		Workspace:      "/home/agent",
		Fence:          ContainerFenceProxy,
		ProxySocketDir: badFile,
	})
	if why := bad.OpenNetworkUnfenced(t.Context()); why == "" {
		t.Error("OpenNetworkUnfenced() = \"\" on unhealthy proxy socket root, want non-empty reason")
	}
	badSt := bad.FenceStatus(t.Context())
	if badSt.Active || badSt.Mode != "proxy" || badSt.Mechanism != "none" || badSt.Reason == "" || badSt.Remediation == nil || !badSt.Remediation.ProxyModeAvailable {
		t.Errorf("unhealthy FenceStatus(proxy) = %+v, want inactive status with ProxyModeAvailable=true", badSt)
	}
}

func TestContainerFenceProxyLaunchArgsPermissionsAndCleanup(t *testing.T) {
	// Ensure host nft is NEVER invoked in proxy mode.
	nftCalls := withHostFirewall(t,
		func(ctx context.Context, stdin string, args ...string) ([]byte, error) {
			t.Errorf("host nft should not be called under ContainerFenceProxy: %v", args)
			return nil, errors.New("nft unavailable")
		},
		fixedNetworks("172.20.0.2|16|172.20.0.1|||\n"))

	docker, callLog := fenceDocker(t)
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	rootRunner := &recordingRootRunner{}
	egressPort := freeLoopbackPort(t)

	c := NewContainerSandboxes(ContainerConfig{
		Docker:          docker,
		Image:           "img",
		Workspace:       "/home/agent",
		Fence:           ContainerFenceProxy,
		DataDir:         dataDir,
		ProxyEgressPort: egressPort,
		ProxyServicePorts: func() []int {
			return []int{9728, 9729, 9730, 9731}
		},
	})
	c.rootRunnerFn = func(string) sandboxRunner { return rootRunner }

	sb, err := c.Acquire(t.Context(), "task-17", Shape{NetworkAccess: model.NetworkOpen})
	if err != nil {
		t.Fatalf("Acquire(NetworkOpen) under proxy fence: %v", err)
	}
	if len(*nftCalls) != 0 {
		t.Errorf("host nft was called %d times under ContainerFenceProxy", len(*nftCalls))
	}

	// Inspect proxy session directory and socket permissions.
	c.proxyMu.Lock()
	sess := c.proxies[ContainerNamePrefix+"task-17"]
	c.proxyMu.Unlock()
	if sess == nil {
		t.Fatal("proxy session not registered for live sandbox")
	}
	sockDir := sess.dir

	rootInfo, err := os.Stat(filepath.Join(dataDir, "sandbox-net"))
	if err != nil {
		t.Fatalf("stat sandbox-net: %v", err)
	}
	if got := rootInfo.Mode().Perm(); got != 0o700 {
		t.Errorf("sandbox-net perm = %#o, want 0700", got)
	}
	dirInfo, err := os.Stat(sockDir)
	if err != nil {
		t.Fatalf("stat sandbox dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o755 {
		t.Errorf("sandbox dir perm = %#o, want 0755", got)
	}
	for _, sockName := range []string{servicesSocketName, egressSocketName} {
		si, err := os.Stat(filepath.Join(sockDir, sockName))
		if err != nil {
			t.Fatalf("stat %s: %v", sockName, err)
		}
		if got := si.Mode().Perm(); got != 0o666 {
			t.Errorf("%s perm = %#o, want 0666", sockName, got)
		}
	}

	// Verify docker run flags: --network none, --cap-drop ALL, no-new-privileges,
	// bind mount :/run/grain-net, standard HTTP/HTTPS/NO_PROXY env vars, and NO
	// CLOUDSDK_PROXY_* variables (which would make gcloud bypass NO_PROXY).
	dockerCalls, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatal(err)
	}
	callsText := string(dockerCalls)
	if strings.Contains(callsText, "network inspect") || strings.Contains(callsText, "network create") {
		t.Errorf("proxy mode should not create/inspect Docker bridge networks:\n%s", callsText)
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", egressPort)
	for _, want := range []string{
		"--network none",
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"-v " + sockDir + ":" + containerNetMountPath,
		"-e HTTP_PROXY=" + proxyURL,
		"-e HTTPS_PROXY=" + proxyURL,
		"-e http_proxy=" + proxyURL,
		"-e https_proxy=" + proxyURL,
		"-e NO_PROXY=127.0.0.1,localhost",
		"-e no_proxy=127.0.0.1,localhost",
	} {
		if !strings.Contains(callsText, want) {
			t.Errorf("docker run args missing %q:\n%s", want, callsText)
		}
	}
	if strings.Contains(callsText, "CLOUDSDK_PROXY_") {
		t.Errorf("docker run args must not export CLOUDSDK_PROXY_*:\n%s", callsText)
	}

	// Verify RunAsRootInSandbox started the container bridge with the 32-byte
	// hex secret on stdin (and NEVER in argv).
	rootCalls := rootRunner.snapshot()
	if len(rootCalls) != 1 {
		t.Fatalf("RunAsRootInSandbox called %d times, want 1", len(rootCalls))
	}
	rc := rootCalls[0]
	if len(rc.argv) < 5 || rc.argv[0] != "python3" || rc.argv[1] != "-c" || rc.argv[3] != containerNetMountPath || rc.argv[4] != strconv.Itoa(egressPort) {
		t.Errorf("unexpected bridge argv prefix: %v", rc.argv[:min(len(rc.argv), 6)])
	}
	if strings.TrimSpace(rc.stdin) != sess.secret || len(sess.secret) != 64 {
		t.Errorf("bridge secret on stdin mismatch (len=%d, want 64)", len(strings.TrimSpace(rc.stdin)))
	}
	for _, arg := range rc.argv {
		if strings.Contains(arg, sess.secret) {
			t.Fatal("bridge secret leaked into command argv")
		}
	}

	// PortForwardRelayHost returns 127.0.0.1 under proxy mode.
	csb := sb.(*containerSandbox)
	if got := csb.PortForwardRelayHost(); got != "127.0.0.1" {
		t.Errorf("PortForwardRelayHost() = %q, want 127.0.0.1", got)
	}

	// Release removes the per-sandbox socket directory unconditionally.
	if err := sb.Release(t.Context()); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := os.Stat(sockDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sandbox socket dir %s still exists after Release: %v", sockDir, err)
	}

	// If bridge startup fails, Acquire removes container and cleans up socket dir.
	rootRunner.mu.Lock()
	rootRunner.handler = func(context.Context, []string, string) (string, string, int) {
		return "", "cannot bind 127.0.0.1", 1
	}
	rootRunner.mu.Unlock()
	if _, err := c.Acquire(t.Context(), "task-fail", Shape{NetworkAccess: model.NetworkOpen}); err == nil {
		t.Fatal("Acquire succeeded despite bridge startup failure")
	}
	failDir, _ := proxySandboxDir(filepath.Join(dataDir, "sandbox-net"), ContainerNamePrefix+"task-fail")
	if _, err := os.Stat(failDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed Acquire left socket dir %s behind: %v", failDir, err)
	}
}

func TestContainerFenceProxyTokenAuthRejectedOnBothSockets(t *testing.T) {
	root := shortTempDir(t)
	c := NewContainerSandboxes(ContainerConfig{
		Image:          "img",
		Workspace:      "/home/agent",
		Fence:          ContainerFenceProxy,
		ProxySocketDir: filepath.Join(root, "net"),
		ProxyServicePorts: func() []int {
			return []int{9728}
		},
	})
	sess, err := c.startProxySession("grain-sandbox-auth", true)
	if err != nil {
		t.Fatalf("startProxySession: %v", err)
	}
	defer c.stopProxySession("grain-sandbox-auth")

	sendHandshake := func(sockName, line string) string {
		t.Helper()
		conn, err := net.DialTimeout("unix", filepath.Join(sess.dir, sockName), 3*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", sockName, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(conn, line); err != nil {
			t.Fatalf("write %s: %v", sockName, err)
		}
		resp, _ := bufio.NewReader(conn).ReadString('\n')
		return strings.TrimSpace(resp)
	}

	wrongSecret := strings.Repeat("a", 64)
	if wrongSecret == sess.secret {
		wrongSecret = strings.Repeat("b", 64)
	}

	// Wrong and missing tokens on egress.sock are rejected.
	for name, line := range map[string]string{
		"wrong token":   bridgeProtoPrefix + " " + wrongSecret + "\n",
		"missing token": bridgeProtoPrefix + "\n",
		"raw http":      "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
	} {
		if got := sendHandshake(egressSocketName, line); !strings.HasPrefix(got, "ERR") {
			t.Errorf("egress.sock %s: got %q, want ERR ...", name, got)
		}
	}

	// Wrong token, missing token, and disallowed port on services.sock are rejected.
	for name, line := range map[string]string{
		"wrong token":     bridgeProtoPrefix + " " + wrongSecret + " 9728\n",
		"missing token":   bridgeProtoPrefix + " 9728\n",
		"disallowed port": bridgeProtoPrefix + " " + sess.secret + " 4242\n",
	} {
		if got := sendHandshake(servicesSocketName, line); !strings.HasPrefix(got, "ERR") {
			t.Errorf("services.sock %s: got %q, want ERR ...", name, got)
		}
	}
}

func TestContainerFenceProxyEgressAllowsPublicAndBlocksOpenFenceAndDNSRebinding(t *testing.T) {
	root := shortTempDir(t)

	// Start mock "public" HTTP and HTTPS servers on local ephemeral ports;
	// ProxyDialValidated redirects validated public IP 203.0.113.10 to them.
	mockHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "public-http:%s", r.URL.Path)
	}))
	defer mockHTTP.Close()
	_, mockHTTPPort, _ := net.SplitHostPort(mockHTTP.Listener.Addr().String())

	mockTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "public-https:%s", r.URL.Path)
	}))
	defer mockTLS.Close()
	_, mockTLSPort, _ := net.SplitHostPort(mockTLS.Listener.Addr().String())

	publicIP := netip.MustParseAddr("203.0.113.10")
	var rebindCalls atomic.Int32
	var dialAttempted atomic.Int32

	c := NewContainerSandboxes(ContainerConfig{
		Image:          "img",
		Workspace:      "/home/agent",
		Fence:          ContainerFenceProxy,
		ProxySocketDir: filepath.Join(root, "net"),
		ProxyBlockedPrefixes: func() ([]netip.Prefix, error) {
			out := append([]netip.Prefix(nil), openFenceAlways...)
			out = append(out, openFenceProxyExtra...)
			out = append(out,
				netip.MustParsePrefix("192.168.1.0/24"),
				netip.MustParsePrefix("10.42.0.0/16"),
			)
			return out, nil
		},
		ProxyLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "public.example":
				return []netip.Addr{publicIP}, nil
			case "rebind.example":
				// Lookup 1 returns public IP; lookup 2 rebinds to cloud metadata!
				if rebindCalls.Add(1) == 1 {
					return []netip.Addr{publicIP}, nil
				}
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			case "dual-poison.example":
				// Any blocked IP in a multi-record DNS answer blocks the request.
				return []netip.Addr{publicIP, netip.MustParseAddr("169.254.169.254")}, nil
			case "lan.example":
				return []netip.Addr{netip.MustParseAddr("192.168.1.50")}, nil
			case "corp.example":
				return []netip.Addr{netip.MustParseAddr("10.42.9.8")}, nil
			case "imds6.example":
				return []netip.Addr{netip.MustParseAddr("fd20:ce::254")}, nil
			default:
				return nil, fmt.Errorf("unknown test host %q", host)
			}
		},
		ProxyDialValidated: func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
			dialAttempted.Add(1)
			if ip != publicIP {
				return nil, fmt.Errorf("unexpected non-public IP reached dialer: %s", ip)
			}
			var d net.Dialer
			switch port {
			case mockHTTPPort:
				return d.DialContext(ctx, network, mockHTTP.Listener.Addr().String())
			case mockTLSPort:
				return d.DialContext(ctx, network, mockTLS.Listener.Addr().String())
			default:
				return nil, fmt.Errorf("unexpected mock port %s", port)
			}
		},
	})

	egressPort := freeLoopbackPort(t)
	c.cfg.ProxyEgressPort = egressPort
	sess, err := c.startProxySession("grain-sandbox-egress", true)
	if err != nil {
		t.Fatalf("startProxySession: %v", err)
	}
	defer c.stopProxySession("grain-sandbox-egress")

	// Start the real Python3 container loopback bridge!
	startRealPythonBridge(t, sess.dir, sess.secret, egressPort, nil)

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", egressPort))
	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 1. Plain HTTP forward proxy to public mock listener succeeds.
	resp, err := httpClient.Get(fmt.Sprintf("http://public.example:%s/hello", mockHTTPPort))
	if err != nil {
		t.Fatalf("HTTP through egress proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "public-http:/hello" {
		t.Fatalf("HTTP through egress proxy = %d %q, want 200 public-http:/hello", resp.StatusCode, body)
	}

	// 2. HTTPS CONNECT tunnel to public mock listener succeeds.
	resp, err = httpClient.Get(fmt.Sprintf("https://public.example:%s/secure", mockTLSPort))
	if err != nil {
		t.Fatalf("HTTPS CONNECT through egress proxy failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "public-https:/secure" {
		t.Fatalf("HTTPS CONNECT through egress proxy = %d %q, want 200 public-https:/secure", resp.StatusCode, body)
	}

	// 3. Raw CONNECT status check helper for every openFence blocked target.
	connectStatus := func(target string) int {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", egressPort), 5*time.Second)
		if err != nil {
			t.Fatalf("dial bridge egress port: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatalf("write CONNECT %s: %v", target, err)
		}
		r, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read CONNECT %s response: %v", target, err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}

	beforeBlocked := dialAttempted.Load()
	blockedTargets := []string{
		"127.0.0.1:4242",
		"0.0.0.0:80",
		"169.254.169.254:80",
		"[::1]:443",
		"[::]:443",
		"[::ffff:169.254.169.254]:80",
		"[fc00::1]:443",
		"[fe80::1]:443",
		"lan.example:443",
		"corp.example:443",
		"imds6.example:80",
		"dual-poison.example:" + mockTLSPort,
	}
	for _, target := range blockedTargets {
		if code := connectStatus(target); code != http.StatusForbidden {
			t.Errorf("CONNECT %s = %d, want 403 Forbidden", target, code)
		}
	}
	if got := dialAttempted.Load(); got != beforeBlocked {
		t.Errorf("blocked targets triggered %d upstream dials, want 0", got-beforeBlocked)
	}

	// Also verify plain HTTP GET to 169.254.169.254 and 127.0.0.1 returns 403.
	for _, blockedURL := range []string{
		"http://169.254.169.254/computeMetadata/v1/",
		"http://127.0.0.1:4242/api/settings",
		"http://lan.example/admin",
	} {
		r, err := httpClient.Get(blockedURL)
		if err != nil {
			t.Fatalf("GET %s via proxy returned transport error %v, want 403 response", blockedURL, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s via proxy = %d, want 403 Forbidden", blockedURL, r.StatusCode)
		}
	}

	// 4. DNS-rebinding test: lookup #1 for rebind.example returns public IP (200),
	// lookup #2 returns 169.254.169.254 (403 Forbidden, zero dial attempts!).
	// Use a fresh non-keepalive client so each call dials anew.
	freshClient := func() *http.Client {
		return &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
				DisableKeepAlives: true,
			},
		}
	}
	resp1, err := freshClient().Get(fmt.Sprintf("https://rebind.example:%s/first", mockTLSPort))
	if err != nil {
		t.Fatalf("DNS rebinding lookup 1 (public IP) failed: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("DNS rebinding lookup 1 status = %d, want 200", resp1.StatusCode)
	}

	dialsBeforeRebind := dialAttempted.Load()
	if code := connectStatus("rebind.example:" + mockTLSPort); code != http.StatusForbidden {
		t.Fatalf("DNS rebinding lookup 2 (169.254.169.254) CONNECT = %d, want 403 Forbidden", code)
	}
	if dialAttempted.Load() != dialsBeforeRebind {
		t.Fatal("DNS rebinding lookup 2 reached upstream dialer")
	}

	// 5. Verify the production defaultDialValidated's net.Dialer.Control itself
	// blocks 127.0.0.1 even if called directly.
	realDialer := newEgressDialer(egressPolicyConfig{SandboxName: "control-test"})
	if conn, err := realDialer.defaultDialValidated(t.Context(), "tcp", netip.MustParseAddr("127.0.0.1"), mockHTTPPort); err == nil {
		_ = conn.Close()
		t.Fatal("defaultDialValidated allowed socket connect to 127.0.0.1")
	} else {
		var blocked *egressBlockedError
		if !errors.As(err, &blocked) {
			t.Errorf("defaultDialValidated(127.0.0.1) error = %v, want *egressBlockedError", err)
		}
	}
}

func TestContainerFenceProxyBridgesAllDaemonServicesAndPortForward(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("portforward ownership check requires Linux /proc")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}

	// Start mock host daemon services:
	// 1. Git proxy
	// 2. Package cache
	// 3. Actions cache
	// 4. Model / sandbox proxy
	// 5. Capability portforward relay (carrying 127.0.0.1:4252 GCP token broker & 127.0.0.1:4255 env data plane)
	startHTTPService := func(label string) (port int, closeFn func()) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "service:%s:%s", label, r.URL.Path)
		}))
		_, pStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
		p, _ := strconv.Atoi(pStr)
		return p, srv.Close
	}

	gitPort, closeGit := startHTTPService("git-proxy")
	defer closeGit()
	pkgPort, closePkg := startHTTPService("package-cache")
	defer closePkg()
	actionsPort, closeActions := startHTTPService("actions-cache")
	defer closeActions()
	modelPort, closeModel := startHTTPService("model-proxy")
	defer closeModel()

	// Real portforward.Relay forwarding two capability data planes:
	// simulated GCP token broker (4252) and environment data plane (4255).
	gcpTokenHostPort, closeGCP := startHTTPService("gcp-token-4252")
	defer closeGCP()
	envDataHostPort, closeEnv := startHTTPService("env-data-4255")
	defer closeEnv()

	relay := portforward.NewRelay()
	relaySrv := httptest.NewServer(relay)
	defer relaySrv.Close()
	_, relayHostPortStr, _ := net.SplitHostPort(relaySrv.Listener.Addr().String())
	relayHostPort, _ := strconv.Atoi(relayHostPortStr)

	gcpFwd, err := relay.OpenOwn(t.Context(), gcpTokenHostPort)
	if err != nil {
		t.Fatalf("relay.OpenOwn(gcp): %v", err)
	}
	defer gcpFwd.Close()
	envFwd, err := relay.OpenOwn(t.Context(), envDataHostPort)
	if err != nil {
		t.Fatalf("relay.OpenOwn(env): %v", err)
	}
	defer envFwd.Close()

	// Allocate distinct simulated container-loopback ports for each daemon service
	// (since host & test share loopback in a unit test, ProxyServiceDial maps
	// each container port to its real host service port).
	containerGit := freeLoopbackPort(t)
	containerPkg := freeLoopbackPort(t)
	containerActions := freeLoopbackPort(t)
	containerModel := freeLoopbackPort(t)
	containerRelay := freeLoopbackPort(t)
	egressPort := freeLoopbackPort(t)

	portMap := map[int]int{
		containerGit:     gitPort,
		containerPkg:     pkgPort,
		containerActions: actionsPort,
		containerModel:   modelPort,
		containerRelay:   relayHostPort,
	}

	root := shortTempDir(t)
	c := NewContainerSandboxes(ContainerConfig{
		Image:           "img",
		Workspace:       "/home/agent",
		Fence:           ContainerFenceProxy,
		ProxySocketDir:  filepath.Join(root, "net"),
		ProxyEgressPort: egressPort,
		ProxyServicePorts: func() []int {
			return []int{containerGit, containerPkg, containerActions, containerModel, containerRelay}
		},
		ProxyServiceDial: func(ctx context.Context, port int) (net.Conn, error) {
			realPort, ok := portMap[port]
			if !ok {
				return nil, fmt.Errorf("unknown test service port %d", port)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(realPort)))
		},
	})
	sess, err := c.startProxySession("grain-sandbox-services", true)
	if err != nil {
		t.Fatalf("startProxySession: %v", err)
	}
	defer c.stopProxySession("grain-sandbox-services")

	startRealPythonBridge(t, sess.dir, sess.secret, egressPort, c.proxyServicePorts())

	// Use an HTTP client configured with the EXACT ContainerProxyEnv settings
	// (HTTP_PROXY pointing at the egress proxy, NO_PROXY=127.0.0.1,localhost) to
	// prove loopback daemon services and capability forwards stay direct and are
	// NOT sent to the egress proxy (which blocks 127.0.0.1).
	t.Setenv("HTTP_PROXY", fmt.Sprintf("http://127.0.0.1:%d", egressPort))
	t.Setenv("HTTPS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", egressPort))
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	envClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
	}

	for name, tc := range map[string]struct {
		port int
		want string
	}{
		"git proxy":     {containerGit, "service:git-proxy:/repo.git"},
		"package cache": {containerPkg, "service:package-cache:/repo.git"},
		"Actions cache": {containerActions, "service:actions-cache:/repo.git"},
		"model proxy":   {containerModel, "service:model-proxy:/repo.git"},
	} {
		resp, err := envClient.Get(fmt.Sprintf("http://127.0.0.1:%d/repo.git", tc.port))
		if err != nil {
			t.Fatalf("%s via services.sock bridge failed: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Errorf("%s = %d %q, want 200 %q", name, resp.StatusCode, body, tc.want)
		}
	}

	// Now start real portforward.GuestForwarder instances dialing the bridged
	// containerRelay (127.0.0.1:<containerRelay>) to expose both capability ports.
	fwdDir := t.TempDir()
	fwdScript := filepath.Join(fwdDir, "forwarder.py")
	if err := os.WriteFile(fwdScript, []byte(portforward.GuestForwarder), 0o600); err != nil {
		t.Fatal(err)
	}
	startGuestFwd := func(token string) int {
		t.Helper()
		sPort := freeLoopbackPort(t)
		tokFile := filepath.Join(fwdDir, fmt.Sprintf("%d.token", sPort))
		if err := os.WriteFile(tokFile, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("python3", fwdScript, strconv.Itoa(sPort), "127.0.0.1", strconv.Itoa(containerRelay), tokFile).CombinedOutput()
		if err != nil {
			t.Fatalf("GuestForwarder on %d failed: %v: %s", sPort, err, out)
		}
		t.Cleanup(func() {
			if pid, err := portforward.ListenerOwner(sPort); err == nil && pid != os.Getpid() {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		})
		return sPort
	}

	sandboxGCPPort := startGuestFwd(gcpFwd.Token())
	sandboxEnvPort := startGuestFwd(envFwd.Token())

	for name, tc := range map[string]struct {
		port int
		path string
		want string
	}{
		"gcp token broker (4252)":     {sandboxGCPPort, "/runs/a1/token", "service:gcp-token-4252:/runs/a1/token"},
		"environment data plane 4255": {sandboxEnvPort, "/env/info", "service:env-data-4255:/env/info"},
	} {
		resp, err := envClient.Get(fmt.Sprintf("http://127.0.0.1:%d%s", tc.port, tc.path))
		if err != nil {
			t.Fatalf("%s through bridged portforward relay failed: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Errorf("%s = %d %q, want 200 %q", name, resp.StatusCode, body, tc.want)
		}
	}
}

func TestContainerFenceProxyNetworkNoneOmitsEgressAndKeepsServices(t *testing.T) {
	docker, callLog := fenceDocker(t)
	root := shortTempDir(t)
	rootRunner := &recordingRootRunner{}

	gitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "git-ok")
	}))
	defer gitSrv.Close()
	_, gitHostPortStr, _ := net.SplitHostPort(gitSrv.Listener.Addr().String())
	gitHostPort, _ := strconv.Atoi(gitHostPortStr)
	containerGitPort := freeLoopbackPort(t)

	c := NewContainerSandboxes(ContainerConfig{
		Docker:         docker,
		Image:          "img",
		Workspace:      "/home/agent",
		Fence:          ContainerFenceProxy,
		ProxySocketDir: filepath.Join(root, "net"),
		ProxyServicePorts: func() []int {
			return []int{containerGitPort}
		},
		ProxyServiceDial: func(ctx context.Context, port int) (net.Conn, error) {
			if port != containerGitPort {
				return nil, fmt.Errorf("unexpected port %d", port)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(gitHostPort)))
		},
	})
	c.rootRunnerFn = func(string) sandboxRunner { return rootRunner }

	// Under ContainerFenceProxy, model.NetworkNone MUST be accepted (lifted refusal!).
	sb, err := c.Acquire(t.Context(), "none-1", Shape{NetworkAccess: model.NetworkNone})
	if err != nil {
		t.Fatalf("Acquire(NetworkNone) under ContainerFenceProxy failed: %v", err)
	}
	defer sb.Release(t.Context())

	c.proxyMu.Lock()
	sess := c.proxies[ContainerNamePrefix+"none-1"]
	c.proxyMu.Unlock()
	if sess == nil {
		t.Fatal("missing proxy session for NetworkNone sandbox")
	}

	// services.sock exists; egress.sock MUST NOT exist!
	if _, err := os.Stat(filepath.Join(sess.dir, servicesSocketName)); err != nil {
		t.Errorf("services.sock missing for NetworkNone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sess.dir, egressSocketName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("egress.sock must be omitted for NetworkNone, stat err = %v", err)
	}

	// docker run args MUST NOT export HTTP_PROXY / HTTPS_PROXY / CLOUDSDK_PROXY_*.
	dockerCalls, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "CLOUDSDK_PROXY_"} {
		if strings.Contains(string(dockerCalls), unwanted) {
			t.Errorf("NetworkNone container unexpectedly received %s:\n%s", unwanted, dockerCalls)
		}
	}

	// Bridge was invoked with egress_port == 0.
	rc := rootRunner.snapshot()
	if len(rc) != 1 || rc[0].argv[4] != "0" {
		t.Fatalf("NetworkNone bridge invocation = %+v, want egress_port=0", rc)
	}

	// Start real python3 bridge with egress_port=0 and verify git proxy works.
	startRealPythonBridge(t, sess.dir, sess.secret, 0, []int{containerGitPort})
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/org/repo.git", containerGitPort))
	if err != nil {
		t.Fatalf("git proxy via NetworkNone services.sock failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "git-ok" {
		t.Errorf("git proxy body = %q, want git-ok", body)
	}

	// Meanwhile bridge-mode ContainerSandboxes still refuses NetworkNone.
	bridgeBackend := NewContainerSandboxes(ContainerConfig{
		Docker:    docker,
		Image:     "img",
		Workspace: "/home/agent",
		Fence:     ContainerFenceAuto,
	})
	if _, err := bridgeBackend.Acquire(t.Context(), "none-2", Shape{NetworkAccess: model.NetworkNone}); err == nil {
		t.Error("bridge-mode Acquire(NetworkNone) succeeded, want refusal")
	}
}

func TestContainerFenceProxyAdmitsExternalCapabilityPass(t *testing.T) {
	// Even when host nft cannot run at all, ContainerFenceProxy admits external
	// capability grants through mintCapabilityPass because OpenNetworkUnfenced == "".
	withHostFirewall(t,
		func(ctx context.Context, stdin string, args ...string) ([]byte, error) {
			return nil, errors.New("nft binary not found")
		},
		fixedNetworks("172.20.0.2|16|172.20.0.1|||\n"))

	caller := &mintCaller{}
	deps, store, ctx, now := passHarness(t, caller)
	root := shortTempDir(t)
	deps.Sandboxes = NewContainerSandboxes(ContainerConfig{
		Image:          "img",
		Workspace:      "/home/agent",
		Fence:          ContainerFenceProxy,
		ProxySocketDir: filepath.Join(root, "net"),
	})

	task, err := store.GetTask(ctx, "7")
	if err != nil {
		t.Fatal(err)
	}
	cand := dispatch.Candidate{TaskID: "7", RunID: dispatch.RunID("7", 1), Attempt: 1}
	pass, err := mintCapabilityPass(ctx, deps, *task, cand, *now, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("mintCapabilityPass under ContainerFenceProxy failed: %v", err)
	}
	if pass == nil || len(pass.Grants) == 0 {
		t.Fatalf("mintCapabilityPass = %+v, want minted external capability pass", pass)
	}
	if calls := caller.called(); len(calls) != 1 || !strings.HasPrefix(calls[0], "mint_gcp-key ") {
		t.Errorf("capability server calls = %v, want mint_gcp-key", calls)
	}
}

func TestContainerProxyEnv(t *testing.T) {
	for _, tc := range []struct {
		name     string
		port     int
		wantPort int
	}{
		{name: "explicit port", port: 4128, wantPort: 4128},
		{name: "default port", port: 0, wantPort: defaultContainerEgressPort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ContainerProxyEnv(tc.port)
			proxyURL := fmt.Sprintf("http://127.0.0.1:%d", tc.wantPort)
			want := []string{
				"HTTP_PROXY=" + proxyURL,
				"HTTPS_PROXY=" + proxyURL,
				"http_proxy=" + proxyURL,
				"https_proxy=" + proxyURL,
				"NO_PROXY=127.0.0.1,localhost",
				"no_proxy=127.0.0.1,localhost",
			}
			if !slices.Equal(got, want) {
				t.Fatalf("ContainerProxyEnv(%d) = %v, want %v", tc.port, got, want)
			}
			for _, entry := range got {
				if strings.HasPrefix(entry, "CLOUDSDK_PROXY_") {
					t.Errorf("ContainerProxyEnv(%d) unexpectedly exported %q", tc.port, entry)
				}
			}
		})
	}
}
