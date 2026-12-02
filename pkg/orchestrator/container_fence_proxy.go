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
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ai-on-gke/grain/pkg/ports"
)

const (
	// containerNetMountPath is where each proxy-fenced container's host socket
	// directory (<data-dir>/sandbox-net/<sandbox>) is bind-mounted.
	containerNetMountPath = "/run/grain-net"

	// egressSocketName is the Unix domain socket carrying HTTP/HTTPS CONNECT
	// egress traffic for model.NetworkOpen containers under ContainerFenceProxy.
	// Omitted for model.NetworkNone containers.
	egressSocketName = "egress.sock"

	// servicesSocketName is the Unix domain socket multiplexing Grain's host
	// daemon services (git proxy, package cache, Actions cache, capability
	// portforward relay, CI API, model proxies) into --network none containers.
	servicesSocketName = "services.sock"

	// bridgeProtoPrefix introduces the single-line authentication preamble sent
	// by the in-container loopback bridge on each Unix socket connection.
	bridgeProtoPrefix = "GRAIN-BRIDGE-V1"

	// defaultContainerEgressPort is the default loopback port inside a
	// proxy-fenced container where HTTP_PROXY / HTTPS_PROXY are served.
	defaultContainerEgressPort = ports.ContainerEgressProxy

	// maxUnixSocketPathLen leaves margin under Linux's 108-byte sockaddr_un limit.
	maxUnixSocketPathLen = 100

	// bridgeAuthTimeout bounds how long a newly connected Unix socket client
	// has to send its authentication line before the host closes it.
	bridgeAuthTimeout = 5 * time.Second

	// maxBridgePreambleBytes caps the authentication line length to prevent
	// memory abuse from an unauthenticated client.
	maxBridgePreambleBytes = 256
)

// openFenceProxyExtra supplements openFenceAlways with the IPv6 unspecified
// address (::/128), which Linux routes to loopback when dialed directly.
var openFenceProxyExtra = []netip.Prefix{
	netip.MustParsePrefix("::/128"),
}

// containerProxyBridgeScript is the lightweight Python 3 loopback-to-Unix-socket
// bridge run inside each proxy-fenced container via RunAsRootInSandbox
// (`docker exec -u 0`) before any unprivileged agent or CI command runs.
//
// It uses only the standard library modules guaranteed by pkg/sandboximage's
// contract (os, socket, sys, threading), reads the per-sandbox 32-byte hex
// secret from stdin (never placed on disk or in argv), binds every container
// loopback listener BEFORE forking/detaching so exit code 0 guarantees all
// listeners are ready, and prints the background daemon PID before exiting.
//
// Invocation:
//
//	python3 -c <script> <socket_dir> <egress_port_or_0> [service_port ...]
//	stdin: <64-hex-secret>\n
const containerProxyBridgeScript = `import os, socket, sys, threading

secret = sys.stdin.readline().strip()
if not secret:
    sys.stderr.write("grain-net bridge: missing bridge secret on stdin\n")
    sys.exit(1)

if len(sys.argv) < 3:
    sys.stderr.write("grain-net bridge: expected <socket_dir> <egress_port> [service_ports...]\n")
    sys.exit(1)

sock_dir = sys.argv[1]
egress_port = int(sys.argv[2])
svc_ports = []
seen = set()
for arg in sys.argv[3:]:
    p = int(arg)
    if p > 0 and p != egress_port and p not in seen:
        seen.add(p)
        svc_ports.append(p)

egress_sock = os.path.join(sock_dir, "` + egressSocketName + `")
services_sock = os.path.join(sock_dir, "` + servicesSocketName + `")

if egress_port > 0 and not os.path.exists(egress_sock):
    sys.stderr.write("grain-net bridge: missing egress socket %s\n" % egress_sock)
    sys.exit(1)
if svc_ports and not os.path.exists(services_sock):
    sys.stderr.write("grain-net bridge: missing services socket %s\n" % services_sock)
    sys.exit(1)

listeners = []
def bind_loopback(port, sock_path, preamble):
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        ls.bind(("127.0.0.1", port))
        ls.listen(128)
    except OSError as e:
        sys.stderr.write("grain-net bridge: cannot listen on 127.0.0.1:%d: %s\n" % (port, e))
        for prev, _, _ in listeners:
            try:
                prev.close()
            except OSError:
                pass
        sys.exit(1)
    listeners.append((ls, sock_path, preamble))

if egress_port > 0:
    bind_loopback(egress_port, egress_sock, ("` + bridgeProtoPrefix + ` " + secret + "\n").encode("ascii"))

for p in svc_ports:
    bind_loopback(p, services_sock, ("` + bridgeProtoPrefix + ` " + secret + " " + str(p) + "\n").encode("ascii"))

if not listeners:
    sys.exit(0)

pid = os.fork()
if pid:
    sys.stdout.write("%d\n" % pid)
    sys.stdout.flush()
    os._exit(0)

os.setsid()
null = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(null, fd)
if null > 2:
    os.close(null)

def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def serve(c, sock_path, preamble):
    u = None
    try:
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        u.settimeout(30)
        u.connect(sock_path)
        u.sendall(preamble)
        resp = b""
        while not resp.endswith(b"\n"):
            ch = u.recv(1)
            if not ch or len(resp) > 128:
                raise OSError("bridge handshake failed")
            resp += ch
        if resp != b"OK\n":
            raise OSError("bridge refused connection")
        u.settimeout(None)
    except OSError:
        try:
            c.close()
        except OSError:
            pass
        if u is not None:
            try:
                u.close()
            except OSError:
                pass
        return
    t = threading.Thread(target=pipe, args=(u, c), daemon=True)
    t.start()
    pipe(c, u)
    t.join()
    try:
        c.close()
    except OSError:
        pass
    try:
        u.close()
    except OSError:
        pass

def accept_loop(ls, sock_path, preamble):
    while True:
        try:
            c, _ = ls.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(c, sock_path, preamble), daemon=True).start()

threads = []
for ls, sock_path, preamble in listeners:
    t = threading.Thread(target=accept_loop, args=(ls, sock_path, preamble), daemon=True)
    t.start()
    threads.append(t)

for t in threads:
    t.join()
`

// ContainerProxyEnv returns the environment variables exported into a
// model.NetworkOpen container under ContainerFenceProxy.
//
// NO_PROXY and no_proxy keep 127.0.0.1 and localhost direct so daemon services
// (git proxy, package cache, Actions cache, model proxy, capability portforward
// relay) and forwarded capability listeners (such as the GCP token broker on
// 127.0.0.1:4252 or other forwarded local listeners) never route
// through the egress proxy, which enforces openFence and blocks 127.0.0.1.
//
// Standard HTTP_PROXY/HTTPS_PROXY/NO_PROXY variables are used instead of
// CLOUDSDK_PROXY_* because setting CLOUDSDK_PROXY_TYPE causes gcloud to bypass
// NO_PROXY=127.0.0.1,localhost and send keyless gcp#gcp-key token-exchange
// requests (http://127.0.0.1:<port>/runs/.../token) to the egress proxy, which
// blocks 127.0.0.1 with 403. Without CLOUDSDK_PROXY_*, gcloud respects NO_PROXY
// for Grain's loopback capability token endpoints while still tunneling remote
// API requests over HTTP CONNECT with remote DNS resolution.
func ContainerProxyEnv(egressPort int) []string {
	if egressPort <= 0 {
		egressPort = defaultContainerEgressPort
	}
	proxyURL := "http://127.0.0.1:" + strconv.Itoa(egressPort)
	return []string{
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"NO_PROXY=127.0.0.1,localhost",
		"no_proxy=127.0.0.1,localhost",
	}
}

// egressBlockedError is returned when an egress destination resolves to an IP
// blocked by openFence.
type egressBlockedError struct {
	target string
	ip     netip.Addr
	prefix netip.Prefix
	reason string
}

func (e *egressBlockedError) Error() string {
	if e.reason != "" {
		return fmt.Sprintf("egress to %s blocked by openFence: %s", e.target, e.reason)
	}
	return fmt.Sprintf("egress to %s (resolved %s) blocked by openFence prefix %s", e.target, e.ip, e.prefix)
}

// egressPolicyConfig configures the host-side openFence egress proxy dialer.
// All fields are optional; nil functions use production defaults.
type egressPolicyConfig struct {
	SandboxName     string
	LookupIP        func(ctx context.Context, host string) ([]netip.Addr, error)
	BlockedPrefixes func() ([]netip.Prefix, error)
	DialValidated   func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error)
	AuditLog        func(format string, args ...any)
}

// egressDialer resolves hostnames on the host, checks EVERY resolved IP
// against the exact openFence drop set (openFenceAlways + ::/128 +
// interfacePrefixes()), and dials validated IP literals directly with a
// net.Dialer.Control backstop so DNS rebinding cannot bypass the check.
type egressDialer struct {
	sandboxName     string
	lookupIP        func(ctx context.Context, host string) ([]netip.Addr, error)
	blockedPrefixes func() ([]netip.Prefix, error)
	dialValidated   func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error)
	auditLog        func(format string, args ...any)
}

func newEgressDialer(cfg egressPolicyConfig) *egressDialer {
	d := &egressDialer{
		sandboxName:     cfg.SandboxName,
		lookupIP:        cfg.LookupIP,
		blockedPrefixes: cfg.BlockedPrefixes,
		dialValidated:   cfg.DialValidated,
		auditLog:        cfg.AuditLog,
	}
	if d.lookupIP == nil {
		d.lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if d.blockedPrefixes == nil {
		d.blockedPrefixes = openFenceDropPrefixes
	}
	if d.auditLog == nil {
		d.auditLog = log.Printf
	}
	if d.dialValidated == nil {
		d.dialValidated = d.defaultDialValidated
	}
	return d
}

// openFenceDropPrefixes returns the exact openFence drop set:
// openFenceAlways + ::/128 + every prefix the host has an interface address in.
func openFenceDropPrefixes() ([]netip.Prefix, error) {
	connected, err := hostConnectedPrefixes()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(openFenceAlways)+len(openFenceProxyExtra)+len(connected))
	out = append(out, openFenceAlways...)
	out = append(out, openFenceProxyExtra...)
	for _, p := range connected {
		if p.IsValid() {
			out = append(out, p.Masked())
		}
	}
	return out, nil
}

func (d *egressDialer) checkAddr(addr netip.Addr, prefixes []netip.Prefix) (netip.Prefix, bool) {
	a := addr.WithZone("")
	if !a.IsValid() {
		return netip.Prefix{}, true
	}
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		pm := p.Masked()
		if pm.Contains(a) {
			return pm, true
		}
		if a.Is4In6() && pm.Contains(a.Unmap()) {
			return pm, true
		}
	}
	return netip.Prefix{}, false
}

// controlCheck is installed as net.Dialer.Control so even at the moment the OS
// socket connects, the peer IP is verified against openFence.
func (d *egressDialer) controlCheck(_ string, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return &egressBlockedError{target: address, reason: "invalid socket destination address"}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return &egressBlockedError{target: address, reason: "non-IP socket destination address"}
	}
	prefixes, err := d.blockedPrefixes()
	if err != nil {
		return &egressBlockedError{target: address, reason: fmt.Sprintf("unable to read host interface prefixes: %v", err)}
	}
	if matched, blocked := d.checkAddr(addr, prefixes); blocked {
		d.auditLog("orchestrator: container egress proxy [%s]: BLOCKED socket connect to %s (matched %s)",
			d.sandboxName, address, matched)
		return &egressBlockedError{target: address, ip: addr, prefix: matched}
	}
	return nil
}

func (d *egressDialer) defaultDialValidated(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   d.controlCheck,
	}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

// DialContext resolves host once, checks every resolved IP against openFence,
// and dials only validated IP literals so DNS rebinding cannot bypass checks.
func (d *egressDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid destination %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid destination port %q", port)
	}
	prefixes, err := d.blockedPrefixes()
	if err != nil {
		d.auditLog("orchestrator: container egress proxy [%s]: BLOCKED %s (failed to determine openFence prefixes: %v)",
			d.sandboxName, addr, err)
		return nil, &egressBlockedError{target: addr, reason: fmt.Sprintf("unable to read host interface prefixes: %v", err)}
	}

	var ips []netip.Addr
	if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
		ips = []netip.Addr{literal}
	} else {
		resolved, lookupErr := d.lookupIP(ctx, host)
		if lookupErr != nil {
			return nil, fmt.Errorf("resolving %q: %w", host, lookupErr)
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("resolving %q: no IP addresses returned", host)
		}
		ips = resolved
	}

	// Verify EVERY resolved IP before dialing any of them: a dual-homed or
	// split-answer DNS record containing any blocked address is refused whole.
	for _, ip := range ips {
		if matched, blocked := d.checkAddr(ip, prefixes); blocked {
			d.auditLog("orchestrator: container egress proxy [%s]: BLOCKED %s (resolved %s matched %s)",
				d.sandboxName, addr, ip, matched)
			return nil, &egressBlockedError{target: addr, ip: ip, prefix: matched}
		}
	}

	var lastErr error
	for _, ip := range ips {
		conn, dialErr := d.dialValidated(ctx, network, ip.WithZone(""), port)
		if dialErr == nil {
			return conn, nil
		}
		var blocked *egressBlockedError
		if errors.As(dialErr, &blocked) {
			return nil, dialErr
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// containerEgressHandler serves HTTP forward proxy and HTTPS CONNECT requests
// received over a container's authenticated egress.sock.
type containerEgressHandler struct {
	dialer    *egressDialer
	transport *http.Transport
	trackConn func(net.Conn) func()
}

func newContainerEgressHandler(dialer *egressDialer, trackConn func(net.Conn) func()) *containerEgressHandler {
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		Proxy:                 nil, // Always enforce openFence directly; never recurse into host proxy env.
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &containerEgressHandler{
		dialer:    dialer,
		transport: tr,
		trackConn: trackConn,
	}
}

func (h *containerEgressHandler) Close() {
	h.transport.CloseIdleConnections()
}

func (h *containerEgressHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handleHTTP(w, r)
}

func (h *containerEgressHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		http.Error(w, "CONNECT target must be host:port", http.StatusBadRequest)
		return
	}
	upstream, err := h.dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		var blocked *egressBlockedError
		if errors.As(err, &blocked) {
			http.Error(w, "Forbidden: "+blocked.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	untrackUp := h.trackConn(upstream)
	defer func() {
		_ = upstream.Close()
		untrackUp()
	}()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy connection does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		return
	}
	untrackClient := h.trackConn(clientConn)
	defer func() {
		_ = clientConn.Close()
		untrackClient()
	}()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Preserve any bytes already buffered by net/http's bufio.Reader (such as a
	// pipelined TLS ClientHello).
	var clientReader io.Reader = clientConn
	if clientRW != nil && clientRW.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(io.LimitReader(clientRW.Reader, int64(clientRW.Reader.Buffered())), clientConn)
	}
	bidirectionalCopy(clientConn, clientReader, upstream)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func (h *containerEgressHandler) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() || r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(w, "proxy requires an absolute http or https URL", http.StatusBadRequest)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := h.transport.RoundTrip(outReq)
	if err != nil {
		var blocked *egressBlockedError
		if errors.As(err, &blocked) {
			http.Error(w, "Forbidden: "+blocked.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	dst := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	stripHopByHopHeaders(dst)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func bidirectionalCopy(a net.Conn, aReader io.Reader, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, aReader)
		closeWrite(b)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	wg.Wait()
}

// bufferedConn wraps a net.Conn whose initial handshake bytes were read via a
// bufio.Reader so no already-buffered payload bytes are lost.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// chanListener feeds individually authenticated Unix connections to http.Server.
type chanListener struct {
	addr      net.Addr
	ch        chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		ch:     make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.closed:
		_ = c.Close()
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
		for {
			select {
			case c := <-l.ch:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// containerProxySession owns the host-side per-sandbox Unix socket directory,
// random 32-byte bridge secret, services.sock multiplexer, and optional
// egress.sock HTTP/HTTPS CONNECT proxy for one container sandbox.
type containerProxySession struct {
	container     string
	dir           string
	secret        string
	egressEnabled bool
	egressPort    int

	allowedPorts func() []int
	dialService  func(ctx context.Context, port int) (net.Conn, error)
	auditLog     func(format string, args ...any)

	servicesLn    net.Listener
	egressLn      net.Listener
	egressChan    *chanListener
	egressHandler *containerEgressHandler
	egressServer  *http.Server

	mu         sync.Mutex
	closed     bool
	unhealthy  error
	conns      map[net.Conn]struct{}
	closeOnce  sync.Once
	acceptDone sync.WaitGroup
}

func generateBridgeSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generating bridge secret: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func ensureProxySocketRoot(root string) error {
	if strings.TrimSpace(root) == "" {
		return errors.New("proxy socket root directory is empty")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("creating proxy socket root %s: %w", root, err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return fmt.Errorf("setting mode 0700 on proxy socket root %s: %w", root, err)
	}
	fi, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stating proxy socket root %s: %w", root, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("proxy socket root %s is not a directory", root)
	}
	return nil
}

func proxySandboxDir(root, container string) (string, error) {
	safe := sanitizeSocketSegment(container)
	dir := filepath.Join(root, safe)
	if len(filepath.Join(dir, servicesSocketName)) > maxUnixSocketPathLen {
		sum := sha256.Sum256([]byte(container))
		dir = filepath.Join(root, "sb-"+hex.EncodeToString(sum[:8]))
	}
	if len(filepath.Join(dir, servicesSocketName)) > maxUnixSocketPathLen {
		return "", fmt.Errorf("proxy socket path under %s exceeds Unix socket limit (%d bytes)", root, maxUnixSocketPathLen)
	}
	return dir, nil
}

func sanitizeSocketSegment(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" {
		return "sandbox"
	}
	return s
}

func listenUnixSocket(path string) (net.Listener, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Mode 0666 allows container UIDs (e.g., uid 0 with --cap-drop=ALL or uid
	// 1000) to connect() despite host/container UID mismatch. Host isolation
	// is enforced by the 0700 parent directory (<data-dir>/sandbox-net) plus
	// per-sandbox 32-byte secret auth verified with subtle.ConstantTimeCompare.
	if err := os.Chmod(path, 0o666); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod 0666 %s: %w", path, err)
	}
	return ln, nil
}

func (s *containerProxySession) trackConn(c net.Conn) func() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return func() {}
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}
}

func (s *containerProxySession) healthErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("proxy session closed")
	}
	return s.unhealthy
}

func (s *containerProxySession) setUnhealthy(err error) {
	s.mu.Lock()
	if !s.closed && s.unhealthy == nil {
		s.unhealthy = err
	}
	s.mu.Unlock()
}

func (s *containerProxySession) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.conns = map[net.Conn]struct{}{}
		s.mu.Unlock()

		if s.servicesLn != nil {
			_ = s.servicesLn.Close()
		}
		if s.egressLn != nil {
			_ = s.egressLn.Close()
		}
		if s.egressChan != nil {
			_ = s.egressChan.Close()
		}
		if s.egressServer != nil {
			_ = s.egressServer.Close()
		}
		if s.egressHandler != nil {
			s.egressHandler.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		s.acceptDone.Wait()
		if s.dir != "" {
			_ = os.RemoveAll(s.dir)
		}
	})
}

func (s *containerProxySession) verifySecret(got string) bool {
	return len(got) == len(s.secret) && subtle.ConstantTimeCompare([]byte(got), []byte(s.secret)) == 1
}

func readBridgePreamble(conn net.Conn) (string, *bufio.Reader, error) {
	if err := conn.SetReadDeadline(time.Now().Add(bridgeAuthTimeout)); err != nil {
		return "", nil, err
	}
	br := bufio.NewReaderSize(conn, 4096)
	var line []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		if b == '\n' {
			break
		}
		if len(line) >= maxBridgePreambleBytes {
			return "", nil, errors.New("preamble exceeds maximum length")
		}
		line = append(line, b)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return strings.TrimSuffix(string(line), "\r"), br, nil
}

func (s *containerProxySession) serveServicesAccept() {
	defer s.acceptDone.Done()
	for {
		conn, err := s.servicesLn.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.setUnhealthy(fmt.Errorf("services.sock accept: %w", err))
			}
			return
		}
		go s.handleServiceConn(conn)
	}
}

func (s *containerProxySession) handleServiceConn(conn net.Conn) {
	untrack := s.trackConn(conn)
	defer func() {
		_ = conn.Close()
		untrack()
	}()

	line, br, err := readBridgePreamble(conn)
	if err != nil {
		_, _ = io.WriteString(conn, "ERR bad handshake\n")
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[0] != bridgeProtoPrefix || !s.verifySecret(parts[1]) {
		s.auditLog("orchestrator: container services bridge [%s]: REJECTED unauthenticated connection", s.container)
		_, _ = io.WriteString(conn, "ERR unauthorized\n")
		return
	}
	port, err := strconv.Atoi(parts[2])
	if err != nil || port < 1 || port > 65535 {
		_, _ = io.WriteString(conn, "ERR invalid port\n")
		return
	}
	if !s.portAllowed(port) {
		s.auditLog("orchestrator: container services bridge [%s]: BLOCKED disallowed service port %d", s.container, port)
		_, _ = io.WriteString(conn, "ERR forbidden\n")
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	upstream, err := s.dialService(dialCtx, port)
	cancel()
	if err != nil {
		_, _ = io.WriteString(conn, "ERR dial failed\n")
		return
	}
	untrackUp := s.trackConn(upstream)
	defer func() {
		_ = upstream.Close()
		untrackUp()
	}()

	if _, err := io.WriteString(conn, "OK\n"); err != nil {
		return
	}
	var clientReader io.Reader = conn
	if br.Buffered() > 0 {
		clientReader = io.MultiReader(io.LimitReader(br, int64(br.Buffered())), conn)
	}
	bidirectionalCopy(conn, clientReader, upstream)
}

func (s *containerProxySession) portAllowed(port int) bool {
	if s.allowedPorts == nil {
		return false
	}
	for _, p := range s.allowedPorts() {
		if p == port {
			return true
		}
	}
	return false
}

func (s *containerProxySession) serveEgressAccept() {
	defer s.acceptDone.Done()
	for {
		conn, err := s.egressLn.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.setUnhealthy(fmt.Errorf("egress.sock accept: %w", err))
			}
			return
		}
		go s.handleEgressConn(conn)
	}
}

func (s *containerProxySession) handleEgressConn(conn net.Conn) {
	line, br, err := readBridgePreamble(conn)
	if err != nil {
		_, _ = io.WriteString(conn, "ERR bad handshake\n")
		_ = conn.Close()
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 2 || parts[0] != bridgeProtoPrefix || !s.verifySecret(parts[1]) {
		s.auditLog("orchestrator: container egress proxy [%s]: REJECTED unauthenticated connection", s.container)
		_, _ = io.WriteString(conn, "ERR unauthorized\n")
		_ = conn.Close()
		return
	}
	if _, err := io.WriteString(conn, "OK\n"); err != nil {
		_ = conn.Close()
		return
	}
	s.egressChan.enqueue(&bufferedConn{Conn: conn, r: br})
}

func (c *ContainerSandboxes) proxySocketRoot() string {
	if dir := strings.TrimSpace(c.cfg.ProxySocketDir); dir != "" {
		return filepath.Clean(dir)
	}
	if dir := strings.TrimSpace(c.cfg.DataDir); dir != "" {
		return filepath.Join(filepath.Clean(dir), "sandbox-net")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("grain-sandbox-net-%d", os.Getuid()))
}

func (c *ContainerSandboxes) proxyEgressPort() int {
	if c.cfg.ProxyEgressPort > 0 {
		return c.cfg.ProxyEgressPort
	}
	return defaultContainerEgressPort
}

func (c *ContainerSandboxes) proxyServicePorts() []int {
	var raw []int
	if c.cfg.ProxyServicePorts != nil {
		raw = c.cfg.ProxyServicePorts()
	} else if c.cfg.SandboxServicePorts != nil {
		for _, sp := range c.cfg.SandboxServicePorts() {
			if (sp.Proto == "" || sp.Proto == "tcp") && sp.Port > 0 {
				raw = append(raw, sp.Port)
			}
		}
	}
	egressPort := c.proxyEgressPort()
	seen := make(map[int]bool, len(raw))
	out := make([]int, 0, len(raw))
	for _, p := range raw {
		if p <= 0 || p > 65535 || p == egressPort || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// ReservedGuestPorts implements guestPortReserver: under ContainerFenceProxy,
// the container's loopback holds the bridged daemon service ports and the
// egress proxy port, so capability grants may not forward onto them.
func (c *ContainerSandboxes) ReservedGuestPorts() []int {
	if c.cfg.Fence != ContainerFenceProxy {
		return nil
	}
	ports := c.proxyServicePorts()
	ports = append(ports, c.proxyEgressPort())
	slices.Sort(ports)
	return slices.Compact(ports)
}

// proxyFenceHealthy verifies that the host-side proxy socket root is usable
// (mode 0700, able to bind Unix domain sockets) and that no active sandbox
// proxy session has entered an unhealthy listener state.
func (c *ContainerSandboxes) proxyFenceHealthy() error {
	root := c.proxySocketRoot()
	c.proxyMu.Lock()
	defer c.proxyMu.Unlock()

	if !c.proxyRootOK {
		if err := ensureProxySocketRoot(root); err != nil {
			return err
		}
		probePath := filepath.Join(root, fmt.Sprintf(".probe-%d-%d.sock", os.Getpid(), time.Now().UnixNano()))
		if len(probePath) > maxUnixSocketPathLen {
			probePath = filepath.Join(root, ".p.sock")
		}
		if len(probePath) > maxUnixSocketPathLen {
			return fmt.Errorf("proxy socket root %s leaves no room for Unix socket paths", root)
		}
		ln, err := net.Listen("unix", probePath)
		if err != nil {
			return fmt.Errorf("binding probe Unix socket in %s: %w", root, err)
		}
		_ = ln.Close()
		_ = os.Remove(probePath)
		c.proxyRootOK = true
	} else {
		if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
			c.proxyRootOK = false
			if err != nil {
				return fmt.Errorf("proxy socket root %s unavailable: %w", root, err)
			}
			return fmt.Errorf("proxy socket root %s is not a directory", root)
		}
	}

	for name, sess := range c.proxies {
		if err := sess.healthErr(); err != nil {
			return fmt.Errorf("sandbox %q proxy listener unhealthy: %w", name, err)
		}
	}
	return nil
}

func (c *ContainerSandboxes) startProxySession(container string, openNetwork bool) (*containerProxySession, error) {
	root := c.proxySocketRoot()
	if err := ensureProxySocketRoot(root); err != nil {
		return nil, fmt.Errorf("orchestrator: proxy fence for %q: %w", container, err)
	}
	dir, err := proxySandboxDir(root, container)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: proxy fence for %q: %w", container, err)
	}
	c.stopProxySession(container)

	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("orchestrator: creating sandbox proxy dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("orchestrator: chmod 0755 %s: %w", dir, err)
	}

	secret, err := generateBridgeSecret()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("orchestrator: proxy fence for %q: %w", container, err)
	}

	dialService := c.cfg.ProxyServiceDial
	if dialService == nil {
		dialService = func(ctx context.Context, port int) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		}
	}

	sess := &containerProxySession{
		container:     container,
		dir:           dir,
		secret:        secret,
		egressEnabled: openNetwork,
		egressPort:    c.proxyEgressPort(),
		allowedPorts:  c.proxyServicePorts,
		dialService:   dialService,
		auditLog:      log.Printf,
		conns:         map[net.Conn]struct{}{},
	}

	svcLn, err := listenUnixSocket(filepath.Join(dir, servicesSocketName))
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("orchestrator: listening on %s: %w", filepath.Join(dir, servicesSocketName), err)
	}
	sess.servicesLn = svcLn
	sess.acceptDone.Add(1)
	go sess.serveServicesAccept()

	if openNetwork {
		egLn, err := listenUnixSocket(filepath.Join(dir, egressSocketName))
		if err != nil {
			sess.Close()
			return nil, fmt.Errorf("orchestrator: listening on %s: %w", filepath.Join(dir, egressSocketName), err)
		}
		sess.egressLn = egLn
		sess.egressChan = newChanListener(egLn.Addr())
		dialer := newEgressDialer(egressPolicyConfig{
			SandboxName:     container,
			LookupIP:        c.cfg.ProxyLookupIP,
			BlockedPrefixes: c.cfg.ProxyBlockedPrefixes,
			DialValidated:   c.cfg.ProxyDialValidated,
		})
		sess.egressHandler = newContainerEgressHandler(dialer, sess.trackConn)
		sess.egressServer = &http.Server{
			Handler:           sess.egressHandler,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       90 * time.Second,
		}
		sess.acceptDone.Add(2)
		go func() {
			defer sess.acceptDone.Done()
			if err := sess.egressServer.Serve(sess.egressChan); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				sess.setUnhealthy(fmt.Errorf("egress http server: %w", err))
			}
		}()
		go sess.serveEgressAccept()
	}

	c.proxyMu.Lock()
	if c.proxies == nil {
		c.proxies = map[string]*containerProxySession{}
	}
	c.proxies[container] = sess
	c.proxyRootOK = true
	c.proxyMu.Unlock()
	return sess, nil
}

func (c *ContainerSandboxes) startContainerBridge(ctx context.Context, container string, sess *containerProxySession) error {
	egressPort := 0
	if sess.egressEnabled {
		egressPort = sess.egressPort
	}
	argv := []string{"python3", "-c", containerProxyBridgeScript, containerNetMountPath, strconv.Itoa(egressPort)}
	for _, port := range c.proxyServicePorts() {
		argv = append(argv, strconv.Itoa(port))
	}
	// Pass the per-sandbox 32-byte secret over stdin to RunAsRootInSandbox
	// (`docker exec -i -u 0`), never on disk or in argv.
	_, stderr, code := c.rootRunnerFor(container).Run(ctx, argv, sess.secret+"\n")
	if code != 0 {
		return fmt.Errorf("orchestrator: starting in-container loopback bridge for %q: %s",
			container, guestCommandDetail(stderr, code))
	}
	return nil
}

func (c *ContainerSandboxes) stopProxySession(container string) {
	c.proxyMu.Lock()
	sess := c.proxies[container]
	delete(c.proxies, container)
	c.proxyMu.Unlock()
	if sess != nil {
		sess.Close()
		return
	}
	// Best-effort cleanup of any stale socket directory left behind after a crash.
	if dir, err := proxySandboxDir(c.proxySocketRoot(), container); err == nil {
		_ = os.RemoveAll(dir)
	}
}

func (c *ContainerSandboxes) reapStaleProxyDirs() {
	if c.cfg.Fence != ContainerFenceProxy {
		return
	}
	root := c.proxySocketRoot()
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	c.proxyMu.Lock()
	activeDirs := make(map[string]bool, len(c.proxies))
	for _, sess := range c.proxies {
		activeDirs[filepath.Clean(sess.dir)] = true
	}
	c.proxyMu.Unlock()
	for _, entry := range entries {
		full := filepath.Clean(filepath.Join(root, entry.Name()))
		if activeDirs[full] {
			continue
		}
		_ = os.RemoveAll(full)
	}
}
