package proxy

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
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/platform"
)

const (
	// sniffTimeout bounds how long a redirected client may stay silent before
	// it sends its first bytes. A TLS client sends the ClientHello at once.
	sniffTimeout = 10 * time.Second

	// maxClientHello bounds the bytes the sniffer peeks for one ClientHello.
	// A record carries at most 16 KiB, and a ClientHello that needs more
	// than four records is not one a package manager sends.
	maxClientHello = 64 * 1024

	// tlsHandshakeClientHello is the handshake message type of a ClientHello.
	tlsHandshakeClientHello = 0x01
)

// transparentConn carries the recovered original destination from the
// listener to the request handler through http.Server.ConnContext.
type transparentConn struct {
	net.Conn
	r    *bufio.Reader
	orig Origin
}

func (c *transparentConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// transparentListener accepts redirected and proxy-aware clients on one
// port. It sniffs the first bytes of each connection. Proxy requests and
// plain HTTP go to the http.Server unchanged. TLS to a registry host is
// terminated with the certificate manager so the request lands in the
// server too. Every other TLS connection is spliced to its destination.
type transparentListener struct {
	net.Listener
	ps *proxyServer

	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	err    error
	errMu  sync.Mutex
}

func newTransparentListener(inner net.Listener, ps *proxyServer) *transparentListener {
	l := &transparentListener{
		Listener: inner,
		ps:       ps,
		conns:    make(chan net.Conn),
		closed:   make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

// acceptLoop keeps accepting through temporary errors such as an exhausted
// file descriptor table, with the backoff http.Server uses. Only a terminal
// error ends the listener.
func (l *transparentListener) acceptLoop() {
	var delay time.Duration
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			if !isTemporaryAcceptError(err) {
				l.errMu.Lock()
				l.err = err
				l.errMu.Unlock()
				l.once.Do(func() { close(l.closed) })
				return
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			log.Warnf("transparent: accept failed, retrying in %s: %v", delay, err)
			select {
			case <-time.After(delay):
				continue
			case <-l.closed:
				return
			}
		}
		delay = 0
		go l.classify(conn)
	}
}

func isTemporaryAcceptError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	return isTimeout(err) || platform.IsTransientAcceptError(err)
}

// Accept returns the next connection the http.Server should serve. The sniff
// runs in a goroutine per connection, so a silent client never blocks the
// others.
func (l *transparentListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		l.errMu.Lock()
		defer l.errMu.Unlock()
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

func (l *transparentListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.closed) })
	return err
}

func (l *transparentListener) deliver(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.closed:
		if err := c.Close(); err != nil {
			log.Debugf("transparent: close after listener shutdown: %v", err)
		}
	}
}

func (l *transparentListener) classify(raw net.Conn) {
	tc := &transparentConn{Conn: raw, r: bufio.NewReaderSize(raw, maxClientHello)}
	tc.orig = l.ps.lookupOriginalDestination(raw)
	if !tc.orig.IsValid() && l.ps.isRedirectOnly(raw) {
		l.drop(raw, "direct connection to a redirect-only listener", errRedirectOnly)
		return
	}

	if err := raw.SetReadDeadline(time.Now().Add(sniffTimeout)); err != nil {
		l.drop(raw, "set sniff deadline", err)
		return
	}

	first, err := tc.r.Peek(1)
	if err != nil {
		l.drop(raw, "peek first byte", err)
		return
	}

	if first[0] == tlsHandshakeRecord {
		l.classifyTLS(tc)
		return
	}
	if os.Getenv("PMG_DIAG_FIX2") != "" && first[0] == proxyV2Signature[0] {
		if sig, err := tc.r.Peek(len(proxyV2Signature)); err == nil && bytes.Equal(sig, proxyV2Signature) && tc.orig.IsValid() {
			if err := raw.SetReadDeadline(time.Time{}); err != nil {
				l.drop(raw, "clear sniff deadline", err)
				return
			}
			dst := tc.orig.Dst
			if _, refused := l.ps.decideNetwork(dst.Addr().String(), dst.Port(), tc.orig); refused {
				l.drop(raw, "denied by the network policy", io.EOF)
				return
			}
			log.Infof("diag: fix2: PROXY protocol v2 stream from %s, splicing to the original destination %s", raw.RemoteAddr(), tc.orig)
			go l.ps.splice(tc, dst.Addr().String(), dst.Port())
			return
		}
	}
	if err := raw.SetReadDeadline(time.Time{}); err != nil {
		l.drop(raw, "clear sniff deadline", err)
		return
	}

	// Plain HTTP. A proxy-aware client sends CONNECT or an absolute URI, and
	// goproxy handles both. A redirected client sends an origin-form request,
	// which lands in the NonproxyHandler.
	diagHead, _ := tc.r.Peek(min(tc.r.Buffered(), 120))
	log.Infof("diag: plain conn from %s orig=%s first=%q", raw.RemoteAddr(), tc.orig, diagHead)
	l.deliver(tc)
}

const tlsHandshakeRecord = 0x16

var errRedirectOnly = errors.New("the listener serves redirected clients only")

func (l *transparentListener) classifyTLS(tc *transparentConn) {
	hello, err := peekClientHello(tc.r)
	if err != nil {
		l.drop(tc.Conn, "peek ClientHello", err)
		return
	}
	if err := tc.SetReadDeadline(time.Time{}); err != nil {
		l.drop(tc.Conn, "clear sniff deadline", err)
		return
	}

	// Without a name the interceptors cannot decide, so the connection must
	// not be spliced: a client could reach a registry by IP without analysis.
	// The same holds for Encrypted ClientHello, whose outer name is a decoy.
	// A destination that must stay reachable this way belongs in the skip
	// list, where the kernel never redirects it.
	sni, ech := clientHelloServerName(hello)
	if sni == "" || ech {
		l.ps.recordUnnamedTLS(tc.orig)
		log.Warnf("transparent: dropping TLS connection from %s to %s: no server name to decide on (ech=%t)",
			tc.RemoteAddr(), tc.orig, ech)
		l.drop(tc.Conn, "TLS without a server name", io.EOF)
		return
	}

	host, port := l.ps.transparentTarget(sni, tc.orig.Dst, 443)
	log.Debugf("transparent: TLS from %s to %s, server name %q, target %s:%d",
		tc.RemoteAddr(), tc.orig, sni, host, port)

	// The client may not trust the PMG CA, so a denied connection is closed
	// before the handshake and the log names the reason.
	if _, refused := l.ps.decideNetwork(host, port, tc.orig); refused {
		l.drop(tc.Conn, "denied by the network policy", io.EOF)
		return
	}

	if l.ps.shouldMITM(net.JoinHostPort(host, strconv.Itoa(int(port))), "transparent TLS", tc.orig) {
		tlsConfig, err := l.ps.config.CertManager.GetTLSConfig(host)
		if err != nil {
			l.drop(tc.Conn, fmt.Sprintf("certificate for %s", host), err)
			return
		}
		l.deliver(tls.Server(tc, tlsConfig))
		return
	}

	go l.ps.splice(tc, host, port)
}

func (l *transparentListener) drop(c net.Conn, what string, err error) {
	if !errors.Is(err, io.EOF) {
		log.Debugf("transparent: %s from %s: %v", what, c.RemoteAddr(), err)
	}
	if cerr := c.Close(); cerr != nil {
		log.Debugf("transparent: close %s: %v", c.RemoteAddr(), cerr)
	}
}

// recordUnnamedTLS decides a TLS connection with no server name on its
// original destination address when the policy denies IP literals. The
// report then shows the denial. The connection is dropped either way,
// because without a name the interceptors cannot decide. An exact allow
// rule records an allowed destination the proxy never reached. The rule
// a proposal would write exists, so the record does no harm. Without the
// key every record would say allowed, so the drop stays unrecorded.
func (ps *proxyServer) recordUnnamedTLS(orig Origin) {
	if !orig.IsValid() || !ps.config.NetworkPolicy.DeniesIPLiterals() {
		return
	}
	ps.decideNetwork(orig.Dst.Addr().String(), orig.Dst.Port(), orig)
}

// transparentTarget pairs the name the client sent with the port it
// connected to. The interceptors match registry names, so the name decides.
// The original destination supplies the port, because the name does not
// carry one. defaultPort applies when the kernel entry is gone.
func (ps *proxyServer) transparentTarget(name string, orig netip.AddrPort, defaultPort uint16) (string, uint16) {
	port := defaultPort
	if orig.IsValid() {
		port = orig.Port()
	}
	return name, port
}

// splice copies bytes between a redirected client and its real destination.
// The dial goes through the same ConnectDial as a CONNECT tunnel, so an
// upstream corporate proxy applies here too.
func (ps *proxyServer) splice(client *transparentConn, host string, port uint16) {
	defer func() {
		if err := client.Close(); err != nil {
			log.Debugf("transparent: close client %s: %v", client.RemoteAddr(), err)
		}
	}()

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	diagIPs, diagErr := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
	log.Infof("diag: splice resolve %s -> %v err=%v client=%s orig=%s", host, diagIPs, diagErr, client.RemoteAddr(), client.orig)
	if os.Getenv("PMG_DIAG_FIX") != "" && diagErr == nil && len(diagIPs) > 0 && client.orig.Dst.IsValid() &&
		!client.orig.Dst.Addr().IsLoopback() && allLoopback(diagIPs) {
		addr = client.orig.Dst.String()
		log.Infof("diag: fix: %s resolves to loopback %v for the daemon, dialing the client's destination %s", host, diagIPs, addr)
	}
	upstream, err := ps.proxy.ConnectDial("tcp", addr)
	if err != nil {
		log.Warnf("transparent: dial %s for %s failed: %v", addr, client.RemoteAddr(), err)
		return
	}
	log.Infof("diag: splice dialed %s for client=%s orig=%s upstream local=%s remote=%s",
		addr, client.RemoteAddr(), client.orig, upstream.LocalAddr(), upstream.RemoteAddr())
	defer func() {
		if err := upstream.Close(); err != nil {
			log.Debugf("transparent: close upstream %s: %v", addr, err)
		}
	}()

	log.Debugf("transparent: splicing %s to %s", client.RemoteAddr(), addr)

	done := make(chan struct{}, 2)
	copyHalf := func(dst io.Writer, src io.Reader, halfClose func()) {
		if _, err := io.Copy(dst, src); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugf("transparent: splice %s: %v", addr, err)
		}
		halfClose()
		done <- struct{}{}
	}
	go copyHalf(upstream, client, func() { closeWrite(upstream) })
	first := &diagFirstBytes{r: upstream, addr: addr, client: client.RemoteAddr().String(), orig: client.orig.String(), remote: upstream.RemoteAddr().String()}
	go copyHalf(client, first, func() { closeWrite(client.Conn) })
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugf("transparent: half-close %s: %v", c.RemoteAddr(), err)
		}
	}
}

// serveTransparentRequest handles an origin-form request from a redirected
// client. It rebuilds the absolute URL the interceptors need and hands the
// request back to goproxy, so the interceptors, the block rendering and the
// upstream retries run unchanged. The Host header names the registry. A
// request without one is refused: the interceptors match names, and an IP
// would pass a registry without analysis. The original destination supplies
// the port when the Host header carries none.
func (ps *proxyServer) serveTransparentRequest(w http.ResponseWriter, req *http.Request) {
	if !ps.config.Transparent {
		http.Error(w, "This is a proxy server. Does not respond to non-proxy requests.", http.StatusInternalServerError)
		return
	}

	scheme := "http"
	defaultPort := uint16(80)
	if req.TLS != nil {
		scheme = "https"
		defaultPort = 443
	}

	if req.Host == "" {
		http.Error(w, "PMG proxy: a redirected request needs a Host header", http.StatusBadRequest)
		return
	}
	host := req.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		_, port := ps.transparentTarget(host, originFromContext(req.Context()).Dst, defaultPort)
		host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}

	// The kernel never redirects a loopback destination, so a redirected
	// request cannot legitimately name the proxy. A request that does would
	// make the proxy forward to itself without limit.
	if ps.targetsSelf(host) {
		http.Error(w, "PMG proxy: a redirected request cannot target the proxy itself", http.StatusBadRequest)
		return
	}

	log.Debugf("transparent: %s from %s to %s, host header %q, target %s",
		scheme, req.RemoteAddr, originFromContext(req.Context()), req.Host, host)

	req.URL.Scheme = scheme
	req.URL.Host = host
	req.RequestURI = ""
	ps.proxy.ServeHTTP(w, req)
}

// targetsSelf reports whether host:port is loopback or one of the proxy's
// own listeners.
func (ps *proxyServer) targetsSelf(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if a := addr.Unmap(); a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return false
	}
	return ps.isOwnAddress(netip.AddrPortFrom(addr.Unmap(), uint16(p)))
}

// peekClientHello returns every record of the ClientHello without consuming
// them. A handshake message may span several records. A parser that saw
// only the first would miss the SNI, and the connection would be spliced
// past the interceptors. The handshake header in the first record gives
// the message length, and the peek grows record by record until the
// records hold it.
func peekClientHello(r *bufio.Reader) ([]byte, error) {
	head, err := r.Peek(9)
	if err != nil {
		return nil, err
	}
	if head[5] != tlsHandshakeClientHello {
		return nil, fmt.Errorf("TLS handshake type %#x is not a ClientHello", head[5])
	}
	need := 4 + (int(head[6])<<16 | int(head[7])<<8 | int(head[8]))

	total, have := 0, 0
	for have < need {
		buf, err := r.Peek(total + 5)
		if err != nil {
			return nil, err
		}
		record := buf[total:]
		if record[0] != tlsHandshakeRecord {
			return nil, fmt.Errorf("TLS record type %#x inside the ClientHello", record[0])
		}
		n := int(record[3])<<8 | int(record[4])
		total += 5 + n
		have += n
		if total > maxClientHello {
			return nil, fmt.Errorf("ClientHello of %d bytes exceeds %d", total, maxClientHello)
		}
	}
	return r.Peek(total)
}

// extensionEncryptedClientHello is the TLS extension id of ECH. The outer
// ClientHello then carries a public name, not the real one.
const extensionEncryptedClientHello = 0xfe0d

// clientHelloServerName extracts the SNI from a raw ClientHello and reports
// whether the hello carries Encrypted ClientHello. It drives crypto/tls over
// the bytes and stops the handshake in GetConfigForClient, which runs before
// the version is negotiated, so there is no second parser to maintain and no
// protocol version to accept. An empty name means the client sent no SNI,
// or the bytes are not a ClientHello.
func clientHelloServerName(record []byte) (string, bool) {
	var serverName string
	var ech bool
	conn := tls.Server(readOnlyConn{r: bytes.NewReader(record)}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName = hello.ServerName
			ech = slices.Contains(hello.Extensions, uint16(extensionEncryptedClientHello))
			return nil, errStopHandshake
		},
	})
	if err := conn.Handshake(); err != nil && !errors.Is(err, errStopHandshake) {
		log.Debugf("transparent: ClientHello parse: %v", err)
	}
	return serverName, ech
}

var errStopHandshake = errors.New("stop after ClientHello")

// readOnlyConn feeds recorded bytes to crypto/tls and swallows its writes.
type readOnlyConn struct {
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error)      { return 0, io.ErrClosedPipe }
func (c readOnlyConn) Close() error                     { return nil }
func (c readOnlyConn) LocalAddr() net.Addr              { return nil }
func (c readOnlyConn) RemoteAddr() net.Addr             { return nil }
func (c readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (c readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (c readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

// diagFirstBytes logs the first bytes the upstream sends on a splice. A TLS
// server answers a ClientHello with a handshake (0x16) or alert (0x15) record.
type diagFirstBytes struct {
	r      io.Reader
	addr   string
	client string
	orig   string
	remote string
	seen   bool
}

func (d *diagFirstBytes) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if !d.seen && n > 0 {
		d.seen = true
		head := p[:min(n, 200)]
		if n >= 2 && (head[0] == 0x16 || head[0] == 0x15 || head[0] == 0x14 || head[0] == 0x17) && head[1] == 0x03 {
			log.Infof("diag: splice first bytes TLS addr=%s remote=%s client=%s n=%d head=%x", d.addr, d.remote, d.client, n, head[:min(len(head), 6)])
		} else {
			log.Warnf("diag: NON-TLS upstream bytes addr=%s remote=%s client=%s orig=%s n=%d bytes=%q", d.addr, d.remote, d.client, d.orig, n, head)
		}
	}
	if !d.seen && err != nil {
		d.seen = true
		log.Warnf("diag: splice upstream closed before any byte addr=%s remote=%s client=%s orig=%s err=%v", d.addr, d.remote, d.client, d.orig, err)
	}
	return n, err
}

func allLoopback(ips []netip.Addr) bool {
	for _, ip := range ips {
		if !ip.Unmap().IsLoopback() {
			return false
		}
	}
	return true
}

// proxyV2Signature starts every PROXY protocol v2 header.
var proxyV2Signature = []byte("\r\n\r\n\x00\r\nQUIT\n")
