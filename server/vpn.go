package server

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/onnasoft/doppler/config"
)

// In vpn mode the TLS port is shared by the proxy and the fallback. The router
// reads the first TLS record of each connection without decrypting it and looks
// at the server name (SNI). A connection for public_host goes to the proxy's
// TLS server, with its real client address. Any other connection, including one
// without a name, is relayed unchanged to the fallback.

// maxRecord is the largest TLS record the router reads (header plus 16 KiB).
const maxRecord = 5 + 16384

// routeTimeout bounds how long a new connection may take to send its first record.
const routeTimeout = 10 * time.Second

// relayTimeout bounds one relayed connection, the same as proxy_timeout in nginx.
const relayTimeout = time.Hour

// VPNRouter serves the vpn-mode TLS port. Close stops it and ends every relayed
// connection.
type VPNRouter struct {
	ln       net.Listener
	proxyCh  chan net.Conn
	done     chan struct{}
	host     string
	fallback string

	mu     sync.Mutex
	open   map[net.Conn]struct{}
	closed bool
	once   sync.Once
}

// ServeVPN listens on conf.TLSAddr and serves the proxy through tlsSrv for
// conf.PublicHost, relaying every other connection to conf.Fallback. It returns
// the router, which the caller closes when the service stops.
func ServeVPN(tlsSrv *http.Server, conf config.Config) (*VPNRouter, error) {
	ln, err := net.Listen("tcp", conf.TLSAddr)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSuffix(strings.ToLower(conf.PublicHost), ".")
	fallback, err := hostPortOf(conf.Fallback)
	if err != nil {
		ln.Close()
		return nil, err
	}
	r := &VPNRouter{
		ln:       ln,
		proxyCh:  make(chan net.Conn),
		done:     make(chan struct{}),
		host:     host,
		fallback: fallback,
		open:     make(map[net.Conn]struct{}),
	}
	go r.accept()
	go func() {
		err := tlsSrv.ServeTLS(proxyListener{r}, conf.TLSCert, conf.TLSKey)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Println("vpn: proxy TLS server stopped:", err)
		}
	}()
	return r, nil
}

// Close stops accepting, closes the proxy's view of the listener, and ends every
// relayed connection.
func (r *VPNRouter) Close() error {
	var err error
	r.once.Do(func() {
		err = r.ln.Close()
		close(r.done)
		r.mu.Lock()
		r.closed = true
		for c := range r.open {
			c.Close()
		}
		r.open = map[net.Conn]struct{}{}
		r.mu.Unlock()
	})
	return err
}

func (r *VPNRouter) accept() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.route(c)
	}
}

// route decides where one connection goes, from its first TLS record.
func (r *VPNRouter) route(c net.Conn) {
	br := bufio.NewReaderSize(c, maxRecord)
	c.SetReadDeadline(time.Now().Add(routeTimeout))
	name := clientHelloSNI(br)
	c.SetReadDeadline(time.Time{})
	bc := &replayConn{Conn: c, r: br}

	if name != "" && strings.EqualFold(strings.TrimSuffix(name, "."), r.host) {
		select {
		case r.proxyCh <- bc:
		case <-r.done:
			c.Close()
		}
		return
	}
	r.relay(bc)
}

// relay copies bytes both ways between the client and the fallback, without
// reading or changing them.
func (r *VPNRouter) relay(client net.Conn) {
	up, err := net.DialTimeout("tcp", r.fallback, 10*time.Second)
	if err != nil {
		log.Printf("vpn: fallback %s unreachable: %v", r.fallback, err)
		client.Close()
		return
	}
	if !r.track(client, up) {
		client.Close()
		up.Close()
		return
	}
	defer r.untrack(client, up)

	client.SetDeadline(time.Now().Add(relayTimeout))
	up.SetDeadline(time.Now().Add(relayTimeout))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(up, client)
		closeWrite(up)
	}()
	go func() {
		defer wg.Done()
		io.Copy(client, up)
		closeWrite(client)
	}()
	wg.Wait()
}

func (r *VPNRouter) track(conns ...net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	for _, c := range conns {
		r.open[c] = struct{}{}
	}
	return true
}

func (r *VPNRouter) untrack(conns ...net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range conns {
		delete(r.open, c)
		c.Close()
	}
}

// closeWrite ends the write side when the connection supports it, so the other
// side sees EOF and can finish its own writes.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}

// replayConn returns the bytes the router already read before the rest of the
// connection, so the TLS server sees the whole handshake.
type replayConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// proxyListener feeds the TLS server the connections routed to the proxy.
type proxyListener struct {
	r *VPNRouter
}

func (l proxyListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.r.proxyCh:
		return c, nil
	case <-l.r.done:
		return nil, net.ErrClosed
	}
}

func (l proxyListener) Close() error   { return nil }
func (l proxyListener) Addr() net.Addr { return l.r.ln.Addr() }

// hostPortOf returns host:port of an https URL.
func hostPortOf(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(u.Hostname(), u.Port()), nil
}

// clientHelloSNI returns the server name in the ClientHello at the start of br,
// or "" when there is none or the bytes are not a TLS ClientHello. It reads the
// bytes without consuming them.
func clientHelloSNI(br *bufio.Reader) string {
	hdr, err := br.Peek(5)
	if err != nil || hdr[0] != 0x16 || hdr[1] != 0x03 {
		return ""
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n == 0 || n > 16384 {
		return ""
	}
	rec, err := br.Peek(5 + n)
	if err != nil {
		return ""
	}
	return parseClientHelloSNI(rec[5:])
}

// parseClientHelloSNI reads the handshake message in body and returns its
// host_name, or "". Every length is checked before it is used.
func parseClientHelloSNI(body []byte) string {
	c := cursor(body)
	msgType, ok := c.u8()
	if !ok || msgType != 0x01 { // client_hello
		return ""
	}
	msgLen, ok := c.u24()
	if !ok {
		return ""
	}
	hello, ok := c.take(msgLen)
	if !ok {
		return ""
	}
	h := cursor(hello)
	if _, ok := h.take(2 + 32); !ok { // legacy_version, random
		return ""
	}
	for _, size := range []func() (int, bool){h.u8, h.u16} { // session_id, cipher_suites
		n, ok := size()
		if !ok {
			return ""
		}
		if _, ok := h.take(n); !ok {
			return ""
		}
	}
	n, ok := h.u8() // compression_methods
	if !ok {
		return ""
	}
	if _, ok := h.take(n); !ok {
		return ""
	}
	extLen, ok := h.u16()
	if !ok {
		return ""
	}
	exts, ok := h.take(extLen)
	if !ok {
		return ""
	}
	e := cursor(exts)
	for len(e) > 0 {
		typ, ok := e.u16()
		if !ok {
			return ""
		}
		l, ok := e.u16()
		if !ok {
			return ""
		}
		data, ok := e.take(l)
		if !ok {
			return ""
		}
		if typ == 0 { // server_name
			return serverNameFrom(data)
		}
	}
	return ""
}

// serverNameFrom reads a server_name extension and returns its host_name entry.
func serverNameFrom(data []byte) string {
	s := cursor(data)
	listLen, ok := s.u16()
	if !ok {
		return ""
	}
	list, ok := s.take(listLen)
	if !ok {
		return ""
	}
	l := cursor(list)
	for len(l) > 0 {
		nameType, ok := l.u8()
		if !ok {
			return ""
		}
		n, ok := l.u16()
		if !ok {
			return ""
		}
		name, ok := l.take(n)
		if !ok {
			return ""
		}
		if nameType == 0 { // host_name
			return string(name)
		}
	}
	return ""
}

// cursor reads big-endian fields from a byte slice, failing without panicking
// when the data is shorter than asked for.
type cursor []byte

func (c *cursor) take(n int) ([]byte, bool) {
	if n < 0 || n > len(*c) {
		return nil, false
	}
	out := (*c)[:n]
	*c = (*c)[n:]
	return out, true
}

func (c *cursor) u8() (int, bool) {
	b, ok := c.take(1)
	if !ok {
		return 0, false
	}
	return int(b[0]), true
}

func (c *cursor) u16() (int, bool) {
	b, ok := c.take(2)
	if !ok {
		return 0, false
	}
	return int(b[0])<<8 | int(b[1]), true
}

func (c *cursor) u24() (int, bool) {
	b, ok := c.take(3)
	if !ok {
		return 0, false
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2]), true
}
