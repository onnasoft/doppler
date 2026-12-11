package handler

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/utils"
	connectip "github.com/quic-go/connect-ip-go"
	"github.com/yosida95/uritemplate/v3"
)

// ConnectIPPath is the path clients use for CONNECT-IP (RFC 9484). The template
// has no variables: connect-ip-go does not support IP flow forwarding yet.
const ConnectIPPath = "/.well-known/masque/ip/"

// maxPacket is the largest IP packet handled, the usual maximum for a TUN device.
const maxPacket = 65535

// IPProxy serves CONNECT-IP over HTTP/3. Each client gets an IPv4 address from
// the pool. Its packets go to the TUN device, where the kernel routes and
// translates them, and the packets for that address come back from the TUN
// device to the client. Packets to destinations the ACL denies are dropped
// before they reach the TUN device.
//
// IPv4 only: IPv6 packets from clients are dropped.
type IPProxy struct {
	h    *Proxy
	tmpl *uritemplate.Template
	dev  io.ReadWriter
	pool netip.Prefix

	mu       sync.Mutex
	sessions map[netip.Addr]*ipSession
	closed   bool
}

// ipSession is one CONNECT-IP client.
type ipSession struct {
	conn     *connectip.Conn
	addr     netip.Addr
	throttle *utils.Throttle
	down     atomic.Int64
}

// NewIPProxy returns the CONNECT-IP handler. template is the URI clients use,
// for example https://proxy.example.com:443/.well-known/masque/ip/. pool is the
// IPv4 range clients are assigned from, and dev is the TUN device. It starts
// the goroutine that reads the TUN device and delivers to the clients.
func NewIPProxy(h *Proxy, template string, pool netip.Prefix, dev io.ReadWriter) (*IPProxy, error) {
	t, err := uritemplate.New(template)
	if err != nil {
		return nil, err
	}
	if !pool.Addr().Is4() || pool.Bits() > 30 {
		return nil, errors.New("connect_ip_pool must be an IPv4 prefix of /30 or larger")
	}
	p := &IPProxy{h: h, tmpl: t, dev: dev, pool: pool.Masked(), sessions: make(map[netip.Addr]*ipSession)}
	go p.deliverFromDevice()
	return p, nil
}

// Close ends every client session.
func (p *IPProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	sessions := make([]*ipSession, 0, len(p.sessions))
	for _, s := range p.sessions {
		sessions = append(sessions, s)
	}
	p.mu.Unlock()
	for _, s := range sessions {
		s.conn.Close()
	}
	return nil
}

func (p *IPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := p.h
	conf, err := config.GetConfig()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		h.Logger.RegisterWithLevel(utils.ERROR, r.Host, r.Method, http.StatusInternalServerError)
		return
	}

	ev := h.access("connect-ip", r)
	defer h.finish(ev)

	if !h.acquire() {
		ev.SetDecision(false, reasonTooManyConnections, nil)
		http.Error(w, "Too Many Connections", http.StatusServiceUnavailable)
		h.Logger.RegisterWithLevel(utils.WARN, r.Host, r.Method, http.StatusServiceUnavailable)
		return
	}
	defer h.release()

	// QUIC is always TLS, so credentials are accepted on this listener.
	if conf.Auth.Enabled {
		user, err := h.BasicAuth(r.Header.Get("Proxy-Authorization"), clientIP(r))
		if err != nil {
			ev.SetDecision(false, authReason(err), nil)
			h.AuthRequired(w, r)
			h.Logger.RegisterWithLevel(utils.WARN, r.Host, r.Method, http.StatusProxyAuthRequired)
			return
		}
		ev.User = user
	}

	pr, err := connectip.ParseProxyRequest(r, p.tmpl)
	if err != nil {
		status := http.StatusBadRequest
		var perr *connectip.ProxyRequestParseError
		if errors.As(err, &perr) {
			status = perr.HTTPStatus
		}
		ev.SetDecision(false, reasonInvalidRequest, nil)
		ev.Status = status
		http.Error(w, "Bad Request: "+err.Error(), status)
		h.Logger.RegisterWithLevel(utils.WARN, r.Host, r.Method, status)
		return
	}

	addr, ok := p.allocate()
	if !ok {
		ev.SetDecision(false, reasonTooManyConnections, nil)
		http.Error(w, "No Address Available", http.StatusServiceUnavailable)
		ev.Status = http.StatusServiceUnavailable
		return
	}
	throttle, release := utils.AcquireThrottle(throttleKey(ev, r), conf.Limit)
	defer release()

	// Proxy writes the 200 response; from here the request stream carries packets.
	proxy := &connectip.Proxy{}
	conn, err := proxy.Proxy(w, pr)
	if err != nil {
		p.free(addr)
		ev.Reason = reasonUpstreamError
		return
	}
	defer conn.Close()
	s := &ipSession{conn: conn, addr: addr, throttle: throttle}
	if err := p.register(s); err != nil {
		p.free(addr)
		return
	}
	defer p.unregister(s)

	if err := conn.AssignAddresses([]netip.Prefix{netip.PrefixFrom(addr, 32)}); err != nil {
		ev.Reason = reasonUpstreamError
		return
	}
	if err := conn.AdvertiseRoute([]connectip.IPRoute{{
		StartIP: netip.IPv4Unspecified(),
		EndIP:   netip.AddrFrom4([4]byte{255, 255, 255, 255}),
	}}); err != nil {
		ev.Reason = reasonUpstreamError
		return
	}
	ev.Status = http.StatusOK
	ev.SetDecision(true, "assigned", []string{addr.String()})
	h.Logger.RegisterWithLevel(utils.INFO, r.Host, "CONNECT-IP", http.StatusOK)

	ev.BytesUp = p.relayUp(conn, s)
	ev.BytesDown = s.down.Load()
}

// relayUp carries packets from the client to the TUN device, after the ACL and
// the user's upload limit. It returns when the client goes away.
func (p *IPProxy) relayUp(conn *connectip.Conn, s *ipSession) int64 {
	conf, _ := config.GetConfig()
	buf := make([]byte, maxPacket)
	var up int64
	for {
		n, err := conn.ReadPacket(buf)
		if err != nil {
			break
		}
		pkt := buf[:n]
		dst, ok := packetDst(pkt)
		if !ok {
			// Not IPv4: this proxy forwards IPv4 only.
			continue
		}
		if d := utils.DecideConfig(dst.String(), conf); !d.Allowed {
			// Denied by the ACL: the packet never reaches the TUN device.
			continue
		}
		s.throttle.WaitUp(n)
		if _, err := p.dev.Write(pkt); err != nil {
			log.Printf("connect-ip: writing to the TUN device: %v", err)
			break
		}
		up += int64(n)
	}
	return up
}

// deliverFromDevice reads packets the kernel routes back to the pool and hands
// each one to the client that owns its destination address. It runs for the
// life of the proxy.
func (p *IPProxy) deliverFromDevice() {
	buf := make([]byte, maxPacket)
	for {
		n, err := p.dev.Read(buf)
		if err != nil {
			log.Printf("connect-ip: reading the TUN device stopped: %v", err)
			return
		}
		pkt := buf[:n]
		dst, ok := packetDst(pkt)
		if !ok {
			continue
		}
		p.mu.Lock()
		s := p.sessions[dst]
		p.mu.Unlock()
		if s == nil {
			continue
		}
		s.throttle.WaitDown(n)
		// WritePacket may keep the slice until it is sent, so give it a copy.
		out := make([]byte, n)
		copy(out, pkt)
		if _, err := s.conn.WritePacket(out); err != nil {
			continue
		}
		s.down.Add(int64(n))
	}
}

// allocate returns the next free address of the pool. The first two addresses
// are left out: the network address and the server's own TUN address.
func (p *IPProxy) allocate() (netip.Addr, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return netip.Addr{}, false
	}
	a := p.pool.Addr().Next().Next()
	for ; p.pool.Contains(a); a = a.Next() {
		if _, taken := p.sessions[a]; !taken {
			// Reserve the address until the session registers.
			p.sessions[a] = nil
			return a, true
		}
	}
	return netip.Addr{}, false
}

func (p *IPProxy) register(s *ipSession) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("connect-ip: proxy closed")
	}
	p.sessions[s.addr] = s
	return nil
}

func (p *IPProxy) unregister(s *ipSession) {
	p.mu.Lock()
	delete(p.sessions, s.addr)
	p.mu.Unlock()
}

// free releases an address reserved by allocate when the session never started.
func (p *IPProxy) free(a netip.Addr) {
	p.mu.Lock()
	if s, ok := p.sessions[a]; ok && s == nil {
		delete(p.sessions, a)
	}
	p.mu.Unlock()
}

// packetDst returns the IPv4 destination of an IP packet.
func packetDst(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	copy(b[:], pkt[16:20])
	return netip.AddrFrom4(b), true
}
