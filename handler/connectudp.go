package handler

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/utils"
	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

// UDPProxy serves CONNECT-UDP (RFC 9298) requests that arrive over HTTP/3. It
// shares the Proxy's connection limit, authentication and access log, and it
// dials only the addresses the ACL approved.
type UDPProxy struct {
	h      *Proxy
	tmpl   *uritemplate.Template
	ctx    context.Context // parent of every flow; cancelled by Close
	cancel context.CancelFunc
}

// NewUDPProxy returns the CONNECT-UDP handler. template is the RFC 9298 URI
// template that clients use, for example
// https://proxy.example.com:443/.well-known/masque/udp/{target_host}/{target_port}/
func NewUDPProxy(h *Proxy, template string) (*UDPProxy, error) {
	t, err := uritemplate.New(template)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &UDPProxy{h: h, tmpl: t, ctx: ctx, cancel: cancel}, nil
}

// Close ends every relayed UDP flow. Call it when the service is shutting down.
func (u *UDPProxy) Close() error {
	u.cancel()
	return nil
}

func (u *UDPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := u.h
	conf, err := config.GetConfig()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		h.Logger.RegisterWithLevel(utils.ERROR, r.Host, r.Method, http.StatusInternalServerError)
		return
	}

	ev := h.access("connect-udp", r)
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

	pr, err := masque.ParseProxyRequest(r, u.tmpl)
	if err != nil {
		status := http.StatusBadRequest
		var perr *masque.ProxyRequestParseError
		if errors.As(err, &perr) {
			status = perr.HTTPStatus
		}
		ev.SetDecision(false, reasonInvalidRequest, nil)
		ev.Status = status
		http.Error(w, "Bad Request: "+err.Error(), status)
		h.Logger.RegisterWithLevel(utils.WARN, r.Host, r.Method, status)
		return
	}

	// pr.Target is "host:port", with IPv6 hosts in brackets. The access log
	// records the destination, not the proxy's own host in :authority.
	ev.Dest = pr.Target
	host, portStr, err := net.SplitHostPort(pr.Target)
	port, convErr := strconv.Atoi(portStr)
	if err != nil || convErr != nil {
		ev.SetDecision(false, reasonInvalidRequest, nil)
		ev.Status = http.StatusBadRequest
		http.Error(w, "Bad Request: target must be host:port", http.StatusBadRequest)
		h.Logger.RegisterWithLevel(utils.WARN, r.Host, r.Method, http.StatusBadRequest)
		return
	}

	// The ACL is host based, as for CONNECT: the port is not part of the policy.
	d := utils.DecideConfig(host, conf)
	ev.SetDecision(d.Allowed, d.Reason, resolvedStrings(d.IPs))
	if !d.Allowed {
		http.Error(w, "Forbidden", http.StatusForbidden)
		ev.Status = http.StatusForbidden
		h.Logger.RegisterWithLevel(utils.WARN, r.Host, r.Method, http.StatusForbidden)
		return
	}

	conn, err := dialUDPApproved(d.IPs, port)
	if err != nil {
		// The detail stays in the log; the client only learns it could not connect.
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		ev.Reason = reasonUpstreamError
		ev.Status = http.StatusServiceUnavailable
		h.Logger.RegisterWithLevel(utils.ERROR, r.Host, r.Method, http.StatusServiceUnavailable)
		return
	}

	// The 200 response carries the capsule protocol header (RFC 9297), then the
	// datagrams are relayed until either side ends or a limit is reached.
	fw := flushOnHeader{w}
	fw.Header().Set(http3.CapsuleProtocolHeader, "?1")
	fw.WriteHeader(http.StatusOK)
	ev.Status = http.StatusOK
	h.Logger.RegisterWithLevel(utils.INFO, pr.Target, "CONNECT-UDP", http.StatusOK)

	str := fw.HTTPStream()
	th, release := utils.AcquireThrottle(throttleKey(ev, r), conf.Limit)
	defer release()
	lim := udpLimits{
		idle:     idleTimeout(conf),
		maxTime:  maxTunnel(conf),
		throttle: th,
	}
	counts := relayUDP(u.ctx, str, conn, lim)
	ev.BytesUp, ev.BytesDown = counts.up, counts.down
}

// flushOnHeader sends the response header as soon as it is written. The HTTP/3
// response writer buffers the header until the first flush, and a successful
// CONNECT-UDP response has no body, so without this the client would wait
// forever for the 200. It keeps the http3.HTTPStreamer that masque-go needs.
type flushOnHeader struct {
	http.ResponseWriter
}

func (f flushOnHeader) WriteHeader(code int) {
	f.ResponseWriter.WriteHeader(code)
	if fl, ok := f.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (f flushOnHeader) HTTPStream() *http3.Stream {
	return f.ResponseWriter.(http3.HTTPStreamer).HTTPStream()
}

// dialUDPApproved opens a UDP socket to the first approved address that accepts it.
func dialUDPApproved(ips []net.IP, port int) (*net.UDPConn, error) {
	if len(ips) == 0 {
		return nil, errors.New("no approved address to connect to")
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
