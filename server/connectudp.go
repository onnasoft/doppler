package server

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/handler"
	"github.com/onnasoft/doppler/internal/tun"
	"github.com/quic-go/quic-go/http3"
)

// ConfigureConnectUDP returns the HTTP/3 server for CONNECT-UDP (RFC 9298) and
// CONNECT-IP (RFC 9484), and a closer for what it started. It returns nils when
// connect_udp_addr is empty. CONNECT-IP is added when connect_ip_pool is set,
// and then the TUN device named by tun_name is opened, which needs
// CAP_NET_ADMIN. The TLS certificate pair must already be validated.
func ConfigureConnectUDP(p *handler.Proxy) (*http3.Server, io.Closer, error) {
	conf, _ := config.GetConfig()
	if conf.ConnectUDPAddr == "" {
		return nil, nil, nil
	}
	_, port, err := net.SplitHostPort(conf.ConnectUDPAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("connect_udp_addr: %w", err)
	}
	authority := net.JoinHostPort(conf.PublicHost, port)

	// Clients build the URI from public_host and the listening port; the
	// template's host and port must match the :authority they send.
	template := fmt.Sprintf("https://%s/.well-known/masque/udp/{target_host}/{target_port}/", authority)
	udp, err := handler.NewUDPProxy(p, template)
	if err != nil {
		return nil, nil, fmt.Errorf("connect_udp template: %w", err)
	}
	closers := []io.Closer{udp}
	var handlerIP http.Handler

	if conf.ConnectIPPool != "" {
		pool, err := netip.ParsePrefix(conf.ConnectIPPool)
		if err != nil {
			return nil, nil, fmt.Errorf("connect_ip_pool: %w", err)
		}
		dev, err := tun.Open(conf.TunName)
		if err != nil {
			return nil, nil, err
		}
		ipTemplate := fmt.Sprintf("https://%s%s", authority, handler.ConnectIPPath)
		ip, err := handler.NewIPProxy(p, ipTemplate, pool, dev)
		if err != nil {
			dev.Close()
			return nil, nil, fmt.Errorf("connect_ip template: %w", err)
		}
		closers = append(closers, ip, dev)
		handlerIP = ip
	}

	cert, err := tls.LoadX509KeyPair(conf.TLSCert, conf.TLSKey)
	if err != nil {
		return nil, nil, fmt.Errorf("connect_udp_addr: %w", err)
	}
	srv := &http3.Server{
		Addr: conf.ConnectUDPAddr,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
		}),
		// RFC 9297 datagrams carry the payloads of both CONNECT-UDP and CONNECT-IP.
		EnableDatagrams: true,
		Handler:         connectMux{udp: udp, ip: handlerIP},
		IdleTimeout:     time.Duration(conf.IdleTimeout) * time.Second,
	}
	return srv, multiCloser(closers), nil
}

// connectMux sends CONNECT-IP requests to the IP handler and everything else to
// the UDP handler. ip is nil when CONNECT-IP is disabled.
type connectMux struct {
	udp, ip http.Handler
}

func (m connectMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.ip != nil && strings.HasPrefix(r.URL.Path, handler.ConnectIPPath) {
		m.ip.ServeHTTP(w, r)
		return
	}
	m.udp.ServeHTTP(w, r)
}

// multiCloser closes every closer, returning the first error.
type multiCloser []io.Closer

func (m multiCloser) Close() error {
	var first error
	for _, c := range m {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
