package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/handler"
	"github.com/quic-go/quic-go/http3"
)

// ConfigureConnectUDP returns the HTTP/3 server for CONNECT-UDP (RFC 9298) and
// the handler it serves, or nils when connect_udp_addr is empty. The server
// uses the TLS certificate pair from the configuration, which must already be
// validated. Close the returned handler when the service stops.
func ConfigureConnectUDP(p *handler.Proxy) (*http3.Server, *handler.UDPProxy, error) {
	conf, _ := config.GetConfig()
	if conf.ConnectUDPAddr == "" {
		return nil, nil, nil
	}
	_, port, err := net.SplitHostPort(conf.ConnectUDPAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("connect_udp_addr: %w", err)
	}

	// Clients build the URI from public_host and the listening port; the
	// template's host and port must match the :authority they send.
	template := fmt.Sprintf("https://%s/.well-known/masque/udp/{target_host}/{target_port}/",
		net.JoinHostPort(conf.PublicHost, port))
	udp, err := handler.NewUDPProxy(p, template)
	if err != nil {
		return nil, nil, fmt.Errorf("connect_udp template: %w", err)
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
		// RFC 9297 datagrams carry the UDP payloads of each CONNECT-UDP request.
		EnableDatagrams: true,
		Handler:         udp,
		IdleTimeout:     time.Duration(conf.IdleTimeout) * time.Second,
	}
	return srv, udp, nil
}
