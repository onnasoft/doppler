package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/crypto/bcrypt"
)

// selfSignedCert returns a certificate for "proxy.test" and 127.0.0.1, valid for an hour.
func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxy.test"},
		DNSNames:     []string{"proxy.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startConnectUDP starts an HTTP/3 server with the CONNECT-UDP handler on a
// local UDP port. It returns the template clients must use, and a function that
// dials a proxied connection to target with the given headers.
func startConnectUDP(t *testing.T, acl config.ACL, auth config.Auth) (string, func(target string, hdr http.Header) (*masque.Conn, *http.Response, error)) {
	t.Helper()
	return startConnectUDPConf(t, config.Config{Logger: false, ACL: acl, Auth: auth})
}

// startConnectUDPConf is startConnectUDP with the whole configuration given, so
// a test can set the tunnel limits.
func startConnectUDPConf(t *testing.T, conf config.Config) (string, func(target string, hdr http.Header) (*masque.Conn, *http.Response, error)) {
	t.Helper()
	config.Set(conf)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	template := "https://proxy.test:" + port + "/.well-known/masque/udp/{target_host}/{target_port}/"

	udp, err := NewUDPProxy(NewProxy(http.NotFoundHandler()), template)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSignedCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	srv := &http3.Server{
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		EnableDatagrams: true,
		Handler:         udp,
	}
	go srv.Serve(pc)
	t.Cleanup(func() {
		udp.Close()
		srv.Close()
	})

	tmpl := uritemplate.MustNew(template)
	dial := func(target string, hdr http.Header) (*masque.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := masque.NewRequest(ctx, tmpl, target)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header()[k] = v
		}
		tr := masque.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: "proxy.test",
				RootCAs:    roots,
				NextProtos: []string{http3.NextProtoH3},
			},
			QUICConfig: &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
			// The template host is a name the test cannot resolve, so the QUIC
			// connection goes to the local listener instead.
			DialAddr: func(ctx context.Context, _ string, tlsConf *tls.Config, quicConf *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, pc.LocalAddr().String(), tlsConf, quicConf)
			},
		}
		return tr.Dial(req)
	}
	return template, dial
}

// echoUDP starts a UDP server that sends every datagram back to its sender.
func echoUDP(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// A datagram sent through CONNECT-UDP reaches the target and comes back.
func TestConnectUDPRelaysDatagram(t *testing.T) {
	echo := echoUDP(t)
	_, dial := startConnectUDP(t, config.ACL{Default: "block", Permit: []string{"127.0.0.1"}}, config.Auth{})

	conn, rsp, err := dial(echo.String(), nil)
	if err != nil {
		t.Fatalf("dial: %v (status %v)", err, statusOf(rsp))
	}
	defer conn.Close()

	payload := []byte("hello over connect-udp")
	if _, err := conn.WriteTo(payload, nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Errorf("echo = %q, want %q", buf[:n], payload)
	}
}

// A target the ACL blocks is refused before any datagram is sent.
func TestConnectUDPBlockedTarget(t *testing.T) {
	echo := echoUDP(t)
	_, dial := startConnectUDP(t, config.ACL{Default: "block"}, config.Auth{})

	conn, rsp, err := dial(echo.String(), nil)
	if err == nil {
		conn.Close()
		t.Fatal("blocked target was accepted")
	}
	if got := statusOf(rsp); got != http.StatusForbidden {
		t.Errorf("status = %d, want 403", got)
	}
}

// With auth enabled, a request without credentials gets 407, and the right
// credentials are accepted.
func TestConnectUDPRequiresAuth(t *testing.T) {
	echo := echoUDP(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	auth := config.Auth{Enabled: true, Users: map[string]string{"tester": string(hash)}}
	_, dial := startConnectUDP(t, config.ACL{Default: "permit"}, auth)

	conn, rsp, err := dial(echo.String(), nil)
	if err == nil {
		conn.Close()
		t.Fatal("request without credentials was accepted")
	}
	if got := statusOf(rsp); got != http.StatusProxyAuthRequired {
		t.Errorf("no credentials: status = %d, want 407", got)
	}

	bad := http.Header{"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("tester:wrong-password"))}}
	conn, rsp, err = dial(echo.String(), bad)
	if err == nil {
		conn.Close()
		t.Fatal("wrong password was accepted")
	}
	if got := statusOf(rsp); got != http.StatusProxyAuthRequired {
		t.Errorf("wrong password: status = %d, want 407", got)
	}

	good := http.Header{"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("tester:correct-horse"))}}
	conn, rsp, err = dial(echo.String(), good)
	if err != nil {
		t.Fatalf("valid credentials refused: %v (status %v)", err, statusOf(rsp))
	}
	conn.Close()
}

func statusOf(rsp *http.Response) int {
	if rsp == nil {
		return 0
	}
	return rsp.StatusCode
}

// A flow with no traffic is closed after idle_timeout, and the client sees the end.
func TestConnectUDPIdleTimeoutClosesFlow(t *testing.T) {
	echo := echoUDP(t)
	_, dial := startConnectUDPConf(t, config.Config{
		ACL:         config.ACL{Default: "block", Permit: []string{"127.0.0.1"}},
		IdleTimeout: 1,
	})

	conn, rsp, err := dial(echo.String(), nil)
	if err != nil {
		t.Fatalf("dial: %v (status %v)", err, statusOf(rsp))
	}
	defer conn.Close()

	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	if _, _, err := conn.ReadFrom(make([]byte, 1500)); err == nil {
		t.Fatal("expected the idle flow to end")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("idle flow ended after %v, want about 1s", elapsed)
	}
}

// A flow is closed at max_tunnel_seconds even while it keeps carrying traffic.
func TestConnectUDPMaxTunnelClosesActiveFlow(t *testing.T) {
	echo := echoUDP(t)
	_, dial := startConnectUDPConf(t, config.Config{
		ACL:              config.ACL{Default: "block", Permit: []string{"127.0.0.1"}},
		IdleTimeout:      30,
		MaxTunnelSeconds: 1,
	})

	conn, rsp, err := dial(echo.String(), nil)
	if err != nil {
		t.Fatalf("dial: %v (status %v)", err, statusOf(rsp))
	}
	defer conn.Close()

	start := time.Now()
	buf := make([]byte, 1500)
	for time.Since(start) < 6*time.Second {
		if _, err := conn.WriteTo([]byte("tick"), nil); err != nil {
			break
		}
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		conn.ReadFrom(buf)
		time.Sleep(100 * time.Millisecond)
	}
	elapsed := time.Since(start)
	if elapsed >= 5*time.Second {
		t.Fatalf("active flow kept running for %v, want it closed at about 1s", elapsed)
	}
}
