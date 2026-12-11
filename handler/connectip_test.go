package handler

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/crypto/bcrypt"
)

// fakeTUN stands in for the server's TUN device. Packets the test puts in
// fromKernel are read by the proxy; packets the proxy writes appear in toKernel.
type fakeTUN struct {
	fromKernel chan []byte
	toKernel   chan []byte
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{fromKernel: make(chan []byte, 64), toKernel: make(chan []byte, 64)}
}

func (f *fakeTUN) Read(b []byte) (int, error) {
	pkt, ok := <-f.fromKernel
	if !ok {
		return 0, io.EOF
	}
	return copy(b, pkt), nil
}

func (f *fakeTUN) Write(b []byte) (int, error) {
	f.toKernel <- append([]byte(nil), b...)
	return len(b), nil
}

// ipv4Packet returns a minimal IPv4 packet (header and 8 bytes) from src to dst.
func ipv4Packet(src, dst netip.Addr) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = 17
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(p[20:22], 1000)
	binary.BigEndian.PutUint16(p[22:24], 2000)
	binary.BigEndian.PutUint16(p[24:26], 8)
	return p
}

// startConnectIP serves CONNECT-IP on a local HTTP/3 listener with the given
// pool and fake device. It returns the template and a dialer for clients.
func startConnectIP(t *testing.T, conf config.Config, pool netip.Prefix, dev io.ReadWriter) (string, func(hdr http.Header) (*connectip.Conn, *http.Response, error)) {
	t.Helper()
	config.Set(conf)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	template := "https://proxy.test:" + port + ConnectIPPath

	ip, err := NewIPProxy(NewProxy(http.NotFoundHandler()), template, pool, dev)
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
		Handler:         ip,
	}
	go srv.Serve(pc)
	t.Cleanup(func() {
		ip.Close()
		srv.Close()
	})

	tmpl := uritemplate.MustNew(template)
	dial := func(hdr http.Header) (*connectip.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := connectip.NewRequest(ctx, tmpl)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header()[k] = v
		}
		tr := connectip.Transport{
			TLSClientConfig: &tls.Config{ServerName: "proxy.test", RootCAs: roots, NextProtos: []string{http3.NextProtoH3}},
			QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
			DialAddr: func(ctx context.Context, _ string, tlsConf *tls.Config, quicConf *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, pc.LocalAddr().String(), tlsConf, quicConf)
			},
		}
		return tr.Dial(req)
	}
	return template, dial
}

var testPool = netip.MustParsePrefix("10.66.0.0/24")

// expectNoPacket fails if a packet reaches the fake device within a short wait.
func expectNoPacket(t *testing.T, dev *fakeTUN) {
	t.Helper()
	select {
	case pkt := <-dev.toKernel:
		t.Fatalf("packet reached the device, want it dropped: % x", pkt[:20])
	case <-time.After(300 * time.Millisecond):
	}
}

// A client gets an address from the pool, its packets reach the device with
// that source, and the device's replies come back to it.
func TestConnectIPAssignsAddressAndRelays(t *testing.T) {
	dev := newFakeTUN()
	_, dial := startConnectIP(t, config.Config{ACL: config.ACL{Default: "permit"}}, testPool, dev)

	conn, rsp, err := dial(nil)
	if err != nil {
		t.Fatalf("dial: %v (status %v)", err, statusOf(rsp))
	}
	defer conn.Close()

	assigned, err := conn.ReceiveAddressAssignment(context.Background())
	if err != nil || len(assigned) != 1 {
		t.Fatalf("address assignment: %v, %v", assigned, err)
	}
	addr := assigned[0].IPPrefix.Addr()
	if !testPool.Contains(addr) || addr == testPool.Addr() || addr == testPool.Addr().Next() {
		t.Fatalf("assigned %s, want an address of %s after the server's own", addr, testPool)
	}

	// The client may send to the routes the server advertised; wait for them.
	routeCtx, cancelRoutes := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelRoutes()
	if routes, err := conn.Routes(routeCtx); err != nil || len(routes) == 0 {
		t.Fatalf("routes: %v, %v", routes, err)
	}

	// Client to the internet: the packet reaches the device.
	out := ipv4Packet(addr, netip.MustParseAddr("1.1.1.1"))
	if _, err := conn.WritePacket(out); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dev.toKernel:
		if string(got) != string(out) {
			t.Fatalf("device got a different packet")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packet did not reach the device")
	}

	// Device to the client: the reply is delivered to the owner of the address.
	reply := ipv4Packet(netip.MustParseAddr("1.1.1.1"), addr)
	dev.fromKernel <- reply
	type result struct {
		pkt []byte
		err error
	}
	got := make(chan result, 1)
	go func() {
		buf := make([]byte, 1500)
		n, err := conn.ReadPacket(buf)
		got <- result{buf[:n], err}
	}()
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatalf("read reply: %v", r.err)
		}
		// The proxy is a hop, so it decrements the TTL and fixes the header checksum.
		// Everything else must arrive unchanged.
		if len(r.pkt) != len(reply) || r.pkt[8] != reply[8]-1 ||
			string(r.pkt[12:20]) != string(reply[12:20]) || string(r.pkt[20:]) != string(reply[20:]) {
			t.Fatalf("client got a different packet:\n sent % x\n got  % x", reply[:20], r.pkt[:20])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reply did not reach the client")
	}
}

// Packets to addresses the ACL denies never reach the device. Private and
// loopback addresses are denied by block_special_ranges even when permitted,
// and in vpn mode they are always denied.
func TestConnectIPDropsDeniedDestinations(t *testing.T) {
	dev := newFakeTUN()
	_, dial := startConnectIP(t, config.Config{ACL: config.ACL{Default: "permit", BlockSpecialRanges: true}}, testPool, dev)
	conn, _, err := dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assigned, _ := conn.ReceiveAddressAssignment(context.Background())
	addr := assigned[0].IPPrefix.Addr()

	if _, err := conn.WritePacket(ipv4Packet(addr, netip.MustParseAddr("127.0.0.1"))); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, dev)
}

func TestConnectIPVPNModeDeniesIntranetEvenWhenPermitted(t *testing.T) {
	dev := newFakeTUN()
	conf := config.Config{
		Mode: "vpn",
		ACL:  config.ACL{Default: "permit", Permit: []string{"10.0.0.5"}, BlockSpecialRanges: true},
	}
	_, dial := startConnectIP(t, conf, testPool, dev)
	conn, _, err := dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assigned, _ := conn.ReceiveAddressAssignment(context.Background())
	addr := assigned[0].IPPrefix.Addr()

	if _, err := conn.WritePacket(ipv4Packet(addr, netip.MustParseAddr("10.0.0.5"))); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, dev)
}

// CONNECT-IP needs credentials when auth is enabled.
func TestConnectIPRequiresAuth(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	auth := config.Auth{Enabled: true, Users: map[string]string{"tester": string(hash)}}
	_, dial := startConnectIP(t, config.Config{ACL: config.ACL{Default: "permit"}, Auth: auth}, testPool, newFakeTUN())

	conn, rsp, err := dial(nil)
	if err == nil {
		conn.Close()
		t.Fatal("request without credentials was accepted")
	}
	if got := statusOf(rsp); got != http.StatusProxyAuthRequired {
		t.Errorf("no credentials: status = %d, want 407", got)
	}

	good := http.Header{"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("tester:correct-horse"))}}
	conn, rsp, err = dial(good)
	if err != nil {
		t.Fatalf("correct credentials: %v (status %v)", err, statusOf(rsp))
	}
	conn.Close()
}
