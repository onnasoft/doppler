package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
)

// writeCert writes a self-signed certificate for names to dir and returns its paths.
func writeCert(t *testing.T, dir string, names ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

// A real ClientHello, produced by crypto/tls, yields its server name.
func TestClientHelloSNIFromRealHandshake(t *testing.T) {
	for _, name := range []string{"vpn.example.com", "other.example.org"} {
		cli, srv := net.Pipe()
		go func() {
			c := tls.Client(cli, &tls.Config{ServerName: name, InsecureSkipVerify: true})
			c.Handshake() // blocks until the pipe closes
		}()
		br := bufio.NewReaderSize(srv, maxRecord)
		srv.SetReadDeadline(time.Now().Add(5 * time.Second))
		if got := clientHelloSNI(br); got != name {
			t.Errorf("SNI = %q, want %q", got, name)
		}
		cli.Close()
		srv.Close()
	}
}

// Bytes that are not a ClientHello, or are truncated, yield no name and no panic.
func TestClientHelloSNIRejectsGarbage(t *testing.T) {
	inputs := [][]byte{
		nil,
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
		{0x16, 0x03, 0x01, 0xff, 0xff},
	}
	for _, in := range inputs {
		br := bufio.NewReaderSize(&sliceReader{b: in}, maxRecord)
		if got := clientHelloSNI(br); got != "" {
			t.Errorf("input %x: got %q, want no name", in, got)
		}
	}
}

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.b)
	s.b = s.b[n:]
	return n, nil
}

// startEchoFallback accepts connections and reports the first bytes it receives
// on the returned channel, then echoes everything back.
func startEchoFallback(t *testing.T) (string, chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	seen := make(chan []byte, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				seen <- append([]byte(nil), buf[:n]...)
				c.Write(buf[:n])
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), seen
}

// Other names, and plain bytes, reach the fallback unchanged.
func TestVPNRouterRelaysOtherTrafficToFallback(t *testing.T) {
	fallback, seen := startEchoFallback(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "vpn.example.com")
	config.Set(config.Config{
		Mode: "vpn", PublicHost: "vpn.example.com", TLSAddr: "127.0.0.1:0",
		TLSCert: cert, TLSKey: key, Fallback: "https://" + fallback,
	})
	tlsSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })}
	conf, _ := config.GetConfig()
	r, err := ServeVPN(tlsSrv, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	addr := r.ln.Addr().String()

	// Plain bytes: relayed as they are.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hello fallback"))
	got := make([]byte, 14)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello fallback" {
		t.Fatalf("plain bytes not relayed: %q %v", got, err)
	}
	c.Close()
	if b := <-seen; string(b) != "hello fallback" {
		t.Fatalf("fallback saw %q", b)
	}

	// A ClientHello for another name: the fallback receives that same ClientHello.
	cli, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		tc := tls.Client(cli, &tls.Config{ServerName: "other.example.org", InsecureSkipVerify: true})
		tc.Handshake()
	}()
	first := <-seen
	br := bufio.NewReaderSize(&sliceReader{b: first}, maxRecord)
	if sni := clientHelloSNI(br); sni != "other.example.org" {
		t.Fatalf("fallback got SNI %q, want other.example.org", sni)
	}
	cli.Close()
}

// The proxy's name reaches the TLS server, and the handler sees the client's real address.
func TestVPNRouterServesProxyNameWithRealClientAddress(t *testing.T) {
	fallback, _ := startEchoFallback(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "vpn.example.com")
	config.Set(config.Config{
		Mode: "vpn", PublicHost: "vpn.example.com", TLSAddr: "127.0.0.1:0",
		TLSCert: cert, TLSKey: key, Fallback: "https://" + fallback,
	})
	tlsSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		w.Write([]byte(host))
	})}
	conf, _ := config.GetConfig()
	rt, err := ServeVPN(tlsSrv, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.Close() })

	pool := x509.NewCertPool()
	pemData, _ := os.ReadFile(cert)
	pool.AppendCertsFromPEM(pemData)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "vpn.example.com", RootCAs: pool},
			// Connect from 127.0.0.2, another loopback address, so the test can tell
			// the client's address apart from a proxy on 127.0.0.1.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
				return d.DialContext(ctx, network, rt.ln.Addr().String())
			},
		},
	}
	resp, err := client.Get("https://vpn.example.com/")
	if err != nil {
		t.Fatalf("request through the router: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "127.0.0.2" {
		t.Fatalf("status %d body %q, want 200 and the client address 127.0.0.2", resp.StatusCode, body)
	}
}
