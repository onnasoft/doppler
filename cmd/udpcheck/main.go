// Command udpcheck is the CONNECT-UDP client used by test/containers/run.sh. It
// opens one tunnel through a node, sends a datagram to the target, and prints
// what it got, one key=value per line:
//
//	status=<HTTP status of the tunnel request>
//	echo=ok|fail        (only when the tunnel opened)
//
// It exits 0 only when the tunnel opened and the datagram came back.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func main() {
	ca := flag.String("ca", "", "PEM file with the CA that signed the node's certificate")
	server := flag.String("server", "", "node host:port, for example node.example:443")
	target := flag.String("target", "", "destination host:port")
	auth := flag.String("auth", "", "user:password, sent as Proxy-Authorization (optional)")
	flag.Parse()
	if *ca == "" || *server == "" || *target == "" {
		fmt.Fprintln(os.Stderr, "usage: udpcheck -ca FILE -server HOST:PORT -target HOST:PORT [-auth USER:PASS]")
		os.Exit(2)
	}
	os.Exit(run(*ca, *server, *target, *auth))
}

func run(caFile, server, target, auth string) int {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		fmt.Println("error=", err)
		return 2
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		fmt.Println("error=", err)
		return 2
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fmt.Println("error= no certificate in", caFile)
		return 2
	}

	tmpl := uritemplate.MustNew("https://" + server + "/.well-known/masque/udp/{target_host}/{target_port}/")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := masque.NewRequest(ctx, tmpl, target)
	if err != nil {
		fmt.Println("error=", err)
		return 2
	}
	if auth != "" {
		req.Header().Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}

	tr := masque.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: host,
			RootCAs:    roots,
			NextProtos: []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
	}
	conn, rsp, err := tr.Dial(req)
	if err != nil {
		fmt.Printf("status=%d\n", statusOf(rsp))
		fmt.Println("error=", err)
		return 1
	}
	defer conn.Close()
	fmt.Printf("status=%d\n", rsp.StatusCode)

	payload := []byte("udp check payload")
	if _, err := conn.WriteTo(payload, nil); err != nil {
		fmt.Println("echo=fail")
		fmt.Println("error=", err)
		return 1
	}
	buf := make([]byte, 1500)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != string(payload) {
		fmt.Println("echo=fail")
		if err != nil {
			fmt.Println("error=", err)
		}
		return 1
	}
	fmt.Println("echo=ok")
	return 0
}

func statusOf(rsp *http.Response) int {
	if rsp == nil {
		return 0
	}
	return rsp.StatusCode
}
