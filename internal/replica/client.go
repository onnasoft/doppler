package replica

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/onnasoft/doppler/config"
)

// requestTimeout bounds one attempt to fetch a snapshot.
const requestTimeout = 15 * time.Second

// HTTPClient returns the client a replica uses to reach its sources.
//
// With sync.ca_file set, only the certificates in that file are trusted, so a
// master with a self-signed certificate works without touching the system
// store. Without it, the system roots are used.
func HTTPClient(c config.Sync) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		data, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("sync.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("sync.ca_file: no PEM certificate found in %s", c.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	return &http.Client{Timeout: requestTimeout, Transport: tr}, nil
}
