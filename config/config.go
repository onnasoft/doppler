package config

import (
	"flag"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"sync/atomic"

	"gopkg.in/yaml.v2"
)

type Credentials struct {
	User     string `yaml:"user"`
	Password string `yaml:"password"`
}

type Auth struct {
	Enabled          bool              `yaml:"enabled"`
	Users            map[string]string `yaml:"users"`
	MaxFailures      int               `yaml:"max_failures"`
	FailureWindowMin int               `yaml:"failure_window_minutes"`
	BlockMin         int               `yaml:"block_minutes"`
	Password         PasswordPolicy    `yaml:"password"`
}

// PasswordPolicy is enforced by cmd/hashpw when a new credential is created.
type PasswordPolicy struct {
	MinLength     int  `yaml:"min_length"`
	RequireUpper  bool `yaml:"require_upper"`
	RequireDigit  bool `yaml:"require_digit"`
	RequireSymbol bool `yaml:"require_symbol"`
}

type ACL struct {
	Default string   `yaml:"default"`
	Permit  []string `yaml:"permit"`
	Block   []string `yaml:"block"`
	// BlockSpecialRanges denies loopback, private, link-local and other reserved
	// addresses unless they are explicitly permitted by IP or CIDR.
	BlockSpecialRanges bool `yaml:"block_special_ranges"`
}

// Sync makes this instance a replica of a shared configuration. Sources are
// URLs that serve a signed snapshot (GET /config); every snapshot is verified
// with PublicKey before it is used. Empty Sources means no replication.
type Sync struct {
	// Listen is the address of a separate TLS listener that serves the sync
	// endpoints, GET /config and GET /config/stream, and nothing else. The proxy
	// listeners never serve them, so the sync protocol is not on the proxy's
	// ports. Empty means the endpoints are not served. Requires tls_cert and tls_key.
	Listen    string   `yaml:"listen"`
	Sources   []string `yaml:"sources"`
	PublicKey string   `yaml:"public_key"` // base64 Ed25519 public key of the master
	// PollSeconds is how often a replica asks its sources for a newer snapshot.
	PollSeconds int `yaml:"poll_seconds"`
	// Token is presented to a source as "Authorization: Bearer". Set on replicas.
	Token string `yaml:"token"`
	// CAFile is a PEM file with the certificate (or CA) of the master. When set,
	// a replica trusts only the certificates in this file for its sources, so a
	// self-signed master works without adding it to the system store.
	CAFile string `yaml:"ca_file"`
	// SnapshotFile is the signed snapshot this master serves on GET /config.
	// Empty disables the endpoint. The file is read on each request, so a new
	// snapshot is served as soon as it is written.
	SnapshotFile string `yaml:"snapshot_file"`
	// Replicas maps each replica name to the SHA-256 (hex) of its token. Only
	// these tokens may read GET /config. Remove an entry to revoke a replica.
	Replicas map[string]string `yaml:"replicas"`
	// StateFile is where a replica keeps the last snapshot it accepted, so a
	// restart resumes from it and never accepts an older version.
	StateFile string `yaml:"state_file"`
}

type Config struct {
	// Mode selects how the node behaves as a VPN:
	//   "vpn"       intranet addresses are always denied, even when permitted by
	//               IP, CIDR or name (block_special_ranges has no effect); the
	//               plain listener (addr) is not started; tls_addr serves the proxy
	//               for public_host, and any other connection is relayed unchanged
	//               to fallback.
	//   "intranet"  intranet addresses follow the normal ACL.
	//   ""          the legacy behaviour: block_special_ranges decides.
	// Mode is local to each node; it is not part of the shared configuration.
	Mode string `yaml:"mode"`
	// Fallback is the https://host:port that receives, untouched, every connection
	// in vpn mode that is not for public_host (for example the web server).
	Fallback   string `yaml:"fallback"`
	Auth       Auth   `yaml:"auth"`
	Sync       Sync   `yaml:"sync"`
	ACL        ACL    `yaml:"ACL"`
	Limit      int64  `yaml:"limit"`
	Addr       string `yaml:"addr"`
	TLSAddr    string `yaml:"tls_addr"`
	TLSCert    string `yaml:"tls_cert"`
	TLSKey     string `yaml:"tls_key"`
	PublicHost string `yaml:"public_host"` // host clients use to reach this proxy, e.g. proxy.example.com
	// ConnectUDPAddr is the UDP address of the CONNECT-UDP listener (HTTP/3 over
	// QUIC, RFC 9298). Empty disables it. Requires public_host, tls_cert and tls_key.
	// Changing it needs a restart.
	ConnectUDPAddr string `yaml:"connect_udp_addr"`

	// ConnectIPPool is the IPv4 range clients of CONNECT-IP (RFC 9484) get their
	// addresses from, for example "10.66.0.0/24". Empty disables CONNECT-IP. It is
	// served on connect_udp_addr. The first address of the range is the server's
	// own address on the TUN device, so clients get the ones after it.
	ConnectIPPool string `yaml:"connect_ip_pool"`
	// TunName is the TUN interface that carries CONNECT-IP packets. The operator
	// configures its address and routes. Requires CAP_NET_ADMIN.
	TunName      string `yaml:"tun_name"`
	PACPort      int    `yaml:"pac_port"` // port written into proxy.pac; 0 = the port of tls_addr
	Logger       bool   `yaml:"logger"`
	ReadTimeout  int    `yaml:"read_timeout"`
	WriteTimeout int    `yaml:"write_timeout"`
	IdleTimeout  int    `yaml:"idle_timeout"` // seconds without traffic before a tunnel is closed; 0 disables
	// MaxConnections caps concurrent proxied connections (tunnels and forwarded
	// requests). Extra requests get 503. 0 means no limit.
	MaxConnections int `yaml:"max_connections"`
	// MaxTunnelSeconds closes a tunnel after this many seconds, whatever its
	// activity. 0 means no limit.
	MaxTunnelSeconds int `yaml:"max_tunnel_seconds"`
	// MaxHeaderBytes bounds the size of request headers. 0 keeps the Go default (1 MB).
	MaxHeaderBytes int `yaml:"max_header_bytes"`
	// AccessLog writes one structured JSON line per proxied request to stdout.
	AccessLog bool `yaml:"access_log"`
	// DialTimeout is how long to wait when connecting to a destination, in seconds.
	DialTimeout int `yaml:"dial_timeout"`
	// MetricsAddr is a separate HTTP listener that serves /metrics only, for a
	// collector. Empty disables it.
	MetricsAddr string `yaml:"metrics_addr"`
	// MetricsAllow lists the IPs or CIDR ranges allowed to scrape /metrics.
	// Empty allows any client that can reach MetricsAddr.
	MetricsAllow []string `yaml:"metrics_allow"`
}

// current holds the active configuration. It is swapped atomically on reload,
// so readers never see a half-updated config.
var current atomic.Pointer[Config]
var configPath string = ""

func getConfigArgs() {
	dir, err := filepath.Abs(filepath.Dir(os.Args[0]))
	if err != nil {
		log.Fatal(err)
	}
	configPathDefault := path.Join(dir, "config.yml")
	flag.StringVar(&configPath, "c", configPathDefault, "config path")
	flag.Parse()
}

// PACFile returns the proxy.pac path, expected next to the config file.
func PACFile() string {
	if configPath == "" {
		getConfigArgs()
	}
	dir, err := filepath.Abs(filepath.Dir(configPath))
	if err != nil {
		return "proxy.pac"
	}
	return filepath.Join(dir, "proxy.pac")
}

// defaults returns the configuration used for every field the file does not set.
func defaults() Config {
	return Config{
		Addr:           ":4080",
		Limit:          0,
		TunName:        "doppler0",
		Logger:         true,
		ReadTimeout:    30,
		WriteTimeout:   120,
		IdleTimeout:    300,
		MaxConnections: 1024,
		AccessLog:      true,
		DialTimeout:    10,
		Sync:           Sync{PollSeconds: 60, StateFile: "/var/lib/doppler/snapshot.json"},
		MaxHeaderBytes: 16 << 10,
		Auth: Auth{
			Enabled:          false,
			Users:            make(map[string]string),
			MaxFailures:      5,
			FailureWindowMin: 15,
			BlockMin:         15,
			Password: PasswordPolicy{
				MinLength:     10,
				RequireUpper:  true,
				RequireDigit:  true,
				RequireSymbol: true,
			},
		},
		ACL: ACL{
			Default:            "permit",
			Permit:             make([]string, 0),
			Block:              make([]string, 0),
			BlockSpecialRanges: true,
		},
	}
}

// Load reads and parses the config file at path, applying defaults. It does not
// validate or store the result.
func Load(path string) (Config, error) {
	result := defaults()
	f, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer f.Close()
	buff, err := io.ReadAll(f)
	if err != nil {
		return result, err
	}
	if err := yaml.Unmarshal(buff, &result); err != nil {
		return result, err
	}
	return result, nil
}

// GetConfig returns the active configuration, loading it from the config file on
// first use.
func GetConfig() (Config, error) {
	if p := current.Load(); p != nil {
		return *p, nil
	}
	if configPath == "" {
		getConfigArgs()
	}
	c, err := Load(configPath)
	if err != nil {
		return c, err
	}
	if isReplica(c) {
		// A replica never runs the file's own shared settings: until a snapshot
		// is accepted, it denies everything.
		if c, err = denyAll(c); err != nil {
			return c, err
		}
	}
	current.Store(&c)
	return c, nil
}

// Set replaces the loaded configuration. It is meant for tests and for code
// that embeds the proxy handler.
func Set(c Config) {
	current.Store(&c)
}

// SetPath sets the config file path that PACFile and Reload use. It is meant for
// tests and for code that embeds the proxy.
func SetPath(p string) {
	configPath = p
}
