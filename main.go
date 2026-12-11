package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/handler"
	"github.com/onnasoft/doppler/internal/replica"
	"github.com/onnasoft/doppler/internal/utils"
	"github.com/onnasoft/doppler/server"
)

// shutdownGrace is how long in-flight requests get to finish after a stop signal.
const shutdownGrace = 5 * time.Second

func main() {
	conf, err := config.GetConfig()
	if err != nil {
		// Refuse to start with a configuration that did not load: requests would
		// otherwise fail or run with partial settings.
		log.Fatal("invalid configuration: ", err)
	}
	if errs := config.Validate(conf); len(errs) > 0 {
		log.Fatalf("invalid configuration:\n  - %s", strings.Join(errs, "\n  - "))
	}
	vpnMode := strings.EqualFold(conf.Mode, "vpn")
	if vpnMode {
		for _, e := range utils.SpecialPermits(conf.ACL.Permit) {
			log.Printf("ACL.mode is vpn: permit %q is an intranet address and has no effect", e)
		}
	}
	// stop is cancelled on SIGINT or SIGTERM and stops the background work.
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// A replica restores its saved snapshot before it listens, so it never serves
	// an older policy than the one it last accepted. Without a saved snapshot it
	// denies everything until the first sync (see config.GetConfig).
	if len(conf.Sync.Sources) > 0 {
		client, err := replica.HTTPClient(conf.Sync)
		if err != nil {
			log.Fatal("invalid sync configuration: ", err)
		}
		syncer, err := replica.New(conf.Sync, client, log.Printf)
		if err != nil {
			log.Fatal("invalid sync configuration: ", err)
		}
		if err := syncer.Restore(); err != nil {
			log.Println("replica: saved snapshot not used, denying all until synced:", err)
		}
		replica.Share(syncer)
		log.Printf("replica: syncing from %d source(s) every %ds", len(conf.Sync.Sources), conf.Sync.PollSeconds)
		go syncer.Run(stop)
	}

	var vpnRouter *server.VPNRouter
	svr, tlsSvr, proxy := server.ConfigureWithProxy()
	syncSvr := server.ConfigureSync()
	metricsSvr := server.ConfigureMetrics()
	udpSvr, udpProxy, err := server.ConfigureConnectUDP(proxy)
	if err != nil {
		log.Fatal(err)
	}

	if tlsSvr != nil {
		if conf.TLSCert == "" || conf.TLSKey == "" {
			log.Fatal("tls_addr requires both tls_cert and tls_key")
		}
		// Validate the certificate pair before starting any listener.
		if _, err := tls.LoadX509KeyPair(conf.TLSCert, conf.TLSKey); err != nil {
			log.Fatal("invalid TLS certificate/key: ", err)
		}

		if vpnMode {
			// The TLS port is shared with the fallback: the router serves the proxy
			// for public_host and relays every other connection unchanged.
			router, err := server.ServeVPN(tlsSvr, conf)
			if err != nil {
				log.Fatal(err)
			}
			vpnRouter = router
			log.Printf("vpn mode: TLS on %s for %s, other connections relayed to %s", conf.TLSAddr, conf.PublicHost, conf.Fallback)
		} else {
			tlsConn, err := net.Listen("tcp", tlsSvr.Addr)
			if err != nil {
				log.Fatal(err)
			}
			log.Println("TLS server listening on " + tlsSvr.Addr)
			go func() {
				if err := tlsSvr.ServeTLS(tlsConn, conf.TLSCert, conf.TLSKey); err != nil && err != http.ErrServerClosed {
					log.Fatal(err)
				}
			}()
		}
	}

	if syncSvr != nil {
		if conf.TLSCert == "" || conf.TLSKey == "" {
			log.Fatal("sync.listen requires both tls_cert and tls_key")
		}
		if _, err := tls.LoadX509KeyPair(conf.TLSCert, conf.TLSKey); err != nil {
			log.Fatal("invalid TLS certificate/key: ", err)
		}
		syncConn, err := net.Listen("tcp", syncSvr.Addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Println("Sync endpoints listening on " + syncSvr.Addr)
		go func() {
			if err := syncSvr.ServeTLS(syncConn, conf.TLSCert, conf.TLSKey); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
	}

	if udpSvr != nil {
		log.Println("CONNECT-UDP (HTTP/3) listening on " + udpSvr.Addr)
		go func() {
			if err := udpSvr.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
	}

	// In vpn mode the plain listener (addr) is not started: credentials are only
	// accepted over TLS, so the node serves the proxy on tls_addr alone.
	if !vpnMode {
		conn, err := net.Listen("tcp", svr.Addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Println("Server listening on " + svr.Addr)
		go func() {
			if err := svr.Serve(conn); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
	}

	if metricsSvr != nil {
		metricsConn, err := net.Listen("tcp", metricsSvr.Addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Println("Metrics listening on " + metricsSvr.Addr)
		go func() {
			if err := metricsSvr.Serve(metricsConn); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
	}

	// SIGHUP reloads the configuration file. A bad file is rejected and the
	// running configuration stays in place.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			warnings, err := config.Reload()
			if err != nil {
				log.Println("reload failed, keeping the current configuration:", err)
				continue
			}
			for _, w := range warnings {
				log.Println("reload:", w)
			}
			log.Println("configuration reloaded")
		}
	}()

	<-stop.Done()
	log.Println("shutting down: closing tunnels")

	// Tunnels are hijacked, so the HTTP shutdown does not wait for them; close them first.
	handler.CloseTunnels()
	if udpProxy != nil {
		udpProxy.Close()
	}
	if udpSvr != nil {
		udpSvr.Close()
	}
	// Replica streams never end on their own; end them so the server can stop.
	replica.CloseStreams()
	ctx, done := context.WithTimeout(context.Background(), shutdownGrace)
	defer done()
	if syncSvr != nil {
		syncSvr.Shutdown(ctx)
	}
	if metricsSvr != nil {
		metricsSvr.Shutdown(ctx)
	}
	if vpnRouter != nil {
		vpnRouter.Close()
	}
	if tlsSvr != nil {
		tlsSvr.Shutdown(ctx)
	}
	if !vpnMode {
		if err := svr.Shutdown(ctx); err != nil {
			log.Println("shutdown:", err)
		}
	}
}
