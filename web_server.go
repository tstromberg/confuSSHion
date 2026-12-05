package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/webtrap"
)

// startWebDecoy serves the web decoy over HTTP on httpPort and over HTTPS on
// httpsPort (0 disables either), using the systemd-passed listener for a port
// when there is one. The decoy answers as whatever the active persona runs:
// Metabase on personas that have it, otherwise the Netlink GPON router UI.
func startWebDecoy(ctx context.Context, h *holodeck.Holodeck, host string, httpPort, httpsPort int, httpLn, httpsLn net.Listener) {
	handler := webtrap.NewNetlinkGPON(h)
	serve := func(port int, ln net.Listener, tlsCfg *tls.Config) {
		if port <= 0 && ln == nil {
			return
		}
		srv := &http.Server{
			Addr:              net.JoinHostPort(host, strconv.Itoa(port)),
			Handler:           handler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0), // TLS handshake noise from scanners
		}
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx) //nolint:errcheck // best-effort shutdown
		}()
		go func() {
			var err error
			if ln == nil {
				if ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", srv.Addr); err != nil {
					log.Printf("web decoy: %v", err)
					return
				}
			}
			scheme := "http"
			if tlsCfg != nil {
				scheme = "https"
				ln = tls.NewListener(ln, tlsCfg)
			}
			log.Printf("Listening on %s for %s decoy traffic...", ln.Addr(), scheme)
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("%s decoy server error: %v", scheme, err)
			}
		}()
	}
	serve(httpPort, httpLn, nil)
	serve(httpsPort, httpsLn, personaTLSConfig(h))
}

// personaTLSConfig presents a self-signed certificate for the active
// persona's hostname, as a freshly installed server would, minting one the
// first time each persona is seen.
func personaTLSConfig(h *holodeck.Holodeck) *tls.Config {
	var mu sync.Mutex
	certs := map[string]*tls.Certificate{} // by hostname; personas are few
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			host, _, _ := h.PersonaSummary()
			mu.Lock()
			defer mu.Unlock()
			if c, ok := certs[host]; ok {
				return c, nil
			}
			cfg, err := webtrap.SelfSignedTLSConfig(host)
			if err != nil {
				return nil, err
			}
			certs[host] = &cfg.Certificates[0]
			return certs[host], nil
		},
	}
}
