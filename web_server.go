package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/webtrap"
)

// parseWebPorts maps each decoy listen port to the persona port it serves.
// --web-port and --web-tls-port keep their meaning: the persona's port 80
// and 443. --web-ports lists more, each PORT or LISTEN:PERSONA.
func parseWebPorts(httpPort, httpsPort int, list string) (map[int]int, error) {
	ports := map[int]int{}
	add := func(listen, persona int) error {
		if listen <= 0 || listen > 65535 || persona <= 0 || persona > 65535 {
			return fmt.Errorf("invalid web port %d:%d", listen, persona)
		}
		if _, dup := ports[listen]; dup {
			return fmt.Errorf("web port %d given twice", listen)
		}
		ports[listen] = persona
		return nil
	}
	if httpPort > 0 {
		if err := add(httpPort, 80); err != nil {
			return nil, err
		}
	}
	if httpsPort > 0 {
		if err := add(httpsPort, 443); err != nil {
			return nil, err
		}
	}
	for item := range strings.SplitSeq(list, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		l, p, mapped := strings.Cut(item, ":")
		listen, err := strconv.Atoi(l)
		if err != nil {
			return nil, fmt.Errorf("web port %q: %w", item, err)
		}
		persona := listen
		if mapped {
			if persona, err = strconv.Atoi(p); err != nil {
				return nil, fmt.Errorf("web port %q: %w", item, err)
			}
		}
		if err := add(listen, persona); err != nil {
			return nil, err
		}
	}
	return ports, nil
}

// startWebDecoy serves, on each listen port in ports, whatever web
// application the active persona runs on the port it maps to, using the
// systemd-passed listener for a port when there is one. The package URLs of
// what requests fetch, such as pulled images, go to onPackage if it is set.
func startWebDecoy(
	ctx context.Context, h *holodeck.Holodeck, onPackage func(string), host string, ports map[int]int, lns map[int]net.Listener, certDir string,
) {
	tlsCfg := personaTLSConfig(h, certDir)
	for listen, persona := range ports {
		go func() {
			ln := lns[listen]
			if ln == nil {
				var err error
				if ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(listen))); err != nil {
					log.Printf("web decoy: %v", err)
					return
				}
			}
			log.Printf("Listening on %s for web decoy traffic (persona port %d)...", ln.Addr(), persona)
			srv := &webtrap.Server{Runner: h, OnPackage: onPackage, Port: persona}
			if err := srv.Serve(ctx, ln, tlsCfg); err != nil {
				log.Printf("web decoy on %s: %v", ln.Addr(), err)
			}
		}()
	}
}

// personaTLSConfig presents, for the active persona's hostname, the
// keytool-made certificate a Java server's admin would have installed. Each
// is created once and kept in certDir, so restarts present the same one.
func personaTLSConfig(h *holodeck.Holodeck, certDir string) *tls.Config {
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
			name := strings.Map(func(r rune) rune {
				if r == '-' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
					return r
				}
				return '_'
			}, host)
			c, err := webtrap.KeytoolCertificate(filepath.Join(certDir, "web_tls_"+name+".pem"), host, time.Now().AddDate(0, 0, -61))
			if err != nil {
				log.Printf("web decoy certificate for %s: %v", host, err)
				return nil, err
			}
			certs[host] = c
			return c, nil
		},
	}
}
