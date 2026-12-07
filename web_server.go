package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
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

type activeWebPort struct {
	ln     net.Listener
	cancel context.CancelFunc
	done   chan struct{}
}

// webDecoy manages web decoy listeners across startup and live persona
// rotations. Pre-bound systemd sockets stay armed across rotations (dropping
// connections when the active persona has no app on that port), while ports
// bound directly by this process are only opened when the active persona
// serves an application on them and closed when it rotates away.
type webDecoy struct {
	h              *holodeck.Holodeck
	onPackage      func(string)
	tlsCfg         *tls.Config
	ports          map[int]int           // listen port -> persona port
	systemd        map[int]net.Listener  // pre-bound sockets (owned for lifetime)
	active         map[int]activeWebPort // dynamically bound listeners
	host           string
	mu             sync.Mutex
	deviceFixtures bool
	closed         bool
}

// startWebDecoy serves, on each listen port in ports, whatever web
// application the active persona runs on the port it maps to, using the
// systemd-passed listener for a port when there is one. Ports without a
// systemd-passed listener are only bound while the active persona actually
// serves an application on the mapped persona port. The package URLs of what
// requests fetch, such as pulled images, go to onPackage if it is set.
func startWebDecoy(
	ctx context.Context, h *holodeck.Holodeck, onPackage func(string), host string,
	ports map[int]int, lns map[int]net.Listener, certDir string, deviceFixtures bool,
) *webDecoy {
	wd := &webDecoy{
		h:              h,
		onPackage:      onPackage,
		tlsCfg:         personaTLSConfig(h, certDir),
		host:           host,
		ports:          maps.Clone(ports),
		systemd:        maps.Clone(lns),
		active:         map[int]activeWebPort{},
		deviceFixtures: deviceFixtures,
	}
	for _, listen := range slices.Sorted(maps.Keys(wd.ports)) {
		ln := wd.systemd[listen]
		if ln == nil {
			continue
		}
		personaPort := wd.ports[listen]
		go func() {
			log.Printf("Listening on %s for web decoy traffic (persona port %d)...", ln.Addr(), personaPort)
			srv := &webtrap.Server{Runner: h, OnPackage: onPackage, Port: personaPort, DeviceFixtures: wd.deviceFixtures}
			if err := srv.Serve(ctx, ln, wd.tlsCfg); err != nil {
				log.Printf("web decoy on %s: %v", ln.Addr(), err)
			}
		}()
	}
	wd.syncPersona(ctx, h.Persona())
	return wd
}

func personaHasWebPort(persona env.Persona, port int) bool {
	host, ok := persona.(webapp.Host)
	if !ok {
		return false
	}
	_, found := webapp.SiteAt(host, port)
	return found
}

// syncPersona opens dynamically bound web decoy ports that persona serves and
// closes those that persona does not serve.
func (wd *webDecoy) syncPersona(ctx context.Context, persona env.Persona) {
	if wd == nil {
		return
	}
	personaName := ""
	if persona != nil {
		personaName = persona.Info().Name
	}

	var toStop []activeWebPort
	wd.mu.Lock()
	if wd.closed {
		wd.mu.Unlock()
		return
	}
	for _, listen := range slices.Sorted(maps.Keys(wd.ports)) {
		if wd.systemd[listen] != nil {
			continue
		}
		personaPort := wd.ports[listen]
		want := personaHasWebPort(persona, personaPort)
		cur, running := wd.active[listen]
		switch {
		case want && running:
			continue
		case want && !running:
			ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(wd.host, strconv.Itoa(listen)))
			if err != nil {
				log.Printf("web decoy port %d (persona port %d): %v", listen, personaPort, err)
				continue
			}
			portCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			wd.active[listen] = activeWebPort{ln: ln, cancel: cancel, done: done}
			go func() {
				defer close(done)
				log.Printf("Listening on %s for web decoy traffic (persona port %d)...", ln.Addr(), personaPort)
				srv := &webtrap.Server{Runner: wd.h, OnPackage: wd.onPackage, Port: personaPort, DeviceFixtures: wd.deviceFixtures}
				if err := srv.Serve(portCtx, ln, wd.tlsCfg); err != nil {
					log.Printf("web decoy on %s: %v", ln.Addr(), err)
				}
			}()
		case !want && running:
			delete(wd.active, listen)
			toStop = append(toStop, cur)
			log.Printf("Stopping web decoy on %s (%s runs no service on port %d)", cur.ln.Addr(), personaName, personaPort)
		default:
			log.Printf("Web decoy port %d disabled for %s (runs no service on port %d)", listen, personaName, personaPort)
		}
	}
	wd.mu.Unlock()

	for _, ap := range toStop {
		ap.cancel()
		_ = ap.ln.Close() //nolint:errcheck // stopping unused port on persona swap
		select {
		case <-ap.done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (wd *webDecoy) close() {
	if wd == nil {
		return
	}
	wd.mu.Lock()
	wd.closed = true
	var toStop []activeWebPort
	for listen, ap := range wd.active {
		delete(wd.active, listen)
		toStop = append(toStop, ap)
	}
	wd.mu.Unlock()
	for _, ap := range toStop {
		ap.cancel()
		_ = ap.ln.Close() //nolint:errcheck // best-effort shutdown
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
