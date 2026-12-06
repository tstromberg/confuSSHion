package main

import (
	"context"
	"errors"
	"log"
	"net"
	"path"
	"strconv"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/styx"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"k8s.io/klog/v2"
)

// maxStyxConns bounds the Styx decoy's concurrent connections.
const maxStyxConns = 64

// startStyxDecoy serves the active persona's Styx export, if it runs one,
// on port (or the systemd-passed listener ln). Connections while a persona
// without one is active are closed, as a closed port would.
func startStyxDecoy(ctx context.Context, h *holodeck.Holodeck, host string, port int, ln net.Listener) {
	if ln == nil && port <= 0 {
		return
	}
	if ln == nil {
		var err error
		if ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
			log.Printf("Styx decoy: %v", err)
			return
		}
	}
	log.Printf("Listening on %s for Styx decoy traffic (persona port %d)...", ln.Addr(), styx.Port)
	go func() {
		<-ctx.Done()
		_ = ln.Close() //nolint:errcheck // shutting down
	}()
	go func() {
		slots := make(chan struct{}, maxStyxConns)
		for {
			nc, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				klog.Warningf("styx accept: %v", err)
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				klog.Warningf("styx connection from %s refused: %d connections open", nc.RemoteAddr(), maxStyxConns)
				_ = nc.Close() //nolint:errcheck // refusing
				continue
			}
			go func() {
				defer func() { <-slots }()
				serveStyx(ctx, h, nc)
			}()
		}
	}()
}

// serveStyx serves one connection the active persona's export, read-only,
// from the remote address's VFS overlay, and records its messages as one
// session.
func serveStyx(ctx context.Context, h *holodeck.Holodeck, nc net.Conn) {
	defer nc.Close() //nolint:errcheck // the connection is done
	host, ok := h.Persona().(styx.Host)
	if !ok {
		klog.V(1).Infof("styx connection from %s closed: persona exports no Styx", nc.RemoteAddr())
		return
	}
	exp := host.StyxExport()
	remote, local := nc.RemoteAddr().String(), nc.LocalAddr().String()
	fsys := h.OverlayFS(ctx, remote, exp.User)
	if fsys == nil {
		return
	}
	klog.Infof("styx connection from=%s local=%s", remote, local)
	sess := styx.Serve(ctx, nc, styxFS{fsys}, exp.Root)
	klog.Infof("styx connection from=%s closed version=%q uname=%q aname=%q messages=%d",
		remote, sess.Version, sess.Uname, sess.Aname, sess.Messages)
	if sess.Messages == 0 {
		return
	}
	login := "Tattach " + sess.Uname
	if sess.Aname != "" {
		login += " " + sess.Aname
	}
	if sess.Uname == "" {
		login = "Tversion " + sess.Version
	}
	h.Exec(context.WithoutCancel(ctx), &holodeck.ExecRequest{
		RemoteAddr: remote, LocalAddr: local, User: exp.User, AuthMethod: "styx/" + sess.Uname,
		ClientVersion: sess.Version, LoginCommand: login, HTTPExchange: sess.Transcript, ExchangeKind: "styx",
	})
}

// styxFS reads a VFS for the Styx server.
type styxFS struct{ fsys *vfs.FS }

func (s styxFS) Stat(name string) (styx.Info, error) {
	n, err := s.fsys.Stat(path.Clean(name))
	if err != nil {
		return styx.Info{}, err
	}
	return styx.Info{Mode: n.Mode, Size: n.Size, Owner: n.Owner, Group: n.Group, MTime: n.MTime}, nil
}

func (s styxFS) ReadDir(name string) ([]string, error) { return s.fsys.ReadDir(path.Clean(name)) }

func (s styxFS) ReadFile(name string) ([]byte, error) { return s.fsys.ReadFile(path.Clean(name)) }
