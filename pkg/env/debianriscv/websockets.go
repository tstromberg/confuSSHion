package debianriscv

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// WebSocket is how one web daemon's listening port shows in ss, netstat,
// lsof, and fuser on a Linux persona. Debian-family siblings share it.
type WebSocket struct {
	Addr     string // bound address: 0.0.0.0, :: (dual-stack), [::] (IPv6 only), or a host address
	Listener webapp.Listener
	Backlog  int
	FD       int
}

func (s WebSocket) port() string { return strconv.Itoa(s.Listener.Port) }

// dualStack reports whether the socket is an IPv6 wildcard taking IPv4 too.
func (s WebSocket) dualStack() bool { return s.Addr == "::" }

// SSLine returns the socket's line in ss -tlnp output.
func (s WebSocket) SSLine() string {
	local, peer := s.Addr+":"+s.port(), "0.0.0.0:*"
	switch {
	case s.dualStack():
		local, peer = "*:"+s.port(), "*:*"
	case s.Addr == "[::]":
		peer = "[::]:*"
	default:
	}
	d := s.Listener.Daemon
	return fmt.Sprintf("tcp   LISTEN 0      %-6d %-19s %-17s users:((%q,pid=%d,fd=%d))\n", s.Backlog, local, peer, d.Comm, d.PID, s.FD)
}

// NetstatLine returns the socket's line in netstat -tlnp output, whose
// program column holds at most 19 characters.
func (s WebSocket) NetstatLine() string {
	proto, local, peer := "tcp", s.Addr+":"+s.port(), "0.0.0.0:*"
	if s.dualStack() || s.Addr == "[::]" {
		proto, local, peer = "tcp6", ":::"+s.port(), ":::*"
	}
	prog := strconv.Itoa(s.Listener.Daemon.PID) + "/" + s.Listener.Daemon.Comm
	if len(prog) > 19 {
		prog = prog[:19]
	}
	return fmt.Sprintf("%-5s      0      0 %-23s %-23s LISTEN      %s\n", proto, local, peer, prog)
}

// PortListener returns the socket as lsof and fuser list it; lsof's
// command column holds nine characters.
func (s WebSocket) PortListener() solaris11.PortListener {
	addr := s.Addr + ":" + s.port()
	if s.Addr == "0.0.0.0" || s.Addr == "[::]" || s.dualStack() {
		addr = "*:" + s.port()
	}
	d := s.Listener.Daemon
	cmd := d.Comm
	if len(cmd) > 9 {
		cmd = cmd[:9]
	}
	return solaris11.PortListener{Command: strings.TrimSpace(cmd), User: d.User, Proto: "TCP", Addr: addr, Port: s.Listener.Port, PID: d.PID}
}

// PortListeners returns socks as lsof and fuser list them.
func PortListeners(socks []WebSocket) []solaris11.PortListener {
	out := make([]solaris11.PortListener, len(socks))
	for i := range socks {
		out[i] = socks[i].PortListener()
	}
	return out
}

// DaemonStat returns a web daemon's ps state: threaded servers show l, and
// Apache's parent leads its session while its threaded workers do not.
func DaemonStat(d webapp.Daemon) string {
	switch {
	case d.Comm == "postgres" || d.Comm == "postmaster": // single-threaded; each backend leads a session
		return "Ss"
	case d.Comm == "sleep":
		return "S"
	case d.Comm == "httpd-prefork" || d.Comm == "httpd":
		if d.PPID == 1 {
			return "Ss"
		}
		return "S"
	case d.Comm == "nginx" || strings.HasPrefix(d.Comm, "php-fpm"): // single-threaded, like their workers
		if d.PPID == 1 {
			return "Ss"
		}
		return "S"
	case d.Comm == "containerd-shim":
		return "Sl"
	case d.App == "docker" && d.PPID != 1: // a container's first process leads its session
		return "Ssl"
	case d.PPID != 1:
		return "Sl"
	case d.Comm == "apache2":
		return "Ss"
	default:
		return "Ssl"
	}
}

// EnableApacheSite links sites-enabled/name.conf to sites-available, as
// a2ensite does.
func EnableApacheSite(nodes map[string]*vfs.Node, name string, mtime time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: mtime}
	f.Link("/etc/apache2/sites-enabled/"+name+".conf", "../sites-available/"+name+".conf")
}

// DefaultApachePage returns an abbreviated "It works" page the distribution's
// apache2 package installs as /var/www/html/index.html.
func DefaultApachePage(distro string) string {
	return `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <title>Apache2 ` + distro + ` Default Page: It works</title>
  </head>
  <body>
    <div class="main_page">
      <div class="page_header floating_element">
        <span class="floating_element">Apache2 ` + distro + ` Default Page</span>
      </div>
      <div class="content_section floating_element">
        <div class="section_header section_header_red">
          <div id="about"></div>
          It works!
        </div>
        <div class="content_section_text">
          <p>
                This is the default welcome page used to test the correct
                operation of the Apache2 server after installation on ` + distro + ` systems.
                If you can read this page, it means that the Apache HTTP server installed at
                this site is working properly. You should <b>replace this file</b> (located at
                <tt>/var/www/html/index.html</tt>) before continuing to operate your HTTP server.
          </p>
        </div>
      </div>
    </div>
  </body>
</html>
`
}
