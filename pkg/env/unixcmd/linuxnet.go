package unixcmd

import (
	"context"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// ExtraListener describes a static TCP listener (such as cockpit.socket on
// port 9090) shown in ss(8) and netstat(8) alongside sshd and web daemons.
type ExtraListener struct {
	Comm    string
	PID     int
	FD      int
	Port    int
	Backlog int
	IPv6    bool
}

// LinuxNetConfig configures the shared Linux ip(8), ifconfig(8), ss(8), and
// netstat(8) commands from a single interface and daemon source of truth.
type LinuxNetConfig struct {
	Iface          string
	MAC            string
	IPv4           string
	Netmask        string
	Gateway        string
	RouteMetric    int
	Host           *Host
	SSHDPID        int
	SessionComm    string
	SessionPort    int
	ExtraListeners []ExtraListener
	Daemons        func() []webapp.Daemon
	SplitStack     func(*webapp.Daemon) bool
	IPv4Only       func(*webapp.Daemon, int) bool
	Backlog        func(*webapp.Daemon, int) int
}

// DefaultListenBacklog returns the standard listen backlog for simulated web
// and database daemons.
func DefaultListenBacklog(d *webapp.Daemon, port int) int {
	switch {
	case d.Comm == "dockerd", d.Comm == "java" && (port == 8080 || port == 8081):
		return 4096
	case d.Comm == "postgres", d.Comm == "postmaster":
		return 244
	case d.Comm == "java":
		return 50
	default:
		return 511
	}
}

// LinuxNet returns ip(8), ifconfig(8), ss(8), and netstat(8) commands backed
// by cfg.
func LinuxNet(cfg LinuxNetConfig) (ipCmd, ifconfigCmd, ssCmd, netstatCmd shell.Command) {
	if cfg.SessionComm == "" {
		cfg.SessionComm = "sshd"
	}
	if cfg.SessionPort == 0 {
		cfg.SessionPort = 51420
	}
	splitStack := cfg.SplitStack
	if splitStack == nil {
		splitStack = func(d *webapp.Daemon) bool {
			return d.Comm == "postgres" || d.Comm == "postmaster"
		}
	}
	ipv4Only := cfg.IPv4Only
	if ipv4Only == nil {
		ipv4Only = func(d *webapp.Daemon, port int) bool {
			return (d.Comm == "java" && (port == 80 || port == 443)) || splitStack(d)
		}
	}
	backlogFn := cfg.Backlog
	if backlogFn == nil {
		backlogFn = DefaultListenBacklog
	}
	listenAddr := func(d *webapp.Daemon, port int) (ssAddr, nsAddr, proto string) {
		p := strconv.Itoa(port)
		if ipv4Only(d, port) {
			return "0.0.0.0:" + p, "0.0.0.0:" + p, "tcp "
		}
		return "*:" + p, ":::" + p, "tcp6"
	}

	ipCmd = func(_ context.Context, p *shell.Proc) int {
		if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
			if cfg.RouteMetric > 0 {
				p.Printf("default via %s dev %s proto static metric %d\n", cfg.Gateway, cfg.Iface, cfg.RouteMetric)
			} else {
				p.Printf("default via %s dev %s proto static\n", cfg.Gateway, cfg.Iface)
			}
			return 0
		}
		p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
		p.Printf("2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
			"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global %s\n",
			cfg.Iface, cfg.MAC, cfg.IPv4, cfg.Iface)
		return 0
	}

	ifconfigCmd = func(_ context.Context, p *shell.Proc) int {
		p.Printf("%s: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
			"        inet %s  netmask %s\n        ether %s  (Ethernet)\n",
			cfg.Iface, cfg.IPv4, cfg.Netmask, cfg.MAC)
		return 0
	}

	ssCmd = func(_ context.Context, p *shell.Proc) int {
		listenOnly := false
		showAll := false
		for _, a := range p.Args[1:] {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
				if strings.Contains(a, "l") {
					listenOnly = true
				}
				if strings.Contains(a, "a") {
					showAll = true
				}
			}
		}
		p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
		p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=%d,fd=3))\n", cfg.SSHDPID)
		for _, ex := range cfg.ExtraListeners {
			addr, peer := "0.0.0.0:"+strconv.Itoa(ex.Port), "0.0.0.0:*"
			if ex.IPv6 {
				addr, peer = "*:"+strconv.Itoa(ex.Port), "*:*"
			}
			p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
				ex.Backlog, addr, peer, ex.Comm, ex.PID, ex.FD)
		}
		if cfg.Daemons != nil {
			ls := webapp.Listeners(webapp.SelectDaemons(cfg.Daemons(), p.Sh.FS))
			for i := range ls {
				l := &ls[i]
				addr, _, _ := listenAddr(&l.Daemon, l.Port)
				peer := "0.0.0.0:*"
				if strings.HasPrefix(addr, "*") {
					peer = "*:*"
				}
				p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
					backlogFn(&l.Daemon, l.Port), addr, peer, l.Daemon.Comm, l.Daemon.PID, 20+i)
				if splitStack(&l.Daemon) {
					fd := 20 + i
					if l.Daemon.Comm == "postmaster" {
						fd = 7
					}
					p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
						backlogFn(&l.Daemon, l.Port), "[::]:"+strconv.Itoa(l.Port), "[::]:*", l.Daemon.Comm, l.Daemon.PID, fd)
				}
			}
		}
		if !listenOnly || showAll {
			sessPID := max(p.Sh.PID-2, 1198)
			p.Printf("tcp   ESTAB  0      0      %-18s %-17s users:((\"%s\",pid=%d,fd=4))\n",
				cfg.IPv4+":22", cfg.Host.From(p)+":"+strconv.Itoa(cfg.SessionPort), cfg.SessionComm, sessPID)
		}
		return 0
	}

	netstatCmd = func(_ context.Context, p *shell.Proc) int {
		listenOnly := false
		showAll := false
		for _, a := range p.Args[1:] {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
				if strings.Contains(a, "l") {
					listenOnly = true
				}
				if strings.Contains(a, "a") {
					showAll = true
				}
			}
		}
		p.Printf("Active Internet connections (servers and established)\n")
		p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
		p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      %d/sshd\n", cfg.SSHDPID)
		for _, ex := range cfg.ExtraListeners {
			proto, addr, foreign := "tcp ", "0.0.0.0:"+strconv.Itoa(ex.Port), "0.0.0.0:*"
			if ex.IPv6 {
				proto, addr, foreign = "tcp6", ":::"+strconv.Itoa(ex.Port), ":::*"
			}
			p.Printf("%s       0      0 %-23s %-23s LISTEN      %d/%s\n", proto, addr, foreign, ex.PID, ex.Comm)
		}
		if cfg.Daemons != nil {
			ls := webapp.Listeners(webapp.SelectDaemons(cfg.Daemons(), p.Sh.FS))
			for i := range ls {
				l := &ls[i]
				_, addr, proto := listenAddr(&l.Daemon, l.Port)
				foreign := "0.0.0.0:*"
				if proto == "tcp6" {
					foreign = ":::*"
				}
				prog := l.Daemon.Comm
				if len(prog) > 18-len(strconv.Itoa(l.Daemon.PID)) {
					prog = prog[:18-len(strconv.Itoa(l.Daemon.PID))]
				}
				p.Printf("%s       0      0 %-23s %-23s LISTEN      %d/%s\n", proto, addr, foreign, l.Daemon.PID, prog)
				if splitStack(&l.Daemon) {
					p.Printf("tcp6       0      0 %-23s %-23s LISTEN      %d/%s\n", ":::"+strconv.Itoa(l.Port), ":::*", l.Daemon.PID, prog)
				}
			}
		}
		if !listenOnly || showAll {
			sessPID := max(p.Sh.PID-2, 1198)
			p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED %d/%s\n",
				cfg.IPv4+":22", cfg.Host.From(p)+":"+strconv.Itoa(cfg.SessionPort), sessPID, cfg.SessionComm)
		}
		return 0
	}

	return ipCmd, ifconfigCmd, ssCmd, netstatCmd
}
