package ubuntuamd64

import (
	"context"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	dockerMAC = "02:42:9c:5b:1e:73"
	vethMAC   = "b2:6e:41:d8:07:9a"
	vethName  = "veth3f1c8a2"
	dockerV6  = "fe80::42:9cff:fe5b:1e73/64"
	vethV6    = "fe80::b06e:41ff:fed8:79a/64"
)

// link is a network interface as ip(8) describes it.
type link struct {
	name, flags, attrs, mac string
	altname, inet, inet6    string
	brd, peer               string
	state                   string
	index                   int
}

func (e *Env) links() []link {
	subnet := e.Config.IPv4[:strings.LastIndexByte(e.Config.IPv4, '.')+1]
	return []link{
		{
			index: 1, name: "lo", flags: "LOOPBACK,UP,LOWER_UP", state: "UNKNOWN",
			attrs: "mtu 65536 qdisc noqueue state UNKNOWN", inet: "127.0.0.1/8", inet6: "::1/128",
		},
		{
			index: 2, name: "eno1", flags: "BROADCAST,MULTICAST,UP,LOWER_UP", state: "UP", mac: defaultMAC, altname: "enp3s0",
			attrs: "mtu 1500 qdisc mq state UP", inet: e.Config.IPv4 + "/24", brd: subnet + "255", inet6: defaultIPv6,
		},
		{
			index: 3, name: "docker0", flags: "BROADCAST,MULTICAST,UP,LOWER_UP", state: "UP", mac: dockerMAC,
			attrs: "mtu 1500 qdisc noqueue state UP", inet: "172.17.0.1/16", brd: "172.17.255.255", inet6: dockerV6,
		},
		{
			index: 9, name: vethName, flags: "BROADCAST,MULTICAST,UP,LOWER_UP", state: "UP", mac: vethMAC, peer: "if8",
			attrs: "mtu 1500 qdisc noqueue master docker0 state UP", inet6: vethV6,
		},
	}
}

// abbreviates reports whether arg is a shortened form of word, as ip accepts.
func abbreviates(arg, word string) bool { return strings.HasPrefix(word, arg) }

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	brief, family := false, ""
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch opt := strings.TrimLeft(args[0], "-"); {
		case opt == "V" || opt == "Version":
			p.Printf("ip utility, iproute2-6.1.0, libbpf 1.3.0\n")
			return 0
		case abbreviates(opt, "brief") && opt != "b":
			brief = true
		case opt == "4" || opt == "6":
			family = opt
		default:
		}
		args = args[1:]
	}
	if len(args) == 0 {
		p.Errorf("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename")
		return 255
	}
	dev := ""
	for i, a := range args {
		if a == "dev" && i+1 < len(args) {
			dev = args[i+1]
		} else if i == 2 && dev == "" && (args[1] == "show" || args[1] == "list") && a != "dev" && a != "up" && a != "table" {
			dev = a
		}
	}
	links := e.links()
	if dev != "" && !strings.HasPrefix(dev, "lo") {
		known := false
		for i := range links {
			known = known || links[i].name == dev
		}
		if !known {
			p.Errorf("Device \"%s\" does not exist.", dev)
			return 1
		}
	}
	subnet := e.Config.IPv4[:strings.LastIndexByte(e.Config.IPv4, '.')+1]
	switch obj := args[0]; {
	case abbreviates(obj, "route"):
		if len(args) > 2 && args[1] == "get" {
			p.Printf("%s via %s dev eno1 src %s uid %d \n    cache \n", args[2], e.Config.Gateway, e.Config.IPv4, e.uid(p))
			return 0
		}
		if family == "6" {
			p.Printf("fe80::/64 dev eno1 proto kernel metric 256 pref medium\nfe80::/64 dev docker0 proto kernel metric 256 pref medium\n")
			return 0
		}
		p.Printf("default via %s dev eno1 proto static \n", e.Config.Gateway)
		p.Printf("%s0/24 dev eno1 proto kernel scope link src %s \n", subnet, e.Config.IPv4)
		p.Printf("172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 \n")
	case abbreviates(obj, "address"), abbreviates(obj, "link"):
		addrs := abbreviates(obj, "address")
		for i := range links {
			if l := &links[i]; dev == "" || l.name == dev {
				l.print(p, brief, addrs, family)
			}
		}
	case abbreviates(obj, "neighbour"), abbreviates(obj, "neighbor"):
		p.Printf("%s dev eno1 lladdr 52:54:00:32:04:01 REACHABLE \n", e.Config.Gateway)
		p.Printf("%s dev eno1 lladdr 52:54:00:32:04:02 STALE \n", env.SubnetJumpIP(e.Config.IPv4, "10.32.4.2"))
		p.Printf("172.17.0.2 dev docker0 lladdr 02:42:ac:11:00:02 STALE \n")
	case abbreviates(obj, "rule"):
		p.Printf("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n")
	default:
		p.Errorf("Object \"%s\" is unknown, try \"ip help\".", obj)
		return 1
	}
	return 0
}

func (l *link) print(p *shell.Proc, brief, addrs bool, family string) {
	name := l.name
	if l.peer != "" {
		name += "@" + l.peer
	}
	mac := l.mac
	if mac == "" {
		mac = "00:00:00:00:00:00"
	}
	if brief {
		if !addrs {
			p.Printf("%-16s %-14s %s <%s> \n", name, l.state, mac, l.flags)
			return
		}
		var list []string
		if l.inet != "" && family != "6" {
			list = append(list, l.inet)
		}
		if family != "4" {
			list = append(list, l.inet6)
		}
		p.Printf("%-16s %-14s %s \n", name, l.state, strings.Join(list, " "))
		return
	}
	if addrs && family == "4" && l.inet == "" {
		return
	}
	mode, kind, brd := "", "ether", "ff:ff:ff:ff:ff:ff"
	if !addrs {
		mode = "mode DEFAULT "
	}
	if l.name == "lo" {
		kind, brd = "loopback", mac
	}
	p.Printf("%d: %s: <%s> %s %sgroup default", l.index, name, l.flags, l.attrs, mode)
	if l.name == "lo" || l.name == "eno1" {
		p.Printf(" qlen 1000")
	}
	p.Printf("\n")
	if family == "" {
		p.Printf("    link/%s %s brd %s", kind, mac, brd)
		if l.peer != "" {
			p.Printf(" link-netnsid 0")
		}
		p.Printf("\n")
	}
	if l.altname != "" {
		p.Printf("    altname %s\n", l.altname)
	}
	if !addrs {
		return
	}
	const forever = "       valid_lft forever preferred_lft forever\n"
	switch {
	case l.inet == "" || family == "6":
	case l.brd == "":
		p.Printf("    inet %s scope host %s\n%s", l.inet, l.name, forever)
	default:
		p.Printf("    inet %s brd %s scope global %s\n%s", l.inet, l.brd, l.name, forever)
	}
	if family != "4" {
		scope := "link"
		if l.name == "lo" {
			scope = "host noprefixroute"
		}
		p.Printf("    inet6 %s scope %s \n%s", l.inet6, scope, forever)
	}
}

func (e *Env) uid(p *shell.Proc) int {
	u, _ := e.LookupPersonaUser(p.Sh.FS.User)
	return u.UID
}

// sock is one TCP or UDP socket.
type sock struct {
	proto, state    string
	local, peer     string
	comm, title     string // the owner's name, and what netstat makes of its arguments
	recvQ, backlog  int
	pid, fd         int
	v6only, dualish bool
}

// sockets returns the host's sockets, the visitor's own connection last.
func (e *Env) sockets(p *shell.Proc) []sock {
	const resolver, sshd = "systemd-resolve", "sshd: /usr/sbin/sshd"
	out := []sock{
		{proto: "udp", state: "UNCONN", local: "127.0.0.54:53", peer: "0.0.0.0:*", comm: resolver, pid: 618, fd: 16},
		{proto: "udp", state: "UNCONN", local: "127.0.0.53%lo:53", peer: "0.0.0.0:*", comm: resolver, pid: 618, fd: 14},
		{proto: "tcp", state: "LISTEN", local: "127.0.0.54:53", peer: "0.0.0.0:*", backlog: 4096, comm: resolver, pid: 618, fd: 17},
		{proto: "tcp", state: "LISTEN", local: "127.0.0.53%lo:53", peer: "0.0.0.0:*", backlog: 4096, comm: resolver, pid: 618, fd: 15},
		{proto: "tcp", state: "LISTEN", local: "0.0.0.0:22", peer: "0.0.0.0:*", backlog: 128, comm: "sshd", title: sshd, pid: 812, fd: 3},
		{proto: "tcp", state: "LISTEN", local: "127.0.0.1:8000", peer: "0.0.0.0:*", backlog: 4096, comm: "docker-proxy", pid: dockerProxyPID, fd: 4},
	}
	socks := e.webSockets(p.Sh.FS)
	for i := range socks {
		w := &socks[i]
		d := &w.Listener.Daemon
		s := sock{
			proto: "tcp", state: "LISTEN", local: w.Addr + ":" + strconv.Itoa(w.Listener.Port), peer: "0.0.0.0:*",
			backlog: w.Backlog, comm: d.Comm, pid: d.PID, fd: w.FD,
		}
		switch w.Addr {
		case "::":
			s.local, s.peer, s.dualish = "*:"+strconv.Itoa(w.Listener.Port), "*:*", true
		case "[::]":
			s.peer, s.v6only = "[::]:*", true
		default:
		}
		out = append(out, s)
	}
	out = append(out, sock{
		proto: "tcp", state: "LISTEN", local: "[::]:22", peer: "[::]:*", backlog: 128, comm: "sshd", title: sshd, pid: 812, fd: 4, v6only: true,
	})
	if service, ok := p.Sh.FS.Meta(env.MetaService); ok && service != "" && service != "ssh" {
		return out
	}
	peer, ok := p.Sh.FS.Meta(env.MetaPeer)
	if _, _, err := net.SplitHostPort(peer); !ok || err != nil {
		peer = env.SubnetJumpIP(e.Config.IPv4, "10.32.4.2") + ":54102"
	}
	at := "notty"
	if p.Sh.OnTerminal() {
		at = "pts/0"
	}
	return append(out, sock{
		proto: "tcp", state: "ESTAB", local: e.Config.IPv4 + ":22", peer: peer, comm: "sshd",
		title: "sshd: " + p.Sh.LoginUser + "@" + at, pid: sessionSSHD(p), fd: 4,
	})
}

// sockOpts are the options ss and netstat share.
type sockOpts struct {
	tcp, udp, listen, all, numeric, procs, routes, ifaces bool
}

func parseSockOpts(args []string) sockOpts {
	var o sockOpts
	long := map[string]rune{
		"tcp": 't', "udp": 'u', "listening": 'l', "listen": 'l', "all": 'a', "numeric": 'n',
		"processes": 'p', "programs": 'p', "program": 'p', "route": 'r', "interfaces": 'i',
	}
	for _, arg := range args {
		letters, dashed := strings.CutPrefix(arg, "-")
		if !dashed {
			continue
		}
		if name, ok := strings.CutPrefix(letters, "-"); ok {
			letters = ""
			if c, known := long[name]; known {
				letters = string(c)
			}
		}
		for _, c := range letters {
			switch c {
			case 't':
				o.tcp = true
			case 'u':
				o.udp = true
			case 'l':
				o.listen = true
			case 'a':
				o.all = true
			case 'n':
				o.numeric = true
			case 'p':
				o.procs = true
			case 'r':
				o.routes = true
			case 'i':
				o.ifaces = true
			default:
			}
		}
	}
	if !o.tcp && !o.udp {
		o.tcp, o.udp = true, true
	}
	return o
}

func (o sockOpts) want(s *sock) bool {
	if s.proto == "tcp" && !o.tcp || s.proto == "udp" && !o.udp {
		return false
	}
	return o.all || (s.state != "ESTAB") == o.listen
}

// serviceNames are the ports /etc/services names.
var serviceNames = map[string]string{
	"22": "ssh", "53": "domain", "80": "http", "443": "https", "5432": "postgresql", "6379": "redis", "8080": "http-alt",
}

func splitSock(addr string, numeric bool) (host, port string) {
	i := strings.LastIndexByte(addr, ':')
	host, port = addr[:i], addr[i+1:]
	if name := serviceNames[port]; name != "" && !numeric {
		port = name
	}
	return host, port
}

// cmdSS prints sockets as iproute2 does to a pipe: every column as wide as
// its longest value.
func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	o := parseSockOpts(p.Args[1:])
	header := [8]string{"Netid", "State", "Recv-Q", "Send-Q", "Local Address", "Port", "Peer Address", "Port"}
	rows := [][8]string{header}
	owners := []string{"Process"}
	socks := e.sockets(p)
	for i := range socks {
		s := &socks[i]
		if !o.want(s) {
			continue
		}
		lh, lp := splitSock(s.local, o.numeric)
		ph, pp := splitSock(s.peer, o.numeric)
		rows = append(rows, [8]string{s.proto, s.state, strconv.Itoa(s.recvQ), strconv.Itoa(s.backlog), lh, lp, ph, pp})
		owner := ""
		if o.procs && p.Sh.FS.User == "root" {
			owner = fmt.Sprintf(" users:((%q,pid=%d,fd=%d))", s.comm, s.pid, s.fd)
		}
		owners = append(owners, owner)
	}
	var w [8]int
	last := 0
	for i := range rows {
		for k, v := range rows[i] {
			w[k] = max(w[k], utf8.RuneCountInString(v))
		}
		last = max(last, len(owners[i]))
	}
	for i := range rows {
		r := &rows[i]
		if o.tcp && o.udp { // the Netid column shows only when kinds mix
			p.Printf("%-*s ", w[0], r[0])
		}
		p.Printf("%-*s %-*s %-*s %*s:%-*s %*s:%-*s%-*s\n",
			w[1], r[1], w[2], r[2], w[3], r[3], w[4], r[4], w[5], r[5], w[6], r[6], w[7], r[7], last, owners[i])
	}
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	o := parseSockOpts(p.Args[1:])
	if o.routes {
		subnet := e.Config.IPv4[:strings.LastIndexByte(e.Config.IPv4, '.')+1]
		p.Printf("Kernel IP routing table\n")
		p.Printf("Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
		p.Printf("0.0.0.0         %-15s 0.0.0.0         UG        0 0          0 eno1\n", e.Config.Gateway)
		p.Printf("%-15s 0.0.0.0         255.255.255.0   U         0 0          0 eno1\n", subnet+"0")
		p.Printf("172.17.0.0      0.0.0.0         255.255.0.0     U         0 0          0 docker0\n")
		return 0
	}
	if o.ifaces {
		p.Printf("Kernel Interface table\nIface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
		for _, d := range netDevs(p) {
			mtu, flags := 1500, "BMRU"
			if d.name == "lo" {
				mtu, flags = 65536, "LRU"
			}
			p.Printf("%-15s %5d %8s %6s %6s %-6s %8s %6s %6s %6s %s\n",
				d.name, mtu, d.f[1], d.f[2], d.f[3], d.f[4], d.f[9], d.f[10], d.f[11], d.f[12], flags)
		}
		return 0
	}
	root := p.Sh.FS.User == "root"
	if o.procs && !root {
		fmt.Fprint(p.Stderr, "(Not all processes could be identified, non-owned process info\n"+ //nolint:errcheck // best-effort
			" will not be shown, you would have to be root to see it all.)\n")
	}
	kind := "(w/o servers)"
	switch {
	case o.all:
		kind = "(servers and established)"
	case o.listen:
		kind = "(only servers)"
	default:
	}
	p.Printf("Active Internet connections %s\nProto Recv-Q Send-Q Local Address           Foreign Address         State      ", kind)
	if o.procs {
		p.Printf(" PID/Program name    ")
	}
	p.Printf("\n")
	socks := e.sockets(p)
	for _, proto := range []string{"tcp", "tcp6", "udp"} {
		for i := range socks {
			s := &socks[i]
			name := s.proto
			if s.v6only || s.dualish {
				name += "6"
			}
			if name != proto || !o.want(s) {
				continue
			}
			lh, lp := splitSock(s.local, o.numeric)
			ph, pp := splitSock(s.peer, o.numeric)
			if name == "tcp6" {
				lh, ph = "::", "::"
			}
			lh = strings.TrimSuffix(lh, "%lo")
			state := map[string]string{"LISTEN": "LISTEN", "ESTAB": "ESTABLISHED"}[s.state]
			p.Printf("%-5s %6d %6d %-23s %-23s %-11s", name, 0, 0, lh+":"+lp, ph+":"+pp, state)
			if o.procs {
				prog := "-"
				if root {
					if s.title == "" {
						s.title = s.comm
					}
					prog = fmt.Sprintf("%.19s", strconv.Itoa(s.pid)+"/"+s.title)
				}
				p.Printf(" %-20s", prog)
			}
			p.Printf("\n")
		}
	}
	return 0
}

// netDev is one interface's line of /proc/net/dev.
type netDev struct {
	name string
	f    []string // its 16 counters
}

func netDevs(p *shell.Proc) []netDev {
	data, _ := p.Sh.FS.ReadFile("/proc/net/dev") //nolint:errcheck // no file means no interfaces
	var out []netDev
	for line := range strings.Lines(string(data)) {
		name, counters, ok := strings.Cut(line, ":")
		if f := strings.Fields(counters); ok && len(f) >= 16 {
			out = append(out, netDev{strings.TrimSpace(name), f})
		}
	}
	return out
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	want := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			want = a
			break
		}
	}
	counters := make(map[string][]string)
	for _, d := range netDevs(p) {
		counters[d.name] = d.f
	}
	found := false
	for _, name := range []string{"docker0", "eno1", "lo", vethName} { // net-tools sorts by name
		if want != "" && want != name {
			continue
		}
		found = true
		links := e.links()
		for i := range links {
			l, f := &links[i], counters[name]
			if l.name != name || f == nil {
				continue
			}
			flags, mtu := "4163<UP,BROADCAST,RUNNING,MULTICAST>", 1500
			if name == "lo" {
				flags, mtu = "73<UP,LOOPBACK,RUNNING>", 65536
			}
			p.Printf("%s: flags=%s  mtu %d\n", name, flags, mtu)
			if addr, bits, ok := strings.Cut(l.inet, "/"); ok {
				mask := map[string]string{"8": "255.0.0.0", "16": "255.255.0.0", "24": defaultNetmask}[bits]
				p.Printf("        inet %s  netmask %s", addr, mask)
				if l.brd != "" {
					p.Printf("  broadcast %s", l.brd)
				}
				p.Printf("\n")
			}
			v6, bits, _ := strings.Cut(l.inet6, "/")
			scope := "0x20<link>"
			if name == "lo" {
				scope = "0x10<host>"
			}
			p.Printf("        inet6 %s  prefixlen %s  scopeid %s\n", v6, bits, scope)
			switch name {
			case "lo":
				p.Printf("        loop  txqueuelen 1000  (Local Loopback)\n")
			case "eno1":
				p.Printf("        ether %s  txqueuelen 1000  (Ethernet)\n", l.mac)
			default:
				p.Printf("        ether %s  txqueuelen 0  (Ethernet)\n", l.mac)
			}
			p.Printf("        RX packets %s  bytes %s (%s)\n        RX errors %s  dropped %s  overruns %s  frame %s\n",
				f[1], f[0], siBytes(f[0]), f[2], f[3], f[4], f[5])
			p.Printf("        TX packets %s  bytes %s (%s)\n        TX errors %s  dropped %s overruns %s  carrier %s  collisions %s\n",
				f[9], f[8], siBytes(f[8]), f[10], f[11], f[12], f[14], f[13])
			if name == "eno1" {
				p.Printf("        device memory 0xb0200000-b02fffff  \n")
			}
			p.Printf("\n")
		}
	}
	if !found {
		p.Errorf("%s: error fetching interface information: Device not found", path.Base(want))
		return 1
	}
	return 0
}

// siBytes formats a byte count as net-tools does, in powers of 1000.
func siBytes(s string) string {
	n, _ := strconv.ParseFloat(s, 64) //nolint:errcheck // our own counters
	unit := "B"
	for _, u := range []string{"KB", "MB", "GB", "TB"} {
		if n < 1000 {
			break
		}
		n, unit = n/1000, u
	}
	return fmt.Sprintf("%.1f %s", n, unit)
}
