package k3s

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const podNet = "10.42.0.0/24"

// capture runs a persona's command with args, returning what it prints.
func capture(ctx context.Context, p *shell.Proc, run shell.Command, args ...string) (out string, code int) {
	var b bytes.Buffer
	q := *p
	q.Stdout, q.Args = &b, append([]string{p.Args[0]}, args...)
	code = run(ctx, &q)
	p.NativeFallback = q.NativeFallback
	return b.String(), code
}

// insert puts add in lines before the first that after accepts, or last.
func insert(lines []string, after func(string) bool, add ...string) []string {
	i := slices.IndexFunc(lines, after)
	if i < 0 {
		i = len(lines)
	}
	return slices.Insert(lines, i, add...)
}

// flagged reports whether args have the single-letter option c.
func flagged(args []string, c string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, c)
	})
}

// The fields of a line of ss's for a listening socket.
var ssLine = regexp.MustCompile(`^((?:tcp +)?LISTEN +\d+ +)\d+ +(\S+) +(\S+) *(users:.*)?$`)

// ssLayout is how a persona's ss lines up its columns.
type ssLayout struct {
	head               string
	local, peer, users int  // the columns these begin at, or their colons are in
	right              bool // whether addresses end at the colons' columns
}

// layoutOf finds the layout of lines; ok is false if no socket listens.
func layoutOf(lines []string) (l ssLayout, ok bool) {
	starts := map[int]bool{}
	var local, peer string
	for _, line := range lines {
		m := ssLine.FindStringSubmatchIndex(strings.TrimRight(line, " \n"))
		if m == nil {
			continue
		}
		starts[m[4]] = true
		if !ok {
			l.head, l.local, l.peer, l.users = line[m[2]:m[3]], m[4], m[6], m[8]
			local, peer = line[m[4]:m[5]], line[m[6]:m[7]]
		}
		ok = true
	}
	if l.right = len(starts) > 1; l.right {
		l.local += strings.LastIndexByte(local, ':')
		l.peer += strings.LastIndexByte(peer, ':')
	}
	return l, ok
}

func (l ssLayout) line(s *linuxcmd.WebSocket) string {
	host, peer := s.Addr, "0.0.0.0"
	if host == "::" {
		host, peer = "*", "*"
	}
	b := []byte(l.head + strconv.Itoa(s.Backlog))
	pad := func(col int) {
		for first := true; first || len(b) < col; first = false {
			b = append(b, ' ')
		}
	}
	at := func(col int, host, port string) {
		if l.right {
			col -= len(host)
		}
		pad(col)
		b = append(b, host+":"+port...)
	}
	at(l.local, host, strconv.Itoa(s.Listener.Port))
	at(l.peer, peer, "*")
	if l.users > 0 {
		pad(l.users)
		b = fmt.Appendf(b, "users:((%q,pid=%d,fd=%d))", s.Listener.Daemon.Comm, s.Listener.Daemon.PID, s.FD)
	}
	return string(b) + "\n"
}

func (n *Node) ss(run shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		out, code := capture(ctx, p, run, p.Args[1:]...)
		lines := slices.Collect(strings.Lines(out))
		l, ok := layoutOf(lines)
		if code != 0 || !ok || flagged(p.Args[1:], "6") && flagged(p.Args[1:], "4") {
			p.Printf("%s", out)
			return code
		}
		for _, s := range n.sockets() {
			after := func(line string) bool { return strings.Contains(line, "ESTAB") }
			if s.Addr != "::" {
				// IPv4's sockets come before IPv6's.
				after = func(line string) bool {
					return strings.Contains(line, "ESTAB") || strings.Contains(line, "LISTEN") &&
						(strings.Contains(line, "]:") || strings.Contains(line, " *:"))
				}
			}
			lines = insert(lines, after, l.line(&s))
		}
		p.Printf("%s", strings.Join(lines, ""))
		return 0
	}
}

func (n *Node) netstat(run shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		out, code := capture(ctx, p, run, p.Args[1:]...)
		lines := slices.Collect(strings.Lines(out))
		i := slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, " LISTEN") })
		switch {
		case code != 0:
		case flagged(p.Args[1:], "r") || strings.Contains(out, "Genmask"):
			lines = insert(lines, func(line string) bool { return after(strings.Fields(line)) },
				"10.42.0.0       0.0.0.0         255.255.255.0   U         0 0          0 cni0\n")
		case i >= 0:
			_, prog, _ := strings.Cut(strings.TrimSpace(lines[i]), "LISTEN")
			prog = strings.TrimSpace(prog)
			for _, s := range n.sockets() {
				line := s.NetstatLine()
				if !strings.Contains(prog, "/") {
					state := strings.Index(line, "LISTEN")
					line = strings.TrimRight(line[:state]+"LISTEN      "+prog, " ") + "\n"
				}
				six := s.Addr == "::"
				lines = insert(lines, func(l string) bool {
					return strings.Contains(l, "ESTABLISHED") || strings.HasPrefix(l, "udp") || strings.HasPrefix(l, "Active UNIX") ||
						!six && strings.HasPrefix(l, "tcp6")
				}, line)
			}
		default:
		}
		p.Printf("%s", strings.Join(lines, ""))
		return code
	}
}

// after reports whether a route's line, in fields, belongs after the pods'.
func after(fields []string) bool {
	if len(fields) == 0 {
		return false
	}
	dst, _, _ := strings.Cut(fields[0], "/")
	addr, err := netip.ParseAddr(dst)
	return err == nil && !addr.IsUnspecified() && netip.MustParsePrefix(podNet).Addr().Less(addr)
}

var ipIndex = regexp.MustCompile(`(?m)^(\d+): `)

func (n *Node) ip(run shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		var words []string
		opts := map[string]bool{}
		for _, a := range p.Args[1:] {
			if strings.HasPrefix(a, "-") && len(words) == 0 {
				opts[strings.TrimLeft(a, "-")] = true
			} else {
				words = append(words, a)
			}
		}
		own := func() int {
			out, code := capture(ctx, p, run, p.Args[1:]...)
			p.Printf("%s", out)
			return code
		}
		if len(words) == 0 {
			return own()
		}
		is := func(full string) bool { return strings.HasPrefix(full, words[0]) }
		switch {
		case is("route"):
			if opts["6"] || len(words) > 1 && !strings.HasPrefix("show", words[1]) && !strings.HasPrefix("list", words[1]) || len(words) > 2 {
				return own()
			}
			out, code := capture(ctx, p, run, p.Args[1:]...)
			lines := insert(slices.Collect(strings.Lines(out)), func(line string) bool { return after(strings.Fields(line)) },
				podNet+" dev cni0 proto kernel scope link src 10.42.0.1 \n")
			p.Printf("%s", strings.Join(lines, ""))
			return code
		case !is("address") && !is("link"):
			return own()
		default:
		}

		// Show one interface, if it is named, or the persona's and then these.
		addrs := is("address")
		rest := words[1:]
		if len(rest) > 0 && (strings.HasPrefix("show", rest[0]) || strings.HasPrefix("list", rest[0]) || rest[0] == "ls") {
			rest = rest[1:]
		}
		rest = slices.DeleteFunc(slices.Clone(rest), func(w string) bool { return w == "dev" || w == "up" })
		all, _ := capture(ctx, p, run, "addr")
		index := 0
		for _, m := range ipIndex.FindAllStringSubmatch(all, -1) {
			if i, err := strconv.Atoi(m[1]); err == nil {
				index = max(index, i)
			}
		}
		lladdr := ""
		if strings.Contains(all, "kernel_ll") {
			lladdr = "proto kernel_ll "
		}
		switch ifaces := n.Interfaces(); {
		case len(rest) == 0:
			if code := own(); code != 0 {
				return code
			}
			for i := range ifaces {
				p.Printf("%s", show(&ifaces[i], index+1+i, addrs, lladdr, opts))
			}
			return 0
		case len(rest) == 1:
			for i := range ifaces {
				if name, _, _ := strings.Cut(ifaces[i].Name, "@"); name == rest[0] {
					p.Printf("%s", show(&ifaces[i], index+1+i, addrs, lladdr, opts))
					return 0
				}
			}
			return own()
		default:
			return own()
		}
	}
}

// show describes an interface as ip does, with its addresses if addrs is set.
func show(f *kubeapi.Interface, index int, addrs bool, lladdr string, opts map[string]bool) string {
	v4, v6 := addrs && f.Addr != "" && !opts["6"], addrs && !opts["4"]
	if addrs && !v4 && !v6 {
		return ""
	}
	const flags = "<BROADCAST,MULTICAST,UP,LOWER_UP>"
	name, peer, _ := strings.Cut(f.Name, "@")
	if opts["br"] || opts["brief"] {
		line := fmt.Sprintf("%-16s %-14s ", f.Name, f.State)
		switch {
		case !addrs:
			line += f.MAC + " " + flags + " "
		case v4 && v6:
			line += f.Addr + " " + linkLocal(f.MAC) + "/64 "
		case v4:
			line += f.Addr + " "
		default:
			line += linkLocal(f.MAC) + "/64 "
		}
		return line + "\n"
	}
	var master, qlen, brd, netns, mode string
	switch {
	case name == "cni0":
		qlen, brd = "qlen 1000", "brd 10.42.0.255 "
	case peer != "":
		master = "master cni0 "
		h := strings.ReplaceAll(f.MAC, ":", "")
		netns = fmt.Sprintf(" link-netns cni-%s-%s-4%s-a%s-%s", h[2:10], h[4:8], h[1:4], h[7:10], h)
	default:
	}
	if !addrs {
		mode = "mode DEFAULT "
	}
	inet := fmt.Sprintf("    inet %s %sscope global %s", f.Addr, brd, name)
	inet6 := fmt.Sprintf("    inet6 %s/64 scope link %s", linkLocal(f.MAC), lladdr)
	const forever = "       valid_lft forever preferred_lft forever\n"
	var b strings.Builder
	if opts["o"] || opts["oneline"] {
		if !addrs {
			return fmt.Sprintf("%d: %s: %s mtu 1450 qdisc noqueue %sstate %s %sgroup default %s\\    link/ether %s brd ff:ff:ff:ff:ff:ff%s\n",
				index, f.Name, flags, master, f.State, mode, qlen, f.MAC, netns)
		}
		if v4 {
			fmt.Fprintf(&b, "%d: %s%s\\%s", index, name, inet, forever)
		}
		if v6 {
			fmt.Fprintf(&b, "%d: %s%s\\%s", index, name, inet6, forever)
		}
		return b.String()
	}
	fmt.Fprintf(&b, "%d: %s: %s mtu 1450 qdisc noqueue %sstate %s %sgroup default %s\n", index, f.Name, flags, master, f.State, mode, qlen)
	if !opts["4"] && !opts["6"] {
		fmt.Fprintf(&b, "    link/ether %s brd ff:ff:ff:ff:ff:ff%s\n", f.MAC, netns)
	}
	if v4 {
		b.WriteString(inet + "\n" + forever)
	}
	if v6 {
		b.WriteString(inet6 + "\n" + forever)
	}
	return b.String()
}

// linkLocal returns the IPv6 address Linux gives an interface by its MAC.
func linkLocal(mac string) string {
	a := [16]byte{0xfe, 0x80, 11: 0xff, 12: 0xfe}
	for i, part := range strings.Split(mac, ":") {
		v, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return "fe80::"
		}
		a[[]int{8, 9, 10, 13, 14, 15}[i%6]] = byte(v)
	}
	a[8] ^= 2
	return netip.AddrFrom16(a).String()
}

func (n *Node) ifconfig(run shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		own := map[string]string{}
		for _, f := range n.Interfaces() {
			name, peer, _ := strings.Cut(f.Name, "@")
			queue, inet := 1000, ""
			if name != "cni0" {
				queue = 0
			}
			if peer == "" {
				addr, _, _ := strings.Cut(f.Addr, "/")
				inet = "        inet " + addr + "  netmask 255.255.255.255  broadcast 0.0.0.0\n"
				if name == "cni0" {
					inet = "        inet " + addr + "  netmask 255.255.255.0  broadcast 10.42.0.255\n"
				}
			}
			own[name] = fmt.Sprintf("%s: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1450\n%s"+
				"        inet6 %s  prefixlen 64  scopeid 0x20<link>\n        ether %s  txqueuelen %d  (Ethernet)\n",
				name, inet, linkLocal(f.MAC), f.MAC, queue)
		}
		names := slices.DeleteFunc(slices.Clone(p.Args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
		if len(names) == 1 && own[names[0]] != "" {
			p.Printf("%s\n", own[names[0]])
			return 0
		}
		out, code := capture(ctx, p, run, p.Args[1:]...)
		if code != 0 || len(names) > 0 {
			p.Printf("%s", out)
			return code
		}
		blocks := strings.Split(strings.TrimSpace(out), "\n\n")
		for _, block := range own {
			blocks = append(blocks, strings.TrimSpace(block))
		}
		slices.Sort(blocks) // net-tools lists interfaces by name
		p.Printf("%s\n\n", strings.Join(blocks, "\n\n"))
		return 0
	}
}
