package wolfi

import (
	"context"
	"fmt"
	"net"
	"path"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// curlVersion is what curl -V prints for Wolfi's curl 8.23.0-r5, built
// --with-openssl --with-nghttp2 --with-nghttp3 --with-ngtcp2 --with-gssapi
// --with-libpsl --enable-ldap --disable-ntlm against the libraries apk
// installs with it.
const curlVersion = "curl 8.23.0 (x86_64-pc-linux-gnu) libcurl/8.23.0 OpenSSL/4.0.4 zlib/1.4 brotli/1.2.1 " +
	"libidn2/2.3.8 libpsl/0.23.3 nghttp2/1.71.0 ngtcp2/1.26.0 nghttp3/1.19.0 OpenLDAP/2.7.2\n" +
	"Release-Date: 2026-10-14\n" +
	"Protocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns ldap ldaps mqtt " +
	"pop3 pop3s rtsp smtp smtps telnet tftp ws wss\n" +
	"Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTP3 HTTPS-proxy IDN IPv6 Kerberos Largefile " +
	"libz PSL SPNEGO SSL threadsafe UnixSockets\n"

// Process IDs inside the pod's PID namespace: sshd is PID 1, and each login
// gets an OpenSSH 10 privileged monitor and an unprivileged session process.
const (
	sshdMonitorPID = 41
	sshdSessionPID = 43
)

func (e *Env) busyboxConfig() *busybox.Config {
	return &busybox.Config{
		Version:   busyboxVersion,
		BuildDate: busyboxBuildDate,
		Copyright: "BusyBox is copyrighted by many authors between 1998-2015.\n" +
			"Licensed under GPLv2. See source distribution for detailed\ncopyright notices.",
		Hostname:         e.Config.Hostname,
		KernelRelease:    kernelRelease,
		KernelVersion:    kernelVersion,
		Machine:          "x86_64",
		OS:               "GNU/Linux", // BusyBox's uname -o on glibc
		IPv4:             e.Config.IPv4,
		TopShowCPUColumn: true,          // FEATURE_TOP_SMP_PROCESS
		Gateway:          "169.254.1.1", // the VPC CNI's link-local gateway
		CurlUA:           "curl/8.23.0",
		BootTime:         e.BootTime,
		Load:             [3]float64{0.21, 0.17, 0.11},
		ShellName:        "ash",
		ShellPPID:        sshdSessionPID,
		StrictUname:      true,
		PsTime:           true,
		TopDecimals:      true,
		UptimeUsers:      true, // no /run/utmp in the image, so always 0 users
		TopAllProcs:      true,
		TopCPUSummary:    "CPU:  0.7% usr  0.4% sys  0.0% nic 98.8% idle  0.0% io  0.0% irq  0.0% sirq",
		Mem: busybox.Memory{
			TotalKB:     memTotalKB,
			UsedKB:      2656000,
			FreeKB:      8711204,
			BuffersKB:   219412,
			CachedKB:    4310128,
			SharedKB:    1172,
			AvailableKB: 13209876,
			ModernFree:  true,
		},
		Applets: applets,
		Processes: []busybox.Process{
			{
				PID: 1, PPID: 0, User: "root", VSZ: 8460, Stat: "S", Cmd: "sshd",
				Args: "sshd: /usr/bin/sshd -D -e [listener] 0 of 10-100 startups",
			},
			{
				PID: containerdPID, PPID: 1, User: "root", VSZ: 1421680, Stat: "S", Cmd: "containerd",
				Args: "/usr/bin/containerd",
			},
			{
				PID: dockerdPID, PPID: 1, User: "root", VSZ: 1842200, Stat: "S", Cmd: "dockerd",
				Args: "/usr/bin/dockerd --host=unix:///run/docker.sock --host=tcp://0.0.0.0:2375 " +
					"--tls=false --containerd=/run/containerd/containerd.sock",
			},
			{
				PID: dockerShimPID, PPID: 1, User: "root", VSZ: 1238480, Stat: "S", Cmd: "containerd-shim",
				Args: "/usr/bin/containerd-shim-runc-v2 -namespace moby -address /run/containerd/containerd.sock",
			},
			{
				PID: dockerAppPID, PPID: dockerShimPID, User: "root", VSZ: 1412800, Stat: "S", Cmd: "buildkitd",
				Args: "buildkitd --addr unix:///run/buildkit/buildkitd.sock",
			},
			{
				PID: sshdMonitorPID, PPID: 1, User: "root", VSZ: 9732, Stat: "S", Cmd: "sshd-session",
				Args: "sshd-session: root [priv]",
			},
			{
				PID: sshdSessionPID, PPID: sshdMonitorPID, User: "root", VSZ: 9864, Stat: "S", Cmd: "sshd-session",
				Args: "sshd-session: root@pts/0",
			},
		},
		Sites:      e.WebSites(),
		Peers:      e.peers(),
		LookupUser: e.LookupPersonaUser,
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
	}
}

// Commands implements env.Persona. It keeps the shared BusyBox handlers only
// for applets this build has, so "busybox wget" fails as it does on Wolfi,
// then adds the image's other programs.
func (e *Env) Commands() map[string]shell.Command {
	all := busybox.BaseCommands(e.busyboxConfig())
	cmds := make(map[string]shell.Command, len(all))
	// /bin, /sbin, and /usr/sbin all lead to /usr/bin.
	reg := func(fn shell.Command, names ...string) {
		for _, n := range names {
			for _, dir := range []string{"/usr/bin/", "/bin/", "/sbin/", "/usr/sbin/"} {
				cmds[dir+n] = fn
			}
		}
	}
	for p, fn := range all {
		if name := path.Base(p); name == "busybox" || slices.Contains(applets, name) {
			reg(fn, name)
		}
	}
	curl := all["/usr/bin/curl"]
	if test := all["/usr/bin/["]; test != nil {
		reg(test, "[[")
	}
	reg(func(_ context.Context, p *shell.Proc) int { p.Printf("x86_64\n"); return 0 }, "arch")
	reg(func(_ context.Context, p *shell.Proc) int { p.Printf("%d\n", cpuCount); return 0 }, "nproc")
	reg(func(ctx context.Context, p *shell.Proc) int {
		if len(p.Args) > 1 && (p.Args[1] == "-V" || p.Args[1] == "--version") {
			p.Printf("%s", curlVersion)
			return 0
		}
		return curl(ctx, p)
	}, "curl")
	reg(e.cmdApk, "apk")
	reg(e.docker.Command(), "docker")
	reg(cmdSshd, "sshd")
	reg(cmdDmesg, "dmesg")
	reg(cmdDf, "df")
	reg(e.cmdNetstat, "netstat")
	reg(e.cmdHostname, "hostname")
	reg(unixcmd.Vi(unixcmd.ViBusyBox), "vi")
	reg(func(context.Context, *shell.Proc) int { return 0 }, "who") // no /run/utmp
	return cmds
}

// cmdSshd is a second sshd, which finds port 22 taken by PID 1.
func cmdSshd(_ context.Context, p *shell.Proc) int {
	switch {
	case !strings.HasPrefix(p.Args[0], "/"):
		p.Errorf("sshd re-exec requires execution with an absolute path")
		return 1
	case p.Sh.FS.User != "root":
		p.Errorf("Could not load host key: /etc/ssh/ssh_host_ed25519_key\nsshd: no hostkeys available -- exiting.")
		return 1
	default:
	}
	p.Errorf("Bind to port 22 on 0.0.0.0 failed: Address in use.\nBind to port 22 on :: failed: Address in use.\n" +
		"Cannot bind any address.")
	return 255
}

// cmdDmesg fails as it does in an unprivileged container: no CAP_SYSLOG.
func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Errorf("dmesg: klogctl: Operation not permitted")
	return 1
}

type dfRow struct {
	fs, mount        string
	total, used, avl int64 // KiB
}

var dfRows = []dfRow{
	{"overlay", "/", 83873772, 21543120, 62330652},
	{"tmpfs", "/dev", 65536, 0, 65536},
	{"shm", "/dev/shm", 65536, 0, 65536},
	{"/dev/nvme0n1p1", "/etc/hosts", 83873772, 21543120, 62330652},
	{"/dev/nvme0n1p1", "/dev/termination-log", 83873772, 21543120, 62330652},
	{"/dev/nvme0n1p1", "/etc/hostname", 83873772, 21543120, 62330652},
	{"/dev/nvme0n1p1", "/etc/resolv.conf", 83873772, 21543120, 62330652},
	{"tmpfs", "/run/secrets/kubernetes.io/serviceaccount", 14336644, 12, 14336632},
}

// cmdDf is BusyBox df(1) over the pod's mounts.
func cmdDf(_ context.Context, p *shell.Proc) int {
	human, posix := false, false
	var operands []string
	endOpts := false
	for _, a := range p.Args[1:] {
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(a) > 1 && a[0] == '-' {
			for ci := 1; ci < len(a); ci++ {
				switch a[ci] {
				case 'h':
					human = true
				case 'k':
					human = false
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		operands = append(operands, a)
	}

	var selected []dfRow
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range dfRows {
				mp := dfRows[idx].mount
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, dfRows[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = dfRows
	}

	useHdr := "Use%"
	sizeHdr := "1K-blocks"
	if posix {
		useHdr = "Capacity"
		sizeHdr = "1024-blocks"
	}
	if human {
		p.Printf("Filesystem                Size      Used Available %s Mounted on\n", useHdr)
	} else {
		p.Printf("Filesystem           %s      Used Available %s Mounted on\n", sizeHdr, useHdr)
	}
	for _, r := range selected {
		pct := 0
		if r.used+r.avl > 0 {
			pct = int((r.used*100 + r.used + r.avl - 1) / (r.used + r.avl))
		}
		if human {
			p.Printf("%-20s %9s %9s %9s %3d%% %s\n", r.fs, humanKB(r.total), humanKB(r.used), humanKB(r.avl), pct, r.mount)
		} else {
			p.Printf("%-20s %9d %9d %9d %3d%% %s\n", r.fs, r.total, r.used, r.avl, pct, r.mount)
		}
	}
	return exitCode
}

// humanKB formats KiB as BusyBox's make_human_readable_str does.
func humanKB(kb int64) string {
	if kb == 0 {
		return "0"
	}
	v := float64(kb)
	for _, unit := range []string{"K", "M", "G", "T"} {
		if v < 1024 {
			if unit == "K" {
				return fmt.Sprintf("%.0f%s", v, unit)
			}
			return fmt.Sprintf("%.1f%s", v, unit)
		}
		v /= 1024
	}
	return fmt.Sprintf("%.1fP", v)
}

// cmdNetstat is BusyBox netstat(8): sshd listening, and the caller's own
// connection.
func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	var listen, all, numeric, progs bool
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		listen = listen || strings.Contains(a, "l")
		all = all || strings.Contains(a, "a")
		numeric = numeric || strings.Contains(a, "n")
		progs = progs || strings.Contains(a, "p")
	}
	switch {
	case all:
		p.Printf("Active Internet connections (servers and established)\n")
	case listen:
		p.Printf("Active Internet connections (only servers)\n")
	default:
		p.Printf("Active Internet connections (w/o servers)\n")
	}
	header := "Proto Recv-Q Send-Q Local Address           Foreign Address         State       "
	if progs {
		header += " PID/Program name"
	}
	p.Printf("%s\n", header)
	port := "ssh"
	if numeric {
		port = "22"
	}
	row := func(proto, local, foreign, state, prog string) {
		line := fmt.Sprintf("%-5s %6d %6d %-23s %-23s %-12s", proto, 0, 0, local, foreign, state)
		if progs {
			line += prog
		}
		p.Printf("%s\n", line)
	}
	if listen || all {
		row("tcp", "0.0.0.0:"+port, "0.0.0.0:*", "LISTEN", "1/sshd")
		row("tcp", "0.0.0.0:2375", "0.0.0.0:*", "LISTEN", fmt.Sprintf("%d/dockerd", dockerdPID))
		row("tcp", ":::"+port, ":::*", "LISTEN", "1/sshd")
	}
	if !listen || all {
		if peer, ok := p.Sh.FS.Meta(env.MetaPeer); ok && peer != "" {
			local := e.Config.Hostname + ":" + port
			if numeric {
				local = e.Config.IPv4 + ":22"
			}
			if host, pport, err := net.SplitHostPort(peer); err == nil {
				peer = host + ":" + pport
			}
			row("tcp", local, peer, "ESTABLISHED", fmt.Sprintf("%d/sshd-session:", sshdMonitorPID))
		}
	}
	return 0
}

// cmdHostname is BusyBox hostname(1), resolving through /etc/hosts.
func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 {
		switch p.Args[1] {
		case "-i":
			p.Printf("%s \n", e.Config.IPv4)
			return 0
		case "-d":
			p.Printf("\n")
			return 0
		case "-s", "-f":
		default:
			if !strings.HasPrefix(p.Args[1], "-") {
				p.Errorf("hostname: sethostname: Operation not permitted")
				return 1
			}
		}
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

// cmdApk is apk-tools 2.14.13. The pod has no cached index and no route to
// packages.wolfi.dev, so only what is installed can be selected.
func (e *Env) cmdApk(ctx context.Context, proc *shell.Proc) int {
	var sub string
	var args []string
	verbose := 0
	refresh := false
	for _, a := range proc.Args[1:] {
		switch {
		case a == "--version" || a == "-V":
			proc.Printf("apk-tools 2.14.13, compiled for x86_64.\n")
			return 0
		case a == "-v" || a == "--verbose":
			verbose++
		case a == "-vv":
			verbose += 2
		case a == "--no-cache" || a == "-U" || a == "--update-cache":
			refresh = true
		case strings.HasPrefix(a, "-"):
		case sub == "":
			sub = a
		default:
			args = append(args, a)
		}
	}
	world := sub == "add" || sub == "del" || sub == "update" || sub == "upgrade" || sub == "fix"
	if world && proc.Sh.FS.User != "root" {
		proc.Errorf("ERROR: Unable to lock database: Permission denied\nERROR: Failed to open apk database: Permission denied")
		return 99
	}
	openRepo := func() {
		if refresh || sub == "update" {
			if e.OnOutbound != nil {
				e.OnOutbound("apk", proc.Args[1:])
			}
			proc.Printf("fetch %s/x86_64/APKINDEX.tar.gz\n", repository)
			action := "fetching"
			if !refresh {
				action = "updating and opening"
			}
			proc.Errorf("WARNING: %s %s: temporary error (try again later)", action, repository)
			return
		}
		proc.Errorf("WARNING: opening from cache %s: No such file or directory", repository)
	}
	switch sub {
	case "":
		proc.Printf("apk-tools 2.14.13, compiled for x86_64.\n\nusage: apk [<OPTIONS>...] COMMAND [<ARGUMENTS>...]\n\n" +
			"Package installation and removal:\n  add        Add packages to WORLD and commit changes\n" +
			"  del        Remove packages from WORLD and commit changes\n\n" +
			"System maintenance:\n  fix        Fix, reinstall or upgrade packages without modifying WORLD\n" +
			"  update     Update repository indexes\n  upgrade    Install upgrades available from repositories\n" +
			"  cache      Manage the local package cache\n\n" +
			"Querying package information:\n  info       Give detailed information about packages or repositories\n" +
			"  list       List packages matching a pattern or other criteria\n" +
			"  dot        Render dependencies as graphviz graphs\n  policy     Show repository policy for packages\n" +
			"  search     Search for packages by name or description\n\n" +
			"This apk has coffee making abilities.\n")
		return 1
	case "update":
		openRepo()
		proc.Printf("2 unavailable, 0 stale; %d distinct packages available\n", len(installed))
		return 2
	case "add":
		openRepo()
		var missing []string
		for _, a := range args {
			name, _, _ := strings.Cut(a, "=")
			if !slices.ContainsFunc(installed, func(pk apkPackage) bool { return pk.name == name }) {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			var b strings.Builder
			b.WriteString("ERROR: unable to select packages:")
			for _, m := range missing {
				fmt.Fprintf(&b, "\n  %s (no such package):\n    required by: world[%s]", m, m)
			}
			proc.Errorf("%s", b.String())
			return len(missing)
		}
		var total int64
		for _, pk := range installed {
			total += pk.size
		}
		proc.Printf("OK: %d MiB in %d packages\n", total>>20, len(installed))
		return 0
	case "info":
		return apkInfo(proc, args, verbose)
	default:
		return proc.Delegate(ctx)
	}
}

func apkInfo(p *shell.Proc, args []string, verbose int) int {
	if len(args) == 0 {
		names := slices.Clone(installed)
		slices.SortFunc(names, func(a, b apkPackage) int { return strings.Compare(a.name, b.name) })
		for _, pk := range names {
			switch {
			case verbose >= 2:
				p.Printf("%s-%s - %s\n", pk.name, pk.version, pk.description)
			case verbose == 1:
				p.Printf("%s-%s\n", pk.name, pk.version)
			default:
				p.Printf("%s\n", pk.name)
			}
		}
		return 0
	}
	for _, a := range args {
		i := slices.IndexFunc(installed, func(pk apkPackage) bool { return pk.name == a })
		if i < 0 {
			continue
		}
		pk := installed[i]
		id := pk.name + "-" + pk.version
		p.Printf("%s description:\n%s\n\n%s webpage:\nhttps://wolfi.dev\n\n%s installed size:\n%s\n\n",
			id, pk.description, id, id, apkSize(pk.size))
	}
	return 0
}

// apkSize formats a size as apk_get_human_size does.
func apkSize(n int64) string {
	v := float64(n)
	units := []string{"B", "KiB", "MiB", "GiB"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.0f %s", v, units[i])
}
