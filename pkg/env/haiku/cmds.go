package haiku

import (
	"context"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Commands returns the map of native Haiku OS commands keyed by resolved path.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 128)
	reg := func(fn shell.Command, names ...string) {
		for _, name := range names {
			cmds["/boot/system/bin/"+name] = fn
			cmds["/bin/"+name] = fn
		}
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "gawk", "nawk", "mawk")
	}
	reg(shell.Bash, "bash")
	reg(shell.Sh, "sh")

	reg(e.cmdUname, "uname")
	reg(e.cmdSysinfo, "sysinfo")
	reg(cmdPkgman, "pkgman")
	reg(e.cmdPs, "ps")
	reg(cmdTop, "top")
	reg(cmdDf, "df")
	reg(cmdMount, "mount")
	reg(cmdMountvolume, "mountvolume")
	reg(e.cmdIfconfig, "ifconfig")
	reg(e.cmdRoute, "route")
	reg(e.cmdNetstat, "netstat")
	reg(cmdListdev, "listdev")
	reg(cmdListusb, "listusb")
	reg(cmdDriveinfo, "driveinfo")
	reg(cmdListarea, "listarea")
	reg(cmdListsem, "listsem")
	reg(cmdListattr, "listattr")
	reg(cmdCatattr, "catattr")
	reg(cmdLsindex, "lsindex")
	reg(cmdQuery, "query")
	reg(e.cmdUptime, "uptime")
	reg(e.cmdHostname, "hostname")
	reg(cmdID, "id")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBPasswdOnly, DefaultHome: "/boot/home", DefaultShell: "/bin/bash",
		DefaultGroup: "users", MinUID: 1000, AllowNonRoot: true,
	}
	reg(shell.NewUseraddCmd(uadm), "useradd")
	reg(shell.NewUsermodCmd(uadm), "usermod")
	reg(shell.NewUserdelCmd(uadm), "userdel")
	reg(shell.NewGroupaddCmd(uadm), "groupadd")
	reg(cmdWho, "who")
	reg(cmdLs, "ls")
	reg(cmdStat, "stat")
	reg(cmdShutdown, "shutdown", "reboot")
	xferCfg := solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		WgetUA:     "Wget/1.24.5",
		CurlUA:     "curl/8.10.1",
	}
	reg(solaris11.NewWgetCommand(xferCfg), "wget")
	reg(solaris11.NewCurlCommand(xferCfg), "curl")
	reg(e.cmdOutboundStub, "scp", "ssh", "telnet", "nc")

	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showI, showO bool
	anyFlag := false
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || arg == "-" || !strings.HasPrefix(arg, "-") {
			proc.Errorf("uname: extra operand '%s'\nTry 'uname --help' for more information.", arg)
			return 1
		}
		if strings.HasPrefix(arg, "--") {
			anyFlag = true
			switch arg {
			case "--all":
				showS, showN, showR, showV, showM, showP, showO = true, true, true, true, true, true, true
			case "--kernel-name":
				showS = true
			case "--nodename":
				showN = true
			case "--kernel-release":
				showR = true
			case "--kernel-version":
				showV = true
			case "--machine":
				showM = true
			case "--processor":
				showP = true
			case "--hardware-platform":
				showI = true
			case "--operating-system":
				showO = true
			case "--help":
				proc.Printf("Usage: uname [OPTION]...\nPrint certain system information.  With no OPTION, same as -s.\n")
				return 0
			case "--version":
				proc.Printf("uname (GNU coreutils) 9.5\n")
				return 0
			default:
				proc.Errorf("uname: unrecognized option '%s'\nTry 'uname --help' for more information.", arg)
				return 1
			}
			continue
		}
		anyFlag = true
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
			case 'a':
				showS, showN, showR, showV, showM, showP, showO = true, true, true, true, true, true, true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm':
				showM = true
			case 'p':
				showP = true
			case 'i':
				showI = true
			case 'o':
				showO = true
			default:
				proc.Errorf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.", arg[i])
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var out []string
	if showS {
		out = append(out, "Haiku")
	}
	if showN {
		out = append(out, e.Config.Hostname)
	}
	if showR {
		out = append(out, "1")
	}
	if showV {
		out = append(out, kernelRevision+" "+kernelDate)
	}
	if showM {
		out = append(out, "x86_64")
	}
	if showP {
		out = append(out, "x86_64")
	}
	if showI {
		out = append(out, "unknown")
	}
	if showO {
		out = append(out, "Haiku")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdSysinfo(_ context.Context, p *shell.Proc) int {
	p.Printf("Kernel built on %s (%s)\n", kernelDate, kernelRevision)
	p.Printf("OS: Haiku 1 (x86_64)\n")
	p.Printf("Platform: x86_64\n")
	p.Printf("%d Intel Core i5-8250U, revision 806ea running at 1800MHz\n\n", e.Cores)
	p.Printf("CPU #0: \"Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz\"\n")
	p.Printf("        type 0, family 6, model 142, stepping 10\n")
	p.Printf("        Features: FPU VME DE PSE TSC MSR PAE MCE CX8 APIC SEP MTRR PGE MCA CMOV PAT PSE36 SSE SSE2 AVX AVX2\n\n")
	p.Printf("%d MiB total memory (max. %d MiB)\n", e.MemoryMB, e.MemoryMB)
	p.Printf("2140 MiB used (26%%)\n")
	p.Printf("Kernel boot time: %s\n", e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func cmdPkgman(_ context.Context, p *shell.Proc) int {
	sub := ""
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			sub = arg
			break
		}
	}
	switch sub {
	case "list", "":
		p.Printf("Status  Name                       Version                  Arch    Repository\n")
		p.Printf("--------------------------------------------------------------------------------\n")
		p.Printf("  S     haiku                      r1~beta5_hrev57937_129-1 x86_64  Haiku\n")
		p.Printf("  S     haiku_datatranslators      r1~beta5_hrev57937_129-1 x86_64  Haiku\n")
		p.Printf("  S     haiku_loader               r1~beta5_hrev57937_129-1 x86_64  Haiku\n")
		p.Printf("  S     bash                       5.2.037-1                x86_64  HaikuPorts\n")
		p.Printf("  S     coreutils                  9.5-1                    x86_64  HaikuPorts\n")
		p.Printf("  S     curl                       8.10.1-1                 x86_64  HaikuPorts\n")
		p.Printf("  S     openssh                    9.9p1-1                  x86_64  HaikuPorts\n")
		p.Printf("  S     openssl3                   3.3.2-1                  x86_64  HaikuPorts\n")
		p.Printf("  S     wget                       1.24.5-1                 x86_64  HaikuPorts\n")
		return 0
	case "refresh":
		p.Printf("Fetching repository \"Haiku\" ... done.\nFetching repository \"HaikuPorts\" ... done.\n")
		return 0
	default:
		p.Errorf("pkgman: cannot complete '%s': repository temporarily unreachable", sub)
		return 1
	}
}

func (*Env) cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("Id   Team   User     Name\n")
	p.Printf("------------------------------------------------------------\n")
	p.Printf("1    1      user     kernel_team\n")
	p.Printf("54   54     user     /boot/system/servers/package_daemon\n")
	p.Printf("88   88     user     /boot/system/servers/registrar\n")
	p.Printf("112  112    user     /boot/system/servers/app_server\n")
	p.Printf("144  144    user     /boot/system/servers/input_server\n")
	p.Printf("176  176    user     /boot/system/servers/net_server\n")
	p.Printf("204  204    user     /boot/system/Tracker\n")
	p.Printf("218  218    user     /boot/system/Deskbar\n")
	p.Printf("312  312    user     /boot/system/bin/sshd -D\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%-4d %-6d %-8s %s\n", vp.PID, vp.PID, vp.User, vp.Args)
	}
	p.Printf("%-4d %-6d user     /bin/bash\n", p.Sh.PID, p.Sh.PID)
	return 0
}

func cmdTop(_ context.Context, p *shell.Proc) int {
	p.Printf("Total CPU:   1.2%%  (kernel: 0.4%%, user: 0.8%%)\n\n")
	p.Printf("  THID   TEAM  %%CPU      USER    KERNEL  NAME\n")
	p.Printf("------------------------------------------------------------\n")
	p.Printf("     1      1   0.1%%     0.00s     1.42s  kernel_team\n")
	p.Printf("    54     54   0.2%%     0.12s     0.08s  package_daemon\n")
	p.Printf("   112    112   0.3%%     0.44s     0.18s  app_server\n")
	p.Printf("   176    176   0.1%%     0.21s     0.11s  net_server\n")
	p.Printf("   204    204   0.1%%     0.32s     0.09s  Tracker\n")
	p.Printf("   312    312   0.1%%     0.08s     0.04s  sshd\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%6d %6d   0.1%%     0.02s     0.01s  %s\n", vp.PID, vp.PID, path.Base(vp.Cmd))
	}
	p.Printf("%6d %6d   0.2%%     0.01s     0.01s  top\n", p.PID, p.PID)
	return 0
}

type haikuMountEntry struct {
	mount       string
	fsType      string
	totalHuman  string
	freeHuman   string
	flags       string
	device      string
	totalBlocks int64
	freeBlocks  int64
}

var haikuMounts = []haikuMountEntry{
	{mount: "/", fsType: "rootfs", totalHuman: "0 B", freeHuman: "0 B", totalBlocks: 0, freeBlocks: 0, flags: "-M--Q-W", device: ""},
	{mount: "/dev", fsType: "devfs", totalHuman: "0 B", freeHuman: "0 B", totalBlocks: 0, freeBlocks: 0, flags: "-M--Q-W", device: ""},
	{
		mount: "/boot", fsType: "bfs", totalHuman: "64.00 GiB", freeHuman: "51.42 GiB",
		totalBlocks: 134217728, freeBlocks: 107835560, flags: "AMIPQSW", device: "/dev/disk/scsi/0/0/0/0",
	},
	{
		mount: "/boot/system", fsType: "packagefs", totalHuman: "1.20 GiB", freeHuman: "0 B",
		totalBlocks: 2516582, freeBlocks: 0, flags: "AM--Q--", device: "",
	},
	{
		mount: "/boot/home/config", fsType: "packagefs", totalHuman: "184.00 MiB", freeHuman: "0 B",
		totalBlocks: 376832, freeBlocks: 0, flags: "AM--Q--", device: "",
	},
}

func resolveHaikuMount(absPath string) haikuMountEntry {
	best := haikuMounts[0]
	for _, entry := range haikuMounts[1:] {
		if absPath == entry.mount || strings.HasPrefix(absPath, entry.mount+"/") {
			if len(entry.mount) > len(best.mount) {
				best = entry
			}
		}
	}
	return best
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	blocksMode := false
	var targets []string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && arg != "-" {
			if strings.Contains(arg[1:], "b") {
				blocksMode = true
			}
			continue
		}
		targets = append(targets, arg)
	}

	var rows []haikuMountEntry
	if len(targets) == 0 {
		rows = haikuMounts
	} else {
		for _, tgt := range targets {
			abs := p.Abs(tgt)
			if _, err := p.Sh.FS.Stat(abs); err != nil {
				p.Errorf("df: %s: No such file or directory", tgt)
				return 1
			}
			rows = append(rows, resolveHaikuMount(abs))
		}
	}

	if blocksMode {
		p.Printf("Mount                   Type            Total Blocks  Free Blocks   Flags   Device\n")
		p.Printf("----------------------- --------------- ------------- ------------- ------- ---------------------\n")
		for _, r := range rows {
			p.Printf("%-23s %-15s %13d %13d %-7s %s\n",
				r.mount, r.fsType, r.totalBlocks, r.freeBlocks, r.flags, r.device)
		}
		return 0
	}

	p.Printf("Mount                   Type            Total     Free      Flags   Device\n")
	p.Printf("----------------------- --------------- --------- --------- ------- ---------------------\n")
	for _, r := range rows {
		p.Printf("%-23s %-15s %9s %9s %-7s %s\n",
			r.mount, r.fsType, r.totalHuman, r.freeHuman, r.flags, r.device)
	}
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("rootfs on / (rootfs)\n")
	p.Printf("devfs on /dev (devfs)\n")
	p.Printf("/dev/disk/scsi/0/0/0/0 on /boot (bfs, rw)\n")
	p.Printf("packagefs on /boot/system (packagefs, ro)\n")
	p.Printf("packagefs on /boot/home/config (packagefs, ro)\n")
	return 0
}

func cmdMountvolume(_ context.Context, p *shell.Proc) int {
	p.Printf("Mounted volumes:\n")
	p.Printf("  /boot                  bfs        64.00 GiB  (51.42 GiB free)  /dev/disk/scsi/0/0/0/0  \"Haiku\"\n")
	p.Printf("  /boot/system           packagefs   1.20 GiB  (0 B free)        -                       \"system\"\n")
	p.Printf("  /boot/home/config      packagefs 184.00 MiB  (0 B free)        -                       \"config\"\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("loop\n")
	p.Printf("\tHardware type: Local Loopback, Address: none\n")
	p.Printf("\tinet addr: 127.0.0.1, Mask: 255.0.0.0\n")
	p.Printf("\tMTU: 16384, Metric: 0, up loopback\n\n")
	p.Printf("/dev/net/ipro1000/0\n")
	p.Printf("\tHardware type: Ethernet, Address: %s\n", defaultMAC)
	p.Printf("\tinet addr: %s, Bcast: 10.48.2.255, Mask: %s\n", e.Config.IPv4, e.Config.Netmask)
	p.Printf("\tMTU: 1500, Metric: 0, 1000 MBit/s, up broadcast running simplex multicast\n")
	p.Printf("\tReceive: 482190 packets, 0 errors, 512041290 bytes, 0 mcasts, 0 dropped\n")
	p.Printf("\tTransmit: 291402 packets, 0 errors, 184210482 bytes, 0 mcasts, 0 dropped\n")
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("routes in table 0:\n")
	p.Printf("interface               destination     gateway         netmask         flags\n")
	p.Printf("/dev/net/ipro1000/0     default         %-15s 0.0.0.0         UG\n", e.Config.Gateway)
	p.Printf("/dev/net/ipro1000/0     10.48.2.0       *               255.255.255.0   U\n")
	p.Printf("loop                    127.0.0.0       *               255.0.0.0       U\n")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State\n")
	p.Printf("tcp        0      0 *:22                    *:*                     LISTEN\n")
	p.Printf("tcp        0      0 %-23s 10.48.2.2:54112         ESTABLISHED\n", e.Config.IPv4+":22")
	return 0
}

func cmdListdev(_ context.Context, p *shell.Proc) int {
	p.Printf("device Bridge (Host bridge) [6|0|0]\n  vendor 8086: Intel Corporation\n" +
		"  device 5914: Xeon E3-1200 v6/7th Gen Core Processor Host Bridge\n\n")
	p.Printf("device Display controller (VGA compatible controller, VGA controller) [3|0|0]\n  vendor 8086: Intel Corporation\n" +
		"  device 5917: UHD Graphics 620\n\n")
	p.Printf("device Serial bus controller (USB controller, XHCI) [12|3|48]\n  vendor 8086: Intel Corporation\n" +
		"  device 9d2f: Sunrise Point-LP USB 3.0 xHCI Controller\n\n")
	p.Printf("device Mass storage controller (SATA controller, AHCI 1.0) [1|6|1]\n  vendor 8086: Intel Corporation\n" +
		"  device 2922: 82801IR/IO/IH (ICH9R/DO/DH) 6 port SATA Controller\n\n")
	p.Printf("device Network controller (Ethernet controller) [2|0|0]\n  vendor 8086: Intel Corporation\n" +
		"  device 100e: 82540EM Gigabit Ethernet Controller\n\n")
	p.Printf("device Bridge (ISA bridge) [6|1|0]\n  vendor 8086: Intel Corporation\n" +
		"  device 9d4e: Sunrise Point LPC Controller/eSPI Controller\n")
	return 0
}

func cmdDriveinfo(_ context.Context, p *shell.Proc) int {
	target := "/dev/disk/scsi/0/0/0/raw"
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = p.Abs(arg)
			break
		}
	}
	if _, err := p.Sh.FS.Stat(target); err != nil {
		p.Errorf("driveinfo: cannot open %s: No such file or directory", target)
		return 1
	}
	p.Printf("%s\n"+
		"\tVendor:       Crucial\n"+
		"\tProduct:      M4-CT064M4SSD2\n"+
		"\tRevision:     070H\n"+
		"\tBlock size:   512 bytes\n"+
		"\tBlock count:  134217728\n"+
		"\tCapacity:     64.00 GiB (68719476736 bytes)\n"+
		"\tRemovable:    no\n"+
		"\tRead-only:    no\n", target)
	return 0
}

func cmdListusb(_ context.Context, p *shell.Proc) int {
	p.Printf("0000:0000 /dev/bus/usb/0/hub \"Haiku, Inc.\" \"XHCI RootHub\" ver. 0300\n")
	p.Printf("046d:c52b /dev/bus/usb/0/1 \"Logitech, Inc.\" \"Unifying Receiver\" ver. 0200\n")
	return 0
}

func cmdListarea(_ context.Context, p *shell.Proc) int {
	p.Printf("TEAM 1 (kernel_team):\n  ID      name                         address            size   alloc\n")
	p.Printf("  1       kernel_seg0ro                0xffffffff80000000 18432K 18432K\n")
	p.Printf("  2       slab area                    0xffffffff82000000 65536K 12288K\n")
	return 0
}

func cmdListsem(_ context.Context, p *shell.Proc) int {
	p.Printf("id      count   team  name\n")
	p.Printf("1       0       1     kernel_debugger\n")
	p.Printf("42      1       176   net_stack_lock\n")
	return 0
}

func cmdListattr(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage: listattr file ...")
		return 1
	}
	for _, f := range p.Args[1:] {
		if _, err := p.Sh.FS.Stat(p.Abs(f)); err != nil {
			p.Errorf("listattr: %s: No such file or directory", f)
			return 1
		}
		p.Printf("File: %s\n  Type         Size  Name\n-----------------------------------\n", f)
		p.Printf("  MIME String    11  \"BEOS:TYPE\"\n")
	}
	return 0
}

func cmdCatattr(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 3 {
		p.Errorf("usage: catattr attr file")
		return 1
	}
	if _, err := p.Sh.FS.Stat(p.Abs(p.Args[2])); err != nil {
		p.Errorf("catattr: %s: No such file or directory", p.Args[2])
		return 1
	}
	p.Printf("%s : string : text/plain\n", p.Args[2])
	return 0
}

func cmdLsindex(_ context.Context, p *shell.Proc) int {
	p.Printf("name\nsize\nlast_modified\nBEOS:TYPE\nMETA:name\nMETA:email\nMAIL:subject\n")
	return 0
}

func cmdQuery(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage: query predicate")
		return 1
	}
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf("%s, up %d days, %d hours, %d minutes\n", time.Now().UTC().Format("15:04:05"), days, hours, mins)
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(string) shell.IDInfo {
		return shell.IDInfo{User: "user", Group: "root", UID: 0, GID: 0}
	})
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("user     ttyp0        %s (10.48.2.2)\n", time.Now().UTC().Format("2006-01-02 15:04"))
	return 0
}

func cmdLs(_ context.Context, p *shell.Proc) int {
	showAll, longFmt := false, false
	var targets []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			if strings.ContainsAny(arg[1:], "aA") {
				showAll = true
			}
			if strings.Contains(arg[1:], "l") {
				longFmt = true
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	status := 0
	for _, tgt := range targets {
		abs := p.Abs(tgt)
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			p.Errorf("ls: cannot access '%s': No such file or directory", tgt)
			status = 2
			continue
		}
		if !node.Mode.IsDir() {
			printHaikuLs(p, tgt, node, longFmt)
			continue
		}
		names, err := p.Sh.FS.ReadDir(abs)
		if err != nil {
			p.Errorf("ls: %s: %v", tgt, err)
			status = 2
			continue
		}
		for _, name := range names {
			if !showAll && strings.HasPrefix(name, ".") {
				continue
			}
			if child, cErr := p.Sh.FS.Lstat(path.Join(abs, name)); cErr == nil {
				printHaikuLs(p, name, child, longFmt)
			}
		}
	}
	return status
}

func printHaikuLs(p *shell.Proc, name string, node vfs.Node, longFmt bool) {
	if !longFmt {
		p.Printf("%s\n", name)
		return
	}
	disp := name
	if node.Mode&fs.ModeSymlink != 0 && node.Target != "" {
		disp += " -> " + node.Target
	}
	p.Printf("%s 1 %-8s %-8s %8d %s %s\n",
		node.Mode.String(), "user", "root", node.Size, node.MTime.Format("Jan _2 15:04"), disp)
}

func cmdStat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		node, err := p.Sh.FS.Lstat(p.Abs(arg))
		if err != nil {
			p.Errorf("stat: cannot stat '%s': No such file or directory", arg)
			return 1
		}
		p.Printf("  File: %s\n  Size: %d\tBlocks: %d\tIO Block: 2048\n", arg, node.Size, (node.Size+511)/512)
		p.Printf("Access: (%04o/%s)  Uid: (    0/    user)   Gid: (    0/    root)\n", node.Mode.Perm(), node.Mode.String())
	}
	return 0
}

func cmdShutdown(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	p.Printf("System is shutting down...\n")
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	p.Errorf("%s: Connection timed out", tool)
	return 1
}
