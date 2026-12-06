package openwrt

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const busyboxBanner = "BusyBox v1.36.1 (2025-04-21 12:59:19 UTC) multi-call binary.\n" +
	"BusyBox is copyrighted by many authors between 1998-2015.\n" +
	"Licensed under GPLv2. See source distribution for detailed copyright notices.\n\n" +
	"Usage: busybox [function [arguments]...]\n" +
	"   or: busybox --list\n" +
	"   or: function [arguments]...\n\n" +
	"Currently defined functions:\n" +
	"\t[, [[, ash, awk, basename, base64, blkid, cat, chgrp, chmod, chown, chpasswd, chroot, clear, cmp, cp, crond,\n" +
	"\tcrontab, cut, date, dd, df, dirname, dmesg, du, echo, egrep, env, expr, false, fdisk, fgrep, find, free,\n" +
	"\tgrep, gunzip, gzip, halt, head, hexdump, hostname, id, ifconfig, ip, kill, killall, ln, logger, login, ls,\n" +
	"\tlsmod, md5sum, mkdir, mkfifo, mknod, mktemp, mount, mv, nc, netstat, nice, nohup, nslookup, passwd, pgrep,\n" +
	"\tpidof, ping, pkill, poweroff, printf, ps, pwd, readlink, reboot, rm, rmdir, route, sed, seq, sh, sha256sum,\n" +
	"\tsleep, sort, strings, sync, sysctl, tail, tar, tee, telnet, test, tftp, time, top, touch, tr, true, umount,\n" +
	"\tuname, uniq, uptime, vi, wc, wget, which, whoami, xargs, yes, zcat\n"

// Commands returns the map of native OpenWrt 24.10.1 mipsel commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name)
	}

	reg(shell.BusyBoxSh, "/bin/ash", "/bin/sh", "/usr/bin/sh")
	reg(debianriscv.CmdWhich, "/bin/which", "/usr/bin/which")
	reg(debianriscv.CmdLs, "/bin/ls", "/usr/bin/ls")
	reg(debianriscv.CmdStat, "/bin/stat", "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/bin/tar", "/usr/bin/tar")
	reg(solaris11.CmdGNUDD, "/bin/dd", "/usr/bin/dd")

	reg(e.cmdUname, "/bin/uname", "/usr/bin/uname")
	reg(e.cmdHostname, "/bin/hostname", "/usr/bin/hostname")
	reg(cmdFree, "/bin/free", "/usr/bin/free")
	reg(e.cmdUptime, "/bin/uptime", "/usr/bin/uptime")
	reg(cmdDmesg, "/bin/dmesg", "/usr/bin/dmesg")
	reg(cmdPs, "/bin/ps", "/usr/bin/ps")
	reg(cmdTop, "/bin/top", "/usr/bin/top")
	reg(cmdPgrepPkill, "/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof",
		"/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof")
	reg(e.cmdID, "/bin/id", "/usr/bin/id")
	reg(cmdDf, "/bin/df", "/usr/bin/df")
	reg(cmdDu, "/bin/du", "/usr/bin/du")
	reg(cmdMount, "/bin/mount", "/usr/bin/mount")
	reg(cmdUmount, "/bin/umount", "/usr/bin/umount", "/sbin/umount")
	reg(debianriscv.CmdLsmod, "/sbin/lsmod", "/usr/sbin/lsmod", "/bin/lsmod", "/usr/bin/lsmod")
	reg(cmdBlock, "/sbin/block", "/usr/sbin/block")
	reg(cmdBlkid, "/sbin/blkid", "/usr/sbin/blkid")
	reg(cmdFdisk, "/sbin/fdisk", "/usr/sbin/fdisk", "/bin/fdisk")
	reg(debianriscv.CmdSysctl, "/sbin/sysctl", "/usr/sbin/sysctl")

	// OpenWrt-specific tools.
	reg(e.cmdUci, "/sbin/uci", "/usr/bin/uci")
	reg(cmdOpkg, "/bin/opkg", "/usr/bin/opkg")
	reg(cmdIwinfo, "/usr/bin/iwinfo")
	reg(e.cmdLogread, "/sbin/logread", "/usr/bin/logread")
	reg(cmdUbus, "/bin/ubus", "/sbin/ubus")

	// Networking & firewall.
	reg(e.cmdIP, "/sbin/ip", "/usr/sbin/ip", "/bin/ip")
	reg(e.cmdIfconfig, "/sbin/ifconfig", "/bin/ifconfig")
	reg(e.cmdRoute, "/sbin/route", "/bin/route")
	reg(e.cmdNetstat, "/bin/netstat", "/usr/bin/netstat")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "busybox"), "/bin/ping", "/usr/bin/ping")
	reg(func(_ context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "-V") {
			p.Errorf("Dropbear v2024.85")
			return 0
		}
		p.Errorf("dropbear: Failed listening on '22': Error listening: Address in use")
		return 1
	}, "/usr/sbin/dropbear")
	reg(debianriscv.CmdIptables, "/usr/sbin/iptables", "/sbin/iptables", "/usr/sbin/ip6tables", "/sbin/ip6tables")
	reg(debianriscv.CmdIptablesSave, "/usr/sbin/iptables-save", "/sbin/iptables-save")
	reg(debianriscv.CmdIptablesRestore, "/usr/sbin/iptables-restore", "/sbin/iptables-restore")
	reg(debianriscv.CmdNft, "/usr/sbin/nft", "/sbin/nft")

	// Admin & transfers.
	reg(cmdPasswd, "/usr/bin/passwd", "/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/sbin/chpasswd", "/bin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/ash",
		HashPrefix: "$5$", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd", "/usr/sbin/adduser", "/bin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel", "/usr/sbin/deluser", "/bin/deluser")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/addgroup", "/usr/sbin/groupdel")
	reg(cmdPower, "/sbin/reboot", "/sbin/poweroff", "/sbin/halt")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget", CurlUA: "curl/8.10.1"}
	reg(solaris11.NewWgetCommand(xferCfg), "/bin/wget", "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.cmdOutboundStub,
		"/bin/tftp", "/usr/bin/tftp", "/bin/nc", "/usr/bin/nc",
		"/bin/telnet", "/usr/bin/telnet", "/usr/bin/ssh", "/usr/bin/dbclient", "/usr/bin/scp")

	// BusyBox multi-call binary dispatcher (commonly probed by Mirai/IoT bots).
	reg(func(ctx context.Context, proc *shell.Proc) int {
		return dispatchBusyBox(ctx, proc, cmds)
	}, "/bin/busybox", "/usr/bin/busybox")

	return cmds
}

func dispatchBusyBox(ctx context.Context, proc *shell.Proc, cmds map[string]shell.Command) int {
	// Real BusyBox multi-call dispatch: if invoked via an applet symlink
	// (e.g. /bin/uname -> busybox), argv[0] selects the applet directly.
	if len(proc.Args) > 0 {
		arg0 := path.Base(proc.Args[0])
		if arg0 != "busybox" {
			for _, prefix := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"} {
				if fn, ok := cmds[prefix+arg0]; ok {
					sub := *proc
					sub.Path = prefix + arg0
					return fn(ctx, &sub)
				}
			}
		}
	}
	if len(proc.Args) < 2 || proc.Args[1] == "--help" {
		proc.Printf("%s", busyboxBanner)
		return 0
	}
	if proc.Args[1] == "--list" || proc.Args[1] == "--list-full" {
		proc.Printf("ash\nawk\nblkid\ncat\nchmod\nchown\ncp\ndf\ndmesg\ndu\necho\nfdisk\nfind\nfree\ngrep\nhostname\nid\n" +
			"ifconfig\nip\nkill\nkillall\nls\nlsmod\nmkdir\nmount\nmv\nnc\nnetstat\npasswd\npgrep\nping\npkill\n" +
			"ps\npwd\nrm\nroute\nsed\nsh\nsleep\nsysctl\ntar\ntelnet\ntftp\ntop\ntouch\numount\nuname\nuptime\n" +
			"wc\nwget\nwhich\nwhoami\n")
		return 0
	}
	applet := path.Base(proc.Args[1])
	for _, prefix := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"} {
		if fn, ok := cmds[prefix+applet]; ok {
			sub := *proc
			sub.Path = prefix + applet
			sub.Args = proc.Args[1:]
			return fn(ctx, &sub)
		}
	}
	proc.Errorf("%s: applet not found", applet)
	return 127
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showO bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm', 'p':
				showM = true
			case 'o':
				showO = true
			default:
				proc.Errorf("uname: unrecognized option: %c", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "Linux")
	}
	if showN {
		parts = append(parts, e.Config.Hostname)
	}
	if showR {
		parts = append(parts, kernelRelease)
	}
	if showV {
		parts = append(parts, kernelVersion)
	}
	if showM {
		parts = append(parts, "mips")
	}
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	div := 1
	if slices.Contains(p.Args[1:], "-m") {
		div = 1024
	}
	p.Printf("              total        used        free      shared  buff/cache   available\n")
	p.Printf("Mem:         %6d      %6d      %6d        %4d      %6d      %6d\n",
		memTotalKB/div, 52880/div, 148204/div, 1240/div, 53700/div, 186412/div)
	p.Printf("Swap:             0           0           0\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	dur := max(now.Sub(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s up %d days, %2d:%02d,  load average: 0.06, 0.04, 0.01\n", now.Format("15:04:05"), days, hours, mins)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] SoC Type: MediaTek MT7621 ver:1 eco:3\n")
	p.Printf("[    0.000000] MIPS: machine is Ubiquiti EdgeRouter X\n")
	p.Printf("[    0.618240] nand: device found, Manufacturer ID: 0x01, Chip ID: 0xda\n")
	p.Printf("[    0.624810] nand: AMD/Spansion S34ML02G1\n")
	p.Printf("[    0.628512] nand: 256 MiB, SLC, erase size: 128 KiB, page size: 2048, OOB size: 64\n")
	p.Printf("[    0.642100] 5 fixed-partitions partitions found on MTD device mt7621-nand\n")
	p.Printf("[    0.648920] Creating 5 MTD partitions on \"mt7621-nand\":\n")
	p.Printf("[    0.654120] 0x000000000000-0x000000080000 : \"u-boot\"\n")
	p.Printf("[    0.660410] 0x000000080000-0x0000000e0000 : \"u-boot-env\"\n")
	p.Printf("[    0.666190] 0x0000000e0000-0x000000140000 : \"factory\"\n")
	p.Printf("[    0.672080] 0x000000140000-0x000000440000 : \"kernel\"\n")
	p.Printf("[    0.678910] 0x000000440000-0x00000ff40000 : \"ubi\"\n")
	p.Printf("[    0.812440] ubi0: attaching mtd4\n")
	p.Printf("[    0.894120] ubi0: attached mtd4 (name \"ubi\", size 251 MiB)\n")
	p.Printf("[    1.124800] UBIFS (ubi0:0): Mounting in unauthenticated mode\n")
	p.Printf("[    1.412890] mt7530-mdio mdio-bus:1f: configuring for fixed/rgmii link mode\n")
	p.Printf("[    5.108422] procd: - init complete -\n")
	return 0
}

type procRow struct {
	user, stat, cmd, args string
	pid, ppid, vsz        int
}

func procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{pid: 1, ppid: 0, user: "root", vsz: 1844, stat: "S", cmd: "procd", args: "/sbin/procd"},
		{pid: 412, ppid: 1, user: "ubus", vsz: 1320, stat: "S", cmd: "ubusd", args: "/sbin/ubusd"},
		{pid: 618, ppid: 1, user: "root", vsz: 1524, stat: "S", cmd: "logd", args: "/sbin/logd -S 64"},
		{pid: 804, ppid: 1, user: "root", vsz: 2140, stat: "S", cmd: "netifd", args: "/sbin/netifd"},
		{
			pid: 912, ppid: 1, user: "root", vsz: 1620, stat: "S", cmd: "dropbear",
			args: "/usr/sbin/dropbear -F -P /var/run/dropbear.1.pid -p 22 -K 300 -T 3",
		},
		{
			pid: 1024, ppid: 1, user: "dnsmasq", vsz: 2480, stat: "S", cmd: "dnsmasq",
			args: "/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.cfg01411c -k -x /var/run/dnsmasq/dnsmasq.cfg01411c.pid",
		},
		{
			pid: 1108, ppid: 1, user: "root", vsz: 1984, stat: "S", cmd: "uhttpd",
			args: "/usr/sbin/uhttpd -f -h /www -r OpenWrt -x /cgi-bin -u /ubus -t 60 -T 30 -k 20 -A 1 -n 3 -N 100 -R -p 0.0.0.0:80",
		},
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, procRow{pid: vp.PID, ppid: vp.PPID, user: vp.User, vsz: 4096, stat: "S", cmd: vp.Cmd, args: vp.Args})
	}
	rows = append(rows,
		procRow{pid: p.Sh.PID, ppid: 912, user: p.Sh.FS.User, vsz: 1412, stat: "S", cmd: "ash", args: "-ash"},
		procRow{pid: p.PID, ppid: p.Sh.PID, user: p.Sh.FS.User, vsz: 1412, stat: "R", cmd: path.Base(p.Path), args: strings.Join(p.Args, " ")},
	)
	return rows
}

func cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("  PID USER       VSZ STAT COMMAND\n")
	for _, r := range procList(p) {
		p.Printf("%5d %-8s %5d %-4s %s\n", r.pid, r.user, r.vsz, r.stat, r.args)
	}
	return 0
}

func cmdTop(_ context.Context, p *shell.Proc) int {
	rows := procList(p)
	p.Printf("Mem: 106580K used, 148204K free, 1240K shrd, 12480K buff, 41220K cached\n")
	p.Printf("CPU:   0%% usr   1%% sys   0%% nic  99%% idle   0%% io   0%% irq   0%% sirq\n")
	p.Printf("Load average: 0.06 0.04 0.01 1/%d %d\n", len(rows), p.PID)
	p.Printf("  PID  PPID USER     STAT   VSZ %%VSZ CPU %%CPU COMMAND\n")
	for _, r := range rows {
		p.Printf("%5d %5d %-8s %-4s %5d   1%%   0   0%% %s\n", r.pid, r.ppid, r.user, r.stat, r.vsz, r.args)
	}
	return 0
}

func cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	rows := procList(p)
	procs := make([]solaris11.ProcessInfo, len(rows))
	for i, r := range rows {
		procs[i] = solaris11.ProcessInfo{PID: r.pid, Cmd: r.cmd, Args: r.args}
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunIDCompact(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

type openwrtDfRow struct {
	fs, fstype, hSize, hUsed, hAvail, pct, mount string
	sizeKB, usedKB, availKB                      uint64
}

func openwrtDfRows() []openwrtDfRow {
	return []openwrtDfRow{
		{"/dev/root", "squashfs", "5.5M", "5.5M", "0", "100%", "/rom", 5632, 5632, 0},
		{"tmpfs", "tmpfs", "124.4M", "148.0K", "124.3M", "0%", "/tmp", 127392, 148, 127244},
		{"tmpfs", "tmpfs", "512.0K", "0", "512.0K", "0%", "/dev", 512, 0, 512},
		{"ubi0:rootfs_data", "ubifs", "214.2M", "8.4M", "205.8M", "4%", "/overlay", 219340, 8602, 210738},
		{"overlayfs:/overlay", "overlay", "214.2M", "8.4M", "205.8M", "4%", "/", 219340, 8602, 210738},
	}
}

func cmdDf(_ context.Context, proc *shell.Proc) int {
	var human, showType bool
	var operands []string
	for _, arg := range proc.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
				case 'T':
					showType = true
				default:
				}
			}
			continue
		}
		operands = append(operands, arg)
	}

	allRows := openwrtDfRows()
	var selected []openwrtDfRow
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := proc.Abs(op)
			if _, err := proc.Sh.FS.Stat(absPath); err != nil {
				proc.Errorf("df: %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range allRows {
				mp := allRows[idx].mount
				matched := absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/")
				if matched && len(mp) > bestLen {
					bestIdx = idx
					bestLen = len(mp)
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, allRows[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = allRows
	}

	switch {
	case showType && human:
		proc.Printf("%-20s %-10s %9s %9s %9s %4s %s\n", "Filesystem", "Type", "Size", "Used", "Available", "Use%", "Mounted on")
	case showType:
		proc.Printf("%-20s %-10s %10s %9s %9s %4s %s\n", "Filesystem", "Type", "1K-blocks", "Used", "Available", "Use%", "Mounted on")
	case human:
		proc.Printf("%-20s %9s %9s %9s %4s %s\n", "Filesystem", "Size", "Used", "Available", "Use%", "Mounted on")
	default:
		proc.Printf("%-20s %10s %9s %9s %4s %s\n", "Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on")
	}
	for i := range selected {
		row := &selected[i]
		switch {
		case showType && human:
			proc.Printf("%-20s %-10s %9s %9s %9s %4s %s\n", row.fs, row.fstype, row.hSize, row.hUsed, row.hAvail, row.pct, row.mount)
		case showType:
			proc.Printf("%-20s %-10s %10d %9d %9d %4s %s\n", row.fs, row.fstype, row.sizeKB, row.usedKB, row.availKB, row.pct, row.mount)
		case human:
			proc.Printf("%-20s %9s %9s %9s %4s %s\n", row.fs, row.hSize, row.hUsed, row.hAvail, row.pct, row.mount)
		default:
			proc.Printf("%-20s %10d %9d %9d %4s %s\n", row.fs, row.sizeKB, row.usedKB, row.availKB, row.pct, row.mount)
		}
	}
	return exitCode
}

func cmdMount(_ context.Context, proc *shell.Proc) int {
	var pos []string
	var fsType string
	mountAction := false
	for idx := 1; idx < len(proc.Args); idx++ {
		arg := proc.Args[idx]
		switch {
		case arg == "-t" && idx+1 < len(proc.Args):
			idx++
			fsType = proc.Args[idx]
		case arg == "-o" && idx+1 < len(proc.Args):
			idx++
			mountAction = true
		case arg == "-a" || arg == "-r" || arg == "-w":
			mountAction = true
		case strings.HasPrefix(arg, "-"):
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) > 0 || mountAction {
		if proc.Sh.FS.User != "root" {
			proc.Errorf("mount: permission denied (are you root?)")
			return 1
		}
		if len(pos) >= 2 {
			proc.Errorf("mount: mounting %s on %s failed: No such device", pos[0], pos[1])
			return 1
		}
		if len(pos) == 1 {
			proc.Errorf("mount: can't find %s in /etc/fstab", pos[0])
			return 1
		}
		return 0
	}

	raw, err := proc.Sh.FS.ReadFile("/proc/mounts")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fsType != "" && fields[2] != fsType {
			continue
		}
		proc.Printf("%s on %s type %s (%s)\n", fields[0], fields[1], fields[2], fields[3])
	}
	return 0
}

func cmdUmount(_ context.Context, proc *shell.Proc) int {
	var targets []string
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			targets = append(targets, arg)
		}
	}
	if len(targets) == 0 {
		proc.Errorf("umount: BusyBox v1.36.1 multi-call binary\nUsage: umount [OPTIONS] FILESYSTEM|DIRECTORY")
		return 1
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("umount: must be superuser to umount")
		return 1
	}
	busyTargets := []string{"/", "/rom", "/overlay", "/proc", "/sys", "/tmp", "/dev", "/dev/pts"}
	for _, tgt := range targets {
		clean := path.Clean(proc.Abs(tgt))
		if slices.Contains(busyTargets, clean) {
			proc.Errorf("umount: can't unmount %s: Resource busy", tgt)
		} else {
			proc.Errorf("umount: can't unmount %s: Invalid argument", tgt)
		}
	}
	return 1
}

type duOpts struct {
	targets  []string
	maxDepth int
	human    bool
	allFiles bool
}

func parseDuArgs(args []string) duOpts {
	opts := duOpts{maxDepth: -1}
	summary := false
	for idx := 1; idx < len(args); idx++ {
		arg := args[idx]
		switch {
		case arg == "-d" && idx+1 < len(args):
			idx++
			if depth, err := strconv.Atoi(args[idx]); err == nil {
				opts.maxDepth = depth
			}
		case strings.HasPrefix(arg, "--max-depth="):
			if depth, err := strconv.Atoi(strings.TrimPrefix(arg, "--max-depth=")); err == nil {
				opts.maxDepth = depth
			}
		case len(arg) > 1 && arg[0] == '-' && arg[1] != '-':
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 's':
					summary = true
				case 'h':
					opts.human = true
				case 'a':
					opts.allFiles = true
				default:
				}
			}
		default:
			opts.targets = append(opts.targets, arg)
		}
	}
	if summary {
		opts.maxDepth = 0
	}
	if len(opts.targets) == 0 {
		opts.targets = []string{"."}
	}
	return opts
}

func duWalk(proc *shell.Proc, curAbs, curDisp string, depth int, opts duOpts) int64 {
	st, err := proc.Sh.FS.Lstat(curAbs)
	if err != nil {
		return 0
	}
	fmtSize := func(kb int64) string {
		if opts.human {
			return formatBusyBoxSize(kb)
		}
		return strconv.FormatInt(kb, 10)
	}
	if !st.Mode.IsDir() {
		kb := (st.Size + 1023) / 1024
		if kb == 0 && st.Size > 0 {
			kb = 1
		}
		if depth == 0 || (opts.allFiles && (opts.maxDepth < 0 || depth <= opts.maxDepth)) {
			proc.Printf("%s\t%s\n", fmtSize(kb), curDisp)
		}
		return kb
	}
	total := int64(4)
	if names, err := proc.Sh.FS.ReadDir(curAbs); err == nil {
		for _, name := range names {
			childDisp := path.Join(curDisp, name)
			if curDisp == "." {
				childDisp = "./" + name
			}
			total += duWalk(proc, path.Join(curAbs, name), childDisp, depth+1, opts)
		}
	}
	if opts.maxDepth < 0 || depth <= opts.maxDepth {
		proc.Printf("%s\t%s\n", fmtSize(total), curDisp)
	}
	return total
}

func cmdDu(_ context.Context, proc *shell.Proc) int {
	opts := parseDuArgs(proc.Args)
	exitCode := 0
	for _, tgt := range opts.targets {
		abs := proc.Abs(tgt)
		if _, err := proc.Sh.FS.Lstat(abs); err != nil {
			proc.Errorf("du: %s: No such file or directory", tgt)
			exitCode = 1
			continue
		}
		duWalk(proc, abs, tgt, 0, opts)
	}
	return exitCode
}

func formatBusyBoxSize(kb int64) string {
	switch {
	case kb >= 1<<20:
		return fmt.Sprintf("%.1fG", float64(kb)/(1<<20))
	case kb >= 1<<10:
		return fmt.Sprintf("%.1fM", float64(kb)/(1<<10))
	default:
		return fmt.Sprintf("%d.0K", kb)
	}
}

func cmdBlock(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 2 {
		proc.Errorf("Usage: block <info|mount|umount|detect>")
		return 1
	}
	switch proc.Args[1] {
	case "info":
		proc.Printf("/dev/root: VERSION=\"4.0\" MOUNT=\"/rom\" TYPE=\"squashfs\"\n")
		proc.Printf("/dev/ubi0_0: UUID=\"8d4e2f1a-6c9b-4a3e-9f1d-2b3c4d5e6f7a\" VERSION=\"w5r0\" MOUNT=\"/overlay\" TYPE=\"ubifs\"\n")
		return 0
	case "detect":
		proc.Printf("config 'global'\n\toption\tanon_swap\t'0'\n\toption\tanon_mount\t'0'\n" +
			"\toption\tauto_swap\t'1'\n\toption\tauto_mount\t'1'\n\toption\tdelay_root\t'5'\n\toption\tcheck_fs\t'0'\n")
		return 0
	case "mount", "umount":
		if proc.Sh.FS.User != "root" {
			proc.Errorf("block: must be root")
			return 1
		}
		return 0
	default:
		proc.Errorf("Usage: block <info|mount|umount|detect>")
		return 1
	}
}

func cmdBlkid(_ context.Context, proc *shell.Proc) int {
	var targets []string
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			targets = append(targets, arg)
		}
	}
	entries := []struct{ dev, line string }{
		{"/dev/root", `/dev/root: BLOCK_SIZE="131072" TYPE="squashfs"`},
		{"/dev/ubi0_0", `/dev/ubi0_0: UUID="8d4e2f1a-6c9b-4a3e-9f1d-2b3c4d5e6f7a" TYPE="ubifs"`},
	}
	matched := 0
	for _, ent := range entries {
		if len(targets) > 0 && !slices.Contains(targets, ent.dev) {
			continue
		}
		proc.Printf("%s\n", ent.line)
		matched++
	}
	if len(targets) > 0 && matched == 0 {
		return 2
	}
	return 0
}

func cmdFdisk(_ context.Context, proc *shell.Proc) int {
	listMode := false
	var targets []string
	for _, arg := range proc.Args[1:] {
		switch arg {
		case "-l":
			listMode = true
		default:
			if !strings.HasPrefix(arg, "-") {
				targets = append(targets, arg)
			}
		}
	}
	if proc.Sh.FS.User != "root" {
		target := "/dev/mtdblock0"
		if len(targets) > 0 {
			target = targets[0]
		}
		proc.Errorf("fdisk: can't open '%s': Permission denied", target)
		return 1
	}
	if len(targets) > 0 {
		for _, tgt := range targets {
			if _, err := proc.Sh.FS.Stat(proc.Abs(tgt)); err != nil {
				proc.Errorf("fdisk: can't open '%s': No such file or directory", tgt)
				return 1
			}
		}
		return 0
	}
	if listMode {
		// Pure NAND/UBI flash router has no partitioned block disks; BusyBox fdisk -l exits 0 with no output.
		return 0
	}
	proc.Errorf("BusyBox v1.36.1 multi-call binary\nUsage: fdisk [-ul] [-C CYLINDERS] [-H HEADS] [-S SECTORS] [-b SSZ] DISK")
	return 1
}

func (e *Env) cmdUci(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Printf("Usage: uci [<options>] <command> [<arguments>]\n")
		return 1
	}
	sub := p.Args[1]
	switch sub {
	case "show":
		target := ""
		if len(p.Args) > 2 {
			target = p.Args[2]
		}
		entries := []string{
			"system.@system[0]=system",
			"system.@system[0].hostname='" + e.Config.Hostname + "'",
			"system.@system[0].timezone='UTC'",
			"network.lan=interface",
			"network.lan.device='br-lan'",
			"network.lan.proto='static'",
			"network.lan.ipaddr='" + e.Config.IPv4 + "'",
			"network.lan.netmask='" + defaultNetmask + "'",
			"network.wan=interface",
			"network.wan.device='wan'",
			"network.wan.proto='dhcp'",
			"dropbear.@dropbear[0]=dropbear",
			"dropbear.@dropbear[0].PasswordAuth='on'",
			"dropbear.@dropbear[0].RootPasswordAuth='on'",
			"dropbear.@dropbear[0].Port='22'",
		}
		for _, line := range entries {
			if target == "" || strings.HasPrefix(line, target) {
				p.Printf("%s\n", line)
			}
		}
		return 0
	case "get":
		if len(p.Args) < 3 {
			p.Errorf("uci: Invalid argument")
			return 1
		}
		switch p.Args[2] {
		case "system.@system[0].hostname":
			p.Printf("%s\n", e.Config.Hostname)
			return 0
		case "network.lan.ipaddr":
			p.Printf("%s\n", e.Config.IPv4)
			return 0
		default:
			p.Errorf("uci: Entry not found")
			return 1
		}
	case "set", "delete", "add_list", "del_list", "commit", "changes":
		return 0
	default:
		p.Errorf("uci: Invalid command '%s'", sub)
		return 1
	}
}

func cmdOpkg(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Printf("usage: opkg [options...] sub-command [arguments...]\n")
		return 1
	}
	switch p.Args[1] {
	case "list-installed":
		p.Printf("base-files - 1656~0425664679\n")
		p.Printf("busybox - 1.36.1-r2\n")
		p.Printf("dnsmasq - 2.90-r4\n")
		p.Printf("dropbear - 2024.86-r1\n")
		p.Printf("firewall4 - 2024.12.18~18fc0ead-r1\n")
		p.Printf("kernel - 6.6.86~c2b3d87a-r1\n")
		p.Printf("luci - 24.364.71483~a1fe0b4\n")
		p.Printf("nftables-json - 1.1.1-r1\n")
		p.Printf("uci - 2023.08.10~5781664d-r1\n")
		p.Printf("uhttpd - 2023.06.25~34a8a74d-r4\n")
		return 0
	case "update":
		p.Printf("Downloading https://downloads.openwrt.org/releases/%s/targets/ramips/mt7621/packages/Packages.gz\n", openwrtVersion)
		p.Printf("Updated list of available packages in /var/opkg-lists/openwrt_core\n")
		return 0
	default:
		p.Printf("Package %s is up to date.\n", strings.Join(p.Args[2:], " "))
		return 0
	}
}

func cmdIwinfo(_ context.Context, p *shell.Proc) int {
	p.Printf("phy0-ap0  ESSID: \"OpenWrt-Office\"\n")
	p.Printf("          Access Point: C0:25:E9:4A:7B:12\n")
	p.Printf("          Mode: Master  Channel: 6 (2.437 GHz)  HT Mode: HT20\n")
	p.Printf("          Tx-Power: 20 dBm  Link Quality: 68/70\n")
	return 0
}

func (e *Env) cmdLogread(_ context.Context, p *shell.Proc) int {
	ts := time.Now().UTC().Add(-4 * time.Minute).Format("Mon Jan  2 15:04:05 2006")
	p.Printf("%s daemon.info dropbear[912]: Child connection from 10.48.0.2:49210\n", ts)
	p.Printf("%s authpriv.notice dropbear[912]: Password auth succeeded for '%s' from 10.48.0.2:49210\n", ts, p.Sh.FS.User)
	p.Printf("%s daemon.info dnsmasq-dhcp[1024]: DHCPACK(br-lan) %s %s %s\n", ts, e.Config.IPv4, defaultLANMAC, e.Config.Hostname)
	return 0
}

func cmdUbus(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "list" {
		p.Printf("dhcp\ndhcp.ipv4leases\nfile\nlog\nluci\nnetwork\nnetwork.device\n" +
			"network.interface\nnetwork.interface.lan\nnetwork.interface.wan\nservice\nsystem\nuci\n")
		return 0
	}
	p.Printf("{\n\t\"kernel\": \"%s\",\n\t\"hostname\": \"%s\",\n\t\"system\": \"%s\",\n"+
		"\t\"release\": {\n\t\t\"distribution\": \"OpenWrt\",\n\t\t\"version\": \"%s\"\n\t}\n}\n",
		kernelRelease, defaultHostname, cpuModelName, openwrtVersion)
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev wan proto dhcp src %s\n", e.Config.Gateway, e.Config.WANIPv4)
		p.Printf("192.168.1.0/24 dev br-lan proto kernel scope link src %s\n", e.Config.IPv4)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n"+
		"    inet %s/24 brd 192.168.1.255 scope global br-lan\n",
		defaultLANMAC, e.Config.IPv4)
	p.Printf("3: wan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n"+
		"    inet %s/24 scope global wan\n",
		defaultWANMAC, e.Config.WANIPv4)
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("br-lan    Link encap:Ethernet  HWaddr %s\n"+
		"          inet addr:%s  Bcast:192.168.1.255  Mask:%s\n"+
		"          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n\n",
		strings.ToUpper(defaultLANMAC), e.Config.IPv4, defaultNetmask)
	p.Printf("lo        Link encap:Local Loopback\n" +
		"          inet addr:127.0.0.1  Mask:255.0.0.0\n" +
		"          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n\n")
	p.Printf("wan       Link encap:Ethernet  HWaddr %s\n"+
		"          inet addr:%s  Bcast:10.48.0.255  Mask:%s\n"+
		"          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n",
		strings.ToUpper(defaultWANMAC), e.Config.WANIPv4, defaultNetmask)
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Kernel IP routing table\n")
	p.Printf("Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n")
	p.Printf("default         %-15s 0.0.0.0         UG    0      0        0 wan\n", e.Config.Gateway)
	p.Printf("192.168.1.0     *               255.255.255.0   U     0      0        0 br-lan\n")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      912/dropbear\n")
	p.Printf("tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1108/uhttpd\n")
	p.Printf("tcp        0      0 %-23s 10.48.0.2:49210         ESTABLISHED 912/dropbear\n", e.Config.WANIPv4+":22")
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "passwd: password for %s changed by root")
}

func cmdPower(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	if e.OnOutbound != nil {
		e.OnOutbound(path.Base(p.Args[0]), p.Args[1:])
	}
	p.Errorf("%s: can't connect to remote host: Network is unreachable", path.Base(p.Args[0]))
	return 1
}
