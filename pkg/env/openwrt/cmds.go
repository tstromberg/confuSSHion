package openwrt

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// busyboxVersion is the BusyBox release the system ships.
const busyboxVersion = "1.36.1"

var openwrtApplets = []string{
	"[", "[[", "ash", "awk", "basename", "base64", "blkid", "cat", "chgrp", "chmod", "chown", "chpasswd",
	"chroot", "clear", "cmp", "cp", "crond", "crontab", "cut", "date", "dd", "df", "dirname", "dmesg", "du",
	"echo", "egrep", "env", "expr", "false", "fdisk", "fgrep", "find", "free", "grep", "gunzip", "gzip",
	"halt", "head", "hexdump", "hostname", "id", "ifconfig", "ip", "kill", "killall", "ln", "logger", "login",
	"ls", "lsmod", "md5sum", "mkdir", "mkfifo", "mknod", "mktemp", "mount", "mv", "nc", "netstat", "nice",
	"nohup", "nslookup", "passwd", "pgrep", "pidof", "ping", "pkill", "poweroff", "printf", "ps", "pwd",
	"readlink", "reboot", "rm", "rmdir", "route", "sed", "seq", "sh", "sha256sum", "sleep", "sort", "strings",
	"sync", "sysctl", "tail", "tar", "tee", "telnet", "test", "tftp", "time", "top", "touch", "tr", "traceroute", "traceroute6", "true",
	"umount", "uname", "uniq", "uptime", "vi", "wc", "wget", "which", "whoami", "xargs", "yes", "zcat",
}

// BusyBoxVersion implements env.BusyBoxProvider.
func (*Env) BusyBoxVersion() string { return busyboxVersion }

func (e *Env) busyboxConfig() *busybox.Config {
	return &busybox.Config{
		Version:   busyboxVersion,
		BuildDate: "2025-04-21 12:59:19 UTC",
		Copyright: "BusyBox is copyrighted by many authors between 1998-2015.\n" +
			"Licensed under GPLv2. See source distribution for detailed copyright notices.",
		Hostname:         e.Config.Hostname,
		KernelRelease:    kernelRelease,
		KernelVersion:    kernelVersion,
		Machine:          "mips",
		OS:               "GNU/Linux",
		StrictUname:      true,
		CompactID:        true,
		IPv4:             e.Config.IPv4,
		Gateway:          e.Config.Gateway,
		BootTime:         e.BootTime,
		Load:             [3]float64{0.06, 0.04, 0.01},
		ShellName:        "ash",
		ShellPPID:        912,
		TopShowCPUColumn: true,
		TopAllProcs:      true,
		TopCPUSummary:    "CPU:   0% usr   1% sys   0% nic  99% idle   0% io   0% irq   0% sirq",
		Mem: busybox.Memory{
			TotalKB:     memTotalKB,
			UsedKB:      52880,
			FreeKB:      148204,
			SharedKB:    1240,
			BuffersKB:   12480,
			CachedKB:    41220,
			AvailableKB: 186412,
			ModernFree:  true,
		},
		Applets: openwrtApplets,
		Processes: []busybox.Process{
			{PID: 1, PPID: 0, User: "root", VSZ: 1844, Stat: "S", Cmd: "procd", Args: "/sbin/procd"},
			{PID: 412, PPID: 1, User: "ubus", VSZ: 1320, Stat: "S", Cmd: "ubusd", Args: "/sbin/ubusd"},
			{PID: 618, PPID: 1, User: "root", VSZ: 1524, Stat: "S", Cmd: "logd", Args: "/sbin/logd -S 64"},
			{PID: 804, PPID: 1, User: "root", VSZ: 2140, Stat: "S", Cmd: "netifd", Args: "/sbin/netifd"},
			{
				PID: 912, PPID: 1, User: "root", VSZ: 1620, Stat: "S", Cmd: "dropbear",
				Args: "/usr/sbin/dropbear -F -P /var/run/dropbear.1.pid -p 22 -K 300 -T 3",
			},
			{
				PID: 1024, PPID: 1, User: "dnsmasq", VSZ: 2480, Stat: "S", Cmd: "dnsmasq",
				Args: "/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.cfg01411c -k -x /var/run/dnsmasq/dnsmasq.cfg01411c.pid",
			},
			{
				PID: 1108, PPID: 1, User: "root", VSZ: 1984, Stat: "S", Cmd: "uhttpd",
				Args: "/usr/sbin/uhttpd -f -h /www -r OpenWrt -x /cgi-bin -u /ubus -t 60 -T 30 -k 20 -A 1 -n 3 -N 100 -R -p 0.0.0.0:80",
			},
			{PID: containerdPID, PPID: 1, User: "root", VSZ: 42180, Stat: "S", Cmd: "containerd", Args: "/usr/bin/containerd"},
			{
				PID: dockerdPID, PPID: 1, User: "root", VSZ: 68420, Stat: "S", Cmd: "dockerd",
				Args: "/usr/bin/dockerd --config-file=/tmp/dockerd/daemon.json -H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375",
			},
			{
				PID: dockerShimPID, PPID: 1, User: "root", VSZ: 13120, Stat: "S", Cmd: "containerd-shim",
				Args: "/usr/bin/containerd-shim-runc-v2 -namespace moby -address /tmp/run/containerd/containerd.sock",
			},
			{
				PID: dockerAppPID, PPID: dockerShimPID, User: "root", VSZ: 1420, Stat: "S", Cmd: "sh",
				Args: "/bin/sh -c while true; do sleep 300; done",
			},
		},
		Sites:             e.WebSites(),
		LookupUser:        e.LookupPersonaUser,
		Fetcher:           e.Fetcher,
		OnOutbound:        e.OnOutbound,
		WgetUA:            "Wget",
		CurlUA:            "curl/8.10.1",
		DropbearVersion:   "Dropbear v2024.85",
		DropbearListenErr: "dropbear: Failed listening on '22': Error listening: Address in use",
		OutboundErrFormat: "%s: can't connect to remote host: Network is unreachable",
	}
}

// Commands returns the map of native OpenWrt 24.10.1 mipsel commands.
func (e *Env) Commands() map[string]shell.Command {
	bbCfg := e.busyboxConfig()
	cmds := busybox.BaseCommands(bbCfg)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	reg(cmdDmesg, "/bin/dmesg", "/usr/bin/dmesg")
	reg(unixcmd.Vi(unixcmd.ViBusyBox), "/bin/vi", "/usr/bin/vi")
	reg(cmdDf, "/bin/df", "/usr/bin/df")
	reg(cmdDu, "/bin/du", "/usr/bin/du")
	reg(cmdMount, "/bin/mount", "/usr/bin/mount")
	reg(cmdUmount, "/bin/umount", "/usr/bin/umount", "/sbin/umount")
	reg(cmdBlock, "/sbin/block", "/usr/sbin/block")
	reg(cmdBlkid, "/sbin/blkid", "/usr/sbin/blkid")
	reg(cmdFdisk, "/sbin/fdisk", "/usr/sbin/fdisk", "/bin/fdisk")

	// OpenWrt-specific tools.
	reg(e.cmdUci, "/sbin/uci", "/usr/bin/uci")
	reg(cmdOpkg, "/bin/opkg", "/usr/bin/opkg")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(cmdIwinfo, "/usr/bin/iwinfo")
	reg(e.cmdLogread, "/sbin/logread", "/usr/bin/logread")
	reg(e.cmdUbus, "/bin/ubus", "/sbin/ubus")

	// Networking & firewall.
	reg(e.cmdIP, "/sbin/ip", "/usr/sbin/ip", "/bin/ip")
	reg(e.cmdIfconfig, "/sbin/ifconfig", "/bin/ifconfig")
	reg(e.cmdRoute, "/sbin/route", "/bin/route")
	reg(e.cmdNetstat, "/bin/netstat", "/usr/bin/netstat")
	reg(debianriscv.CmdNft, "/usr/sbin/nft", "/sbin/nft")

	// Admin & extra outbound stubs.
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/ash",
		HashPrefix: "$5$", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd", "/usr/sbin/adduser", "/bin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel", "/usr/sbin/deluser", "/bin/deluser")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/addgroup", "/usr/sbin/groupdel")
	reg(busybox.OutboundStub(bbCfg), "/usr/bin/ssh", "/usr/bin/dbclient", "/usr/bin/scp")

	return cmds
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
	var human, showType, posix bool
	var operands []string
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
				case 'k':
					human = false
				case 'T':
					showType = true
				case 'P':
					posix = true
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

	sizeHdr, useHdr := "1K-blocks", "Use%"
	if posix {
		sizeHdr, useHdr = "1024-blocks", "Capacity"
	}
	switch {
	case showType && human:
		proc.Printf("%-20s %-10s %9s %9s %9s %4s %s\n", "Filesystem", "Type", "Size", "Used", "Available", useHdr, "Mounted on")
	case showType:
		proc.Printf("%-20s %-10s %10s %9s %9s %4s %s\n", "Filesystem", "Type", sizeHdr, "Used", "Available", useHdr, "Mounted on")
	case human:
		proc.Printf("%-20s %9s %9s %9s %4s %s\n", "Filesystem", "Size", "Used", "Available", useHdr, "Mounted on")
	default:
		proc.Printf("%-20s %10s %9s %9s %4s %s\n", "Filesystem", sizeHdr, "Used", "Available", useHdr, "Mounted on")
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
			"dockerd.globals=globals",
			"dockerd.globals.data_root='/opt/docker/'",
			"dockerd.globals.log_level='warn'",
			"dockerd.globals.hosts='unix:///var/run/docker.sock' 'tcp://0.0.0.0:2375'",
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
		case "dockerd.globals.data_root":
			p.Printf("/opt/docker/\n")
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
		p.Printf("containerd - 1.7.24-r1\n")
		p.Printf("dnsmasq - 2.90-r4\n")
		p.Printf("docker - 27.3.1-r1\n")
		p.Printf("dockerd - 27.3.1-r1\n")
		p.Printf("dropbear - 2024.86-r1\n")
		p.Printf("firewall4 - 2024.12.18~18fc0ead-r1\n")
		p.Printf("kernel - 6.6.86~c2b3d87a-r1\n")
		p.Printf("luci - 24.364.71483~a1fe0b4\n")
		p.Printf("nftables-json - 1.1.1-r1\n")
		p.Printf("runc - 1.1.14-r1\n")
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
	ts := p.Sh.Login.UTC().Format("Mon Jan _2 15:04:05 2006") // this session's own login
	p.Printf("%s daemon.info dropbear[912]: Child connection from 10.48.0.2:49210\n", ts)
	p.Printf("%s authpriv.notice dropbear[912]: Password auth succeeded for '%s' from 10.48.0.2:49210\n", ts, p.Sh.FS.User)
	p.Printf("%s daemon.info dnsmasq-dhcp[1024]: DHCPACK(br-lan) %s %s %s\n", ts, e.Config.IPv4, defaultLANMAC, e.Config.Hostname)
	return 0
}

func (e *Env) cmdUbus(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "list" {
		p.Printf("dhcp\ndhcp.ipv4leases\nfile\nlog\nluci\nnetwork\nnetwork.device\n" +
			"network.interface\nnetwork.interface.lan\nnetwork.interface.wan\nservice\nsystem\nuci\n")
		return 0
	}
	p.Printf("{\n\t\"kernel\": \"%s\",\n\t\"hostname\": \"%s\",\n\t\"system\": \"%s\",\n"+
		"\t\"release\": {\n\t\t\"distribution\": \"OpenWrt\",\n\t\t\"version\": \"%s\"\n\t}\n}\n",
		kernelRelease, e.Config.Hostname, cpuModelName, openwrtVersion)
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev wan proto dhcp src %s\n", e.Config.Gateway, e.Config.WANIPv4)
		p.Printf("172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n")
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
	p.Printf("4: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\n" +
		"    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff\n" +
		"    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n")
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
	p.Printf("tcp        0      0 0.0.0.0:2375            0.0.0.0:*               LISTEN      %d/dockerd\n", dockerdPID)
	p.Printf("tcp        0      0 %-23s 10.48.0.2:49210         ESTABLISHED 912/dropbear\n", e.Config.WANIPv4+":22")
	return 0
}
