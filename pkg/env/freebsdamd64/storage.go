package freebsdamd64

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

type nvmeDisk struct {
	name       string
	ctrl       string
	ns         string
	serial     string
	lunid      string
	efiUUID    string
	swapUUID   string
	zfsUUID    string
	labelIndex string
}

var freebsdNVMeDisks = []nvmeDisk{
	{
		name:       "nvd0",
		ctrl:       "nvme0",
		ns:         "nvme0ns1",
		serial:     "PHLJ942100A11P0BGN",
		lunid:      "01000000000000005cd2e40b12345601",
		efiUUID:    "7b1c2e40-8a11-11ef-9c2d-3cfdfe9a2c10",
		swapUUID:   "7b1c2e41-8a11-11ef-9c2d-3cfdfe9a2c10",
		zfsUUID:    "7b1c2e42-8a11-11ef-9c2d-3cfdfe9a2c10",
		labelIndex: "0",
	},
	{
		name:       "nvd1",
		ctrl:       "nvme1",
		ns:         "nvme1ns1",
		serial:     "PHLJ942100A21P0BGN",
		lunid:      "01000000000000005cd2e40b12345602",
		efiUUID:    "7b1c2e50-8a11-11ef-9c2d-3cfdfe9a2c10",
		swapUUID:   "7b1c2e51-8a11-11ef-9c2d-3cfdfe9a2c10",
		zfsUUID:    "7b1c2e52-8a11-11ef-9c2d-3cfdfe9a2c10",
		labelIndex: "1",
	},
}

type zfsDataset struct {
	name        string
	dsType      string
	used        string
	avail       string
	refer       string
	mountpoint  string
	canmount    string
	compression string
	atime       string
	quota       string
}

var freebsdZFSDatasets = []zfsDataset{
	{
		name: "zroot", dsType: "filesystem", used: "14.2G", avail: "882G", refer: "96K",
		mountpoint: "/zroot", canmount: "off", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/ROOT", dsType: "filesystem", used: "4.18G", avail: "882G", refer: "96K",
		mountpoint: "none", canmount: "off", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/ROOT/default", dsType: "filesystem", used: "4.18G", avail: "882G", refer: "4.07G",
		mountpoint: "/", canmount: "noauto", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/data", dsType: "filesystem", used: "6.80G", avail: "882G", refer: "6.78G",
		mountpoint: "/data", canmount: "on", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/home", dsType: "filesystem", used: "1.24G", avail: "882G", refer: "1.24G",
		mountpoint: "/home", canmount: "on", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/tmp", dsType: "filesystem", used: "184K", avail: "882G", refer: "184K",
		mountpoint: "/tmp", canmount: "on", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/usr", dsType: "filesystem", used: "1.92G", avail: "882G", refer: "96K",
		mountpoint: "/usr", canmount: "off", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/usr/local", dsType: "filesystem", used: "1.92G", avail: "882G", refer: "1.92G",
		mountpoint: "/usr/local", canmount: "on", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/var", dsType: "filesystem", used: "61.4M", avail: "882G", refer: "96K",
		mountpoint: "/var", canmount: "off", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/var/log", dsType: "filesystem", used: "48.2M", avail: "882G", refer: "48.2M",
		mountpoint: "/var/log", canmount: "on", compression: "lz4", atime: "off", quota: "none",
	},
	{
		name: "zroot/var/mail", dsType: "filesystem", used: "12.4M", avail: "882G", refer: "12.4M",
		mountpoint: "/var/mail", canmount: "on", compression: "lz4", atime: "on", quota: "none",
	},
	{
		name: "zroot/var/tmp", dsType: "filesystem", used: "728K", avail: "882G", refer: "728K",
		mountpoint: "/var/tmp", canmount: "on", compression: "lz4", atime: "off", quota: "none",
	},
}

var freebsdZFSSnapshots = []zfsDataset{
	{
		name: "zroot/ROOT/default@install", dsType: "snapshot", used: "112M", avail: "-", refer: "3.94G",
		mountpoint: "-", canmount: "-", compression: "lz4", atime: "-", quota: "-",
	},
	{
		name: "zroot/data@20261202", dsType: "snapshot", used: "4.12M", avail: "-", refer: "6.74G",
		mountpoint: "-", canmount: "-", compression: "lz4", atime: "-", quota: "-",
	},
	{
		name: "zroot/data@20261203", dsType: "snapshot", used: "5.84M", avail: "-", refer: "6.75G",
		mountpoint: "-", canmount: "-", compression: "lz4", atime: "-", quota: "-",
	},
	{
		name: "zroot/data@20261204", dsType: "snapshot", used: "6.20M", avail: "-", refer: "6.77G",
		mountpoint: "-", canmount: "-", compression: "lz4", atime: "-", quota: "-",
	},
	{
		name: "zroot/data@20261205", dsType: "snapshot", used: "3.84M", avail: "-", refer: "6.78G",
		mountpoint: "-", canmount: "-", compression: "lz4", atime: "-", quota: "-",
	},
}

func zfsDatasetProp(ds *zfsDataset, prop string) (val, source string, ok bool) {
	switch prop {
	case "name":
		return ds.name, "-", true
	case "type":
		return ds.dsType, "-", true
	case "used":
		return ds.used, "-", true
	case "avail", "available":
		return ds.avail, "-", true
	case "refer", "referenced":
		return ds.refer, "-", true
	case "mountpoint":
		src := "local"
		if ds.dsType == "snapshot" {
			src = "-"
		}
		return ds.mountpoint, src, true
	case "canmount":
		src := "default"
		if ds.canmount != "on" && ds.canmount != "-" {
			src = "local"
		}
		return ds.canmount, src, true
	case "compression":
		src := "inherited from zroot"
		if ds.name == "zroot" {
			src = "local"
		}
		return ds.compression, src, true
	case "atime":
		src := "inherited from zroot"
		if ds.name == "zroot" || ds.name == "zroot/var/mail" {
			src = "local"
		}
		return ds.atime, src, true
	case "quota":
		return ds.quota, "default", true
	case "recordsize":
		return "128K", "default", true
	case "checksum":
		return "on", "default", true
	case "sharenfs":
		return "off", "default", true
	default:
		return "", "", false
	}
}

func cmdZfs(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 2 {
		proc.Errorf("missing command\nusage: zfs command args ...")
		return 2
	}
	switch proc.Args[1] {
	case "list":
		return cmdZfsList(proc, proc.Args[2:])
	case "get":
		return cmdZfsGet(proc, proc.Args[2:])
	case "snapshot", "create", "destroy", "set", "send", "receive":
		if proc.Sh.FS.User != "root" {
			proc.Errorf("cannot %s: permission denied", proc.Args[1])
			return 1
		}
		return 0
	default:
		proc.Errorf("unrecognized command '%s'", proc.Args[1])
		return 2
	}
}

func cmdZfsList(proc *shell.Proc, args []string) int {
	noHeader := false
	dsType := "filesystem"
	cols := []string{"name", "used", "avail", "refer", "mountpoint"}
	var targets []string

	for idx := 0; idx < len(args); idx++ {
		arg := args[idx]
		switch {
		case arg == "-H":
			noHeader = true
		case arg == "-t" && idx+1 < len(args):
			idx++
			dsType = args[idx]
		case strings.HasPrefix(arg, "-t"):
			dsType = arg[2:]
		case arg == "-o" && idx+1 < len(args):
			idx++
			cols = strings.Split(args[idx], ",")
		case strings.HasPrefix(arg, "-o"):
			cols = strings.Split(arg[2:], ",")
		case strings.HasPrefix(arg, "-"):
			if strings.ContainsRune(arg[1:], 'H') {
				noHeader = true
			}
		default:
			targets = append(targets, arg)
		}
	}

	var rows []zfsDataset
	types := strings.Split(dsType, ",")
	wantFS := slices.Contains(types, "filesystem") || slices.Contains(types, "all")
	wantSnap := slices.Contains(types, "snapshot") || slices.Contains(types, "all")
	if wantFS {
		rows = append(rows, freebsdZFSDatasets...)
	}
	if wantSnap {
		rows = append(rows, freebsdZFSSnapshots...)
	}
	if len(targets) > 0 {
		var filtered []zfsDataset
		for _, tgt := range targets {
			found := false
			for idx := range rows {
				if rows[idx].name == tgt {
					filtered = append(filtered, rows[idx])
					found = true
				}
			}
			if !found {
				proc.Errorf("cannot open '%s': dataset does not exist", tgt)
				return 1
			}
		}
		rows = filtered
	}

	if !noHeader && len(cols) == 5 && cols[0] == "name" && cols[1] == "used" && cols[2] == "avail" && cols[3] == "refer" && cols[4] == "mountpoint" {
		nameWidth := 20
		for idx := range rows {
			if len(rows[idx].name)+2 > nameWidth {
				nameWidth = len(rows[idx].name) + 2
			}
		}
		proc.Printf("%-*s %5s  %5s  %5s  %s\n", nameWidth, "NAME", "USED", "AVAIL", "REFER", "MOUNTPOINT")
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-*s %5s  %5s  %5s  %s\n", nameWidth, row.name, row.used, row.avail, row.refer, row.mountpoint)
		}
		return 0
	}

	if !noHeader {
		headers := make([]string, len(cols))
		for idx, col := range cols {
			headers[idx] = strings.ToUpper(col)
		}
		proc.Printf("%s\n", strings.Join(headers, "\t"))
	}
	for idx := range rows {
		vals := make([]string, len(cols))
		for cIdx, col := range cols {
			val, _, ok := zfsDatasetProp(&rows[idx], strings.ToLower(col))
			if !ok {
				val = "-"
			}
			vals[cIdx] = val
		}
		proc.Printf("%s\n", strings.Join(vals, "\t"))
	}
	return 0
}

func cmdZfsGet(proc *shell.Proc, args []string) int {
	noHeader := false
	var pos []string
	for idx := 0; idx < len(args); idx++ {
		arg := args[idx]
		switch {
		case arg == "-H":
			noHeader = true
		case arg == "-o" && idx+1 < len(args):
			idx++
		case strings.HasPrefix(arg, "-"):
			if strings.ContainsRune(arg[1:], 'H') {
				noHeader = true
			}
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) == 0 {
		proc.Errorf("missing property argument\nusage: zfs get [-Hp] [-o field,...] all | property[,...] [filesystem|volume|snapshot ...]")
		return 2
	}
	propSpec := pos[0]
	var props []string
	if propSpec == "all" {
		props = []string{
			"type", "used", "available", "referenced", "mountpoint",
			"canmount", "compression", "atime", "quota", "recordsize", "checksum",
		}
	} else {
		props = strings.Split(propSpec, ",")
	}

	allRows := append(slices.Clone(freebsdZFSDatasets), freebsdZFSSnapshots...)
	rows := freebsdZFSDatasets
	if len(pos) > 1 {
		rows = nil
		for _, tgt := range pos[1:] {
			found := false
			for idx := range allRows {
				if allRows[idx].name == tgt {
					rows = append(rows, allRows[idx])
					found = true
					break
				}
			}
			if !found {
				proc.Errorf("cannot open '%s': dataset does not exist", tgt)
				return 1
			}
		}
	}

	if !noHeader {
		proc.Printf("%-24s %-14s %-16s %s\n", "NAME", "PROPERTY", "VALUE", "SOURCE")
	}
	for idx := range rows {
		row := &rows[idx]
		for _, prop := range props {
			val, src, ok := zfsDatasetProp(row, strings.ToLower(prop))
			if !ok {
				proc.Errorf("bad property list: invalid property '%s'", prop)
				return 2
			}
			if noHeader {
				proc.Printf("%s\t%s\t%s\t%s\n", row.name, prop, val, src)
			} else {
				proc.Printf("%-24s %-14s %-16s %s\n", row.name, prop, val, src)
			}
		}
	}
	return 0
}

func cmdZpool(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 2 {
		proc.Errorf("missing command\nusage: zpool command args ...")
		return 2
	}
	sub := proc.Args[1]
	args := proc.Args[2:]
	switch sub {
	case "list":
		return cmdZpoolList(proc, args)
	case "status":
		return cmdZpoolStatus(proc, args)
	case "iostat":
		return cmdZpoolIostat(proc, args)
	case "history":
		return cmdZpoolHistory(proc, args)
	default:
		proc.Errorf("unrecognized command '%s'", sub)
		return 2
	}
}

func cmdZpoolList(proc *shell.Proc, args []string) int {
	noHeader := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			if strings.ContainsRune(arg[1:], 'H') {
				noHeader = true
			}
			continue
		}
		if arg != "zroot" {
			proc.Errorf("cannot open '%s': no such pool", arg)
			return 1
		}
	}
	if noHeader {
		proc.Printf("zroot\t920G\t14.2G\t906G\t-\t-\t1%%\t1%%\t1.00x\tONLINE\t-\n")
		return 0
	}
	proc.Printf("NAME    SIZE  ALLOC   FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT\n")
	proc.Printf("zroot   920G  14.2G   906G        -         -     1%%     1%%  1.00x    ONLINE  -\n")
	return 0
}

func cmdZpoolStatus(proc *shell.Proc, args []string) int {
	healthyOnly := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			if strings.ContainsRune(arg[1:], 'x') {
				healthyOnly = true
			}
			continue
		}
		if arg != "zroot" {
			proc.Errorf("cannot open '%s': no such pool", arg)
			return 1
		}
	}
	if healthyOnly {
		proc.Printf("all pools are healthy\n")
		return 0
	}
	proc.Printf("  pool: zroot\n state: ONLINE\n  scan: scrub repaired 0B in 00:01:42 with 0 errors\nconfig:\n\n")
	proc.Printf("\tNAME        STATE     READ WRITE CKSUM\n")
	proc.Printf("\tzroot       ONLINE       0     0     0\n")
	proc.Printf("\t  mirror-0  ONLINE       0     0     0\n")
	proc.Printf("\t    nvd0p3  ONLINE       0     0     0\n")
	proc.Printf("\t    nvd1p3  ONLINE       0     0     0\n\n")
	proc.Printf("errors: No known data errors\n")
	return 0
}

func cmdZpoolIostat(proc *shell.Proc, args []string) int {
	verbose := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && strings.ContainsRune(arg[1:], 'v') {
			verbose = true
		}
	}
	proc.Printf("              capacity     operations     bandwidth\n")
	proc.Printf("pool        alloc   free   read  write   read  write\n")
	proc.Printf("----------  -----  -----  -----  -----  -----  -----\n")
	proc.Printf("zroot       14.2G   906G      2     14  28.4K   214K\n")
	if verbose {
		proc.Printf("  mirror-0  14.2G   906G      2     14  28.4K   214K\n")
		proc.Printf("    nvd0p3      -      -      1      7  14.2K   107K\n")
		proc.Printf("    nvd1p3      -      -      1      7  14.2K   107K\n")
	}
	proc.Printf("----------  -----  -----  -----  -----  -----  -----\n")
	return 0
}

func cmdZpoolHistory(proc *shell.Proc, args []string) int {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") && arg != "zroot" {
			proc.Errorf("cannot open '%s': no such pool", arg)
			return 1
		}
	}
	proc.Printf("History for 'zroot':\n")
	proc.Printf("2025-10-14.11:02:18 zpool create -o altroot=/mnt -O compress=lz4 -O atime=off -m none -f zroot mirror /dev/nvd0p3 /dev/nvd1p3\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o mountpoint=none zroot/ROOT\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o mountpoint=/ zroot/ROOT/default\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o mountpoint=/home zroot/home\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o mountpoint=/tmp -o setuid=off zroot/tmp\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o canmount=off -o mountpoint=/usr zroot/usr\n")
	proc.Printf("2025-10-14.11:02:19 zfs create zroot/usr/local\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o canmount=off -o mountpoint=/var zroot/var\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o exec=off -o setuid=off zroot/var/log\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o atime=on zroot/var/mail\n")
	proc.Printf("2025-10-14.11:02:19 zfs create -o setuid=off zroot/var/tmp\n")
	proc.Printf("2025-10-14.11:02:20 zpool set bootfs=zroot/ROOT/default zroot\n")
	proc.Printf("2025-10-18.09:14:02 zfs create -o mountpoint=/data zroot/data\n")
	proc.Printf("2026-12-01.03:00:01 zpool scrub zroot\n")
	return 0
}

func selectNVMeDisks(args []string) (disks []nvmeDisk, badName string) {
	var selected []nvmeDisk
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		clean := strings.TrimPrefix(arg, "/dev/")
		matched := false
		for idx := range freebsdNVMeDisks {
			if freebsdNVMeDisks[idx].name == clean {
				selected = append(selected, freebsdNVMeDisks[idx])
				matched = true
				break
			}
		}
		if !matched {
			return nil, arg
		}
	}
	if len(selected) == 0 {
		return freebsdNVMeDisks, ""
	}
	return selected, ""
}

func cmdGpart(_ context.Context, proc *shell.Proc) int {
	sub := "show"
	args := []string(nil)
	if len(proc.Args) > 1 {
		sub = proc.Args[1]
		args = proc.Args[2:]
	}
	switch sub {
	case "show":
		return runGpartShow(proc, args)
	case "list":
		return runGpartList(proc, args)
	case "status":
		proc.Printf("  Name  Status  Components\n")
		for idx := range freebsdNVMeDisks {
			disk := &freebsdNVMeDisks[idx]
			proc.Printf("%sp1      OK  %s\n", disk.name, disk.name)
			proc.Printf("%sp2      OK  %s\n", disk.name, disk.name)
			proc.Printf("%sp3      OK  %s\n", disk.name, disk.name)
		}
		return 0
	default:
		proc.Errorf("gpart: Unknown command: %s.", sub)
		return 1
	}
}

func runGpartShow(proc *shell.Proc, args []string) int {
	showLabels := false
	showProviders := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			if strings.ContainsRune(arg[1:], 'l') {
				showLabels = true
			}
			if strings.ContainsRune(arg[1:], 'p') {
				showProviders = true
			}
		}
	}
	disks, bad := selectNVMeDisks(args)
	if bad != "" {
		proc.Errorf("gpart: No such geom: %s.", bad)
		return 1
	}
	for idx := range disks {
		disk := &disks[idx]
		if idx > 0 {
			proc.Printf("\n")
		}
		proc.Printf("=>        40  1953525088  %s  GPT  (932G)\n", disk.name)
		p1, p2, p3 := "efi", "freebsd-swap", "freebsd-zfs"
		c1, c2, c3 := "1", "2", "3"
		if showLabels {
			p1 = "efiboot" + disk.labelIndex
			p2 = "swap" + disk.labelIndex
			p3 = "zfs" + disk.labelIndex
		}
		if showProviders {
			c1 = disk.name + "p1"
			c2 = disk.name + "p2"
			c3 = disk.name + "p3"
		}
		proc.Printf("          40      532480  %6s  %s  (260M)\n", c1, p1)
		proc.Printf("      532520    16777216  %6s  %s  (8.0G)\n", c2, p2)
		proc.Printf("    17309736  1936215392  %6s  %s  (923G)\n", c3, p3)
	}
	return 0
}

func runGpartList(proc *shell.Proc, args []string) int {
	disks, bad := selectNVMeDisks(args)
	if bad != "" {
		proc.Errorf("gpart: No such geom: %s.", bad)
		return 1
	}
	for idx := range disks {
		disk := &disks[idx]
		if idx > 0 {
			proc.Printf("\n")
		}
		proc.Printf("Geom name: %s\n", disk.name)
		proc.Printf("modified: false\n")
		proc.Printf("state: OK\n")
		proc.Printf("fwheads: 255\n")
		proc.Printf("fwsectors: 63\n")
		proc.Printf("last: 1953525127\n")
		proc.Printf("first: 40\n")
		proc.Printf("entries: 128\n")
		proc.Printf("scheme: GPT\n")
		proc.Printf("Providers:\n")
		proc.Printf("1. Name: %sp1\n", disk.name)
		proc.Printf("   Mediasize: 272629760 (260M)\n")
		proc.Printf("   Sectorsize: 512\n")
		proc.Printf("   Stripesize: 0\n")
		proc.Printf("   Stripeoffset: 20480\n")
		proc.Printf("   Mode: r0w0e0\n")
		proc.Printf("   efimedia: HD(1,GPT,%s,0x28,0x82000)\n", disk.efiUUID)
		proc.Printf("   rawuuid: %s\n", disk.efiUUID)
		proc.Printf("   rawtype: c12a7328-f81f-11d2-ba4b-00a0c93ec93b\n")
		proc.Printf("   label: efiboot%s\n", disk.labelIndex)
		proc.Printf("   length: 272629760\n")
		proc.Printf("   offset: 20480\n")
		proc.Printf("   type: efi\n")
		proc.Printf("   index: 1\n")
		proc.Printf("   end: 532519\n")
		proc.Printf("   start: 40\n")
		proc.Printf("2. Name: %sp2\n", disk.name)
		proc.Printf("   Mediasize: 8589934592 (8.0G)\n")
		proc.Printf("   Sectorsize: 512\n")
		proc.Printf("   Stripesize: 0\n")
		proc.Printf("   Stripeoffset: 272650240\n")
		proc.Printf("   Mode: r1w1e0\n")
		proc.Printf("   efimedia: HD(2,GPT,%s,0x82028,0x1000000)\n", disk.swapUUID)
		proc.Printf("   rawuuid: %s\n", disk.swapUUID)
		proc.Printf("   rawtype: 516e7cb5-6ecf-11d6-8ff8-00022d09712b\n")
		proc.Printf("   label: swap%s\n", disk.labelIndex)
		proc.Printf("   length: 8589934592\n")
		proc.Printf("   offset: 272650240\n")
		proc.Printf("   type: freebsd-swap\n")
		proc.Printf("   index: 2\n")
		proc.Printf("   end: 17309735\n")
		proc.Printf("   start: 532520\n")
		proc.Printf("3. Name: %sp3\n", disk.name)
		proc.Printf("   Mediasize: 991342280704 (923G)\n")
		proc.Printf("   Sectorsize: 512\n")
		proc.Printf("   Stripesize: 0\n")
		proc.Printf("   Stripeoffset: 8862584832\n")
		proc.Printf("   Mode: r1w1e1\n")
		proc.Printf("   efimedia: HD(3,GPT,%s,0x1082028,0x73681800)\n", disk.zfsUUID)
		proc.Printf("   rawuuid: %s\n", disk.zfsUUID)
		proc.Printf("   rawtype: 516e7cba-6ecf-11d6-8ff8-00022d09712b\n")
		proc.Printf("   label: zfs%s\n", disk.labelIndex)
		proc.Printf("   length: 991342280704\n")
		proc.Printf("   offset: 8862584832\n")
		proc.Printf("   type: freebsd-zfs\n")
		proc.Printf("   index: 3\n")
		proc.Printf("   end: 1953525127\n")
		proc.Printf("   start: 17309736\n")
		proc.Printf("Consumers:\n")
		proc.Printf("1. Name: %s\n", disk.name)
		proc.Printf("   Mediasize: 1000204886016 (932G)\n")
		proc.Printf("   Sectorsize: 512\n")
		proc.Printf("   Mode: r2w2e3\n")
	}
	return 0
}

func cmdGeom(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 3 {
		proc.Errorf("usage: geom <class> <command> [options ...]")
		return 1
	}
	class := proc.Args[1]
	sub := proc.Args[2]
	rest := proc.Args[3:]
	switch class {
	case "disk":
		switch sub {
		case "list":
			disks, bad := selectNVMeDisks(rest)
			if bad != "" {
				proc.Errorf("geom: Class 'DISK' does not have a geom named '%s'.", bad)
				return 1
			}
			for idx := range disks {
				disk := &disks[idx]
				if idx > 0 {
					proc.Printf("\n")
				}
				proc.Printf("Geom name: %s\n", disk.name)
				proc.Printf("Providers:\n")
				proc.Printf("1. Name: %s\n", disk.name)
				proc.Printf("   Mediasize: 1000204886016 (932G)\n")
				proc.Printf("   Sectorsize: 512\n")
				proc.Printf("   Mode: r2w2e3\n")
				proc.Printf("   descr: INTEL SSDPE2KX010T8\n")
				proc.Printf("   lunid: %s\n", disk.lunid)
				proc.Printf("   ident: %s\n", disk.serial)
				proc.Printf("   rotationrate: 0\n")
				proc.Printf("   fwsectors: 0\n")
				proc.Printf("   fwheads: 0\n")
			}
			return 0
		case "status":
			proc.Printf("Name  Status  Components\n")
			for idx := range freebsdNVMeDisks {
				proc.Printf("%s     N/A  N/A\n", freebsdNVMeDisks[idx].name)
			}
			return 0
		default:
			proc.Errorf("geom: Unknown command: %s.", sub)
			return 1
		}
	case "part":
		switch sub {
		case "list":
			return runGpartList(proc, rest)
		case "show":
			return runGpartShow(proc, rest)
		default:
			proc.Errorf("geom: Unknown command: %s.", sub)
			return 1
		}
	default:
		proc.Errorf("geom: Unknown class: %s.", class)
		return 1
	}
}

func cmdNvmecontrol(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 2 {
		proc.Errorf("usage: nvmecontrol <command> [args ...]\n\tdevlist\n\tidentify")
		return 1
	}
	switch proc.Args[1] {
	case "devlist":
		for idx := range freebsdNVMeDisks {
			disk := &freebsdNVMeDisks[idx]
			proc.Printf(" %s: INTEL SSDPE2KX010T8\n", disk.ctrl)
			proc.Printf("    %s (953869MB)\n", disk.ns)
		}
		return 0
	case "identify":
		if len(proc.Args) < 3 {
			proc.Errorf("usage: nvmecontrol identify <device-id|namespace-id>")
			return 1
		}
		target := strings.TrimPrefix(proc.Args[2], "/dev/")
		for idx := range freebsdNVMeDisks {
			disk := &freebsdNVMeDisks[idx]
			if target == disk.ctrl {
				proc.Printf("Controller Capabilities/Features\n")
				proc.Printf("================================\n")
				proc.Printf("Vendor ID:                   8086\n")
				proc.Printf("Subsystem Vendor ID:         8086\n")
				proc.Printf("Serial Number:               %s\n", disk.serial)
				proc.Printf("Model Number:                INTEL SSDPE2KX010T8\n")
				proc.Printf("Firmware Version:            VDV10170\n")
				proc.Printf("Recommended Arb Burst:       0\n")
				proc.Printf("IEEE OUI Identifier:         e4 d2 5c\n")
				proc.Printf("Total NVM Capacity:          1000204886016 bytes\n")
				proc.Printf("Number of Namespaces:        1\n")
				return 0
			}
			if target == disk.ns {
				proc.Printf("Size:                        1953525168 blocks\n")
				proc.Printf("Capacity:                    1953525168 blocks\n")
				proc.Printf("Utilization:                 1953525168 blocks\n")
				proc.Printf("Thin Provisioning:           Not Supported\n")
				proc.Printf("Number of LBA Formats:       2\n")
				proc.Printf("Current LBA Format:          LBA Format #00\n")
				proc.Printf("LBA Format #00: Data Size:   512  Metadata Size:     0\n")
				proc.Printf("LBA Format #01: Data Size:  4096  Metadata Size:     0\n")
				return 0
			}
		}
		proc.Errorf("nvmecontrol: Could not open /dev/%s: No such file or directory", target)
		return 1
	default:
		proc.Errorf("nvmecontrol: Unknown command: %s", proc.Args[1])
		return 1
	}
}

func cmdCamcontrol(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 2 {
		proc.Errorf("usage: camcontrol <command> [args ...]")
		return 1
	}
	if proc.Args[1] == "devlist" {
		// hw.nvme.use_nvd="1" bypasses CAM, so no CAM pass-through disks are attached.
		return 0
	}
	proc.Errorf("camcontrol: unknown command %s", proc.Args[1])
	return 1
}

func cmdSwapinfo(_ context.Context, proc *shell.Proc) int {
	unit := "512"
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'h':
				unit = "h"
			case 'k':
				unit = "k"
			case 'm':
				unit = "m"
			case 'g':
				unit = "g"
			default:
			}
		}
	}
	switch unit {
	case "h":
		proc.Printf("Device              Size     Used    Avail Capacity\n")
		proc.Printf("/dev/nvd0p2         8.0G       0B     8.0G     0%%\n")
		proc.Printf("/dev/nvd1p2         8.0G       0B     8.0G     0%%\n")
		proc.Printf("Total                16G       0B      16G     0%%\n")
	case "k":
		proc.Printf("Device          1K-blocks     Used    Avail Capacity\n")
		proc.Printf("/dev/nvd0p2       8388608        0  8388608     0%%\n")
		proc.Printf("/dev/nvd1p2       8388608        0  8388608     0%%\n")
		proc.Printf("Total            16777216        0 16777216     0%%\n")
	case "m":
		proc.Printf("Device          1M-blocks     Used    Avail Capacity\n")
		proc.Printf("/dev/nvd0p2          8192        0     8192     0%%\n")
		proc.Printf("/dev/nvd1p2          8192        0     8192     0%%\n")
		proc.Printf("Total               16384        0    16384     0%%\n")
	case "g":
		proc.Printf("Device          1G-blocks     Used    Avail Capacity\n")
		proc.Printf("/dev/nvd0p2             8        0        8     0%%\n")
		proc.Printf("/dev/nvd1p2             8        0        8     0%%\n")
		proc.Printf("Total                  16        0       16     0%%\n")
	default:
		proc.Printf("Device          512-blocks     Used    Avail Capacity\n")
		proc.Printf("/dev/nvd0p2       16777216        0 16777216     0%%\n")
		proc.Printf("/dev/nvd1p2       16777216        0 16777216     0%%\n")
		proc.Printf("Total             33554432        0 33554432     0%%\n")
	}
	return 0
}

func cmdFdisk(_ context.Context, proc *shell.Proc) int {
	devArg := "nvd0"
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			devArg = arg
			break
		}
	}
	devPath := devArg
	if !strings.HasPrefix(devPath, "/") {
		devPath = "/dev/" + devPath
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("fdisk: cannot open disk %s: Permission denied", devPath)
		return 1
	}
	clean := strings.TrimPrefix(devPath, "/dev/")
	valid := false
	for idx := range freebsdNVMeDisks {
		if freebsdNVMeDisks[idx].name == clean {
			valid = true
			break
		}
	}
	if !valid {
		proc.Errorf("fdisk: cannot open disk %s: No such file or directory", devPath)
		return 1
	}
	proc.Printf("******* Working on device %s *******\n", devPath)
	proc.Printf("parameters extracted from in-core disklabel are:\n")
	proc.Printf("cylinders=121601 heads=255 sectors/track=63 (16065 blks/cyl)\n\n")
	proc.Printf("Figures below won't work with BIOS for partitions not in cyl 1\n")
	proc.Printf("parameters to be used for BIOS calculations are:\n")
	proc.Printf("cylinders=121601 heads=255 sectors/track=63 (16065 blks/cyl)\n\n")
	proc.Printf("Media sector size is 512\n")
	proc.Printf("Warning: BIOS sector numbering starts with sector 1\n")
	proc.Printf("Information from DOS bootblock is:\n")
	proc.Printf("The data for partition 1 is:\n")
	proc.Printf("sysid 238 (0xee),(EFI GPT)\n")
	proc.Printf("    start 1, size 1953525167 (953869 Meg), flag 0\n")
	proc.Printf("\tbeg: cyl 0/ head 0/ sector 2;\n")
	proc.Printf("\tend: cyl 1023/ head 255/ sector 63\n")
	proc.Printf("The data for partition 2 is:\n")
	proc.Printf("<UNUSED>\n")
	proc.Printf("The data for partition 3 is:\n")
	proc.Printf("<UNUSED>\n")
	proc.Printf("The data for partition 4 is:\n")
	proc.Printf("<UNUSED>\n")
	return 0
}

type freebsdMountRow struct {
	fsName     string
	fsType     string
	mountpoint string
	mountOpts  string
	humanSize  string
	humanUsed  string
	humanAvail string
	capPct     string
	sizeK      int64
	usedK      int64
	availK     int64
}

var freebsdMounts = []freebsdMountRow{
	{
		fsName: "zroot/ROOT/default", fsType: "zfs", mountpoint: "/",
		mountOpts: "zfs, local, noatime, nfsv4acls",
		sizeK:     929227080, usedK: 4383048, availK: 924844032,
		humanSize: "886G", humanUsed: "4.2G", humanAvail: "882G", capPct: "0%",
	},
	{
		fsName: "devfs", fsType: "devfs", mountpoint: "/dev",
		mountOpts: "devfs",
		sizeK:     1, usedK: 0, availK: 1,
		humanSize: "1.0K", humanUsed: "0B", humanAvail: "1.0K", capPct: "0%",
	},
	{
		fsName: "zroot/data", fsType: "zfs", mountpoint: "/data",
		mountOpts: "zfs, local, noatime, nfsv4acls",
		sizeK:     931974348, usedK: 7130316, availK: 924844032,
		humanSize: "889G", humanUsed: "6.8G", humanAvail: "882G", capPct: "1%",
	},
	{
		fsName: "zroot/home", fsType: "zfs", mountpoint: "/home",
		mountOpts: "zfs, local, noatime, nfsv4acls",
		sizeK:     926144266, usedK: 1300234, availK: 924844032,
		humanSize: "883G", humanUsed: "1.2G", humanAvail: "882G", capPct: "0%",
	},
	{
		fsName: "zroot/tmp", fsType: "zfs", mountpoint: "/tmp",
		mountOpts: "zfs, local, noatime, nosuid, nfsv4acls",
		sizeK:     924844216, usedK: 184, availK: 924844032,
		humanSize: "882G", humanUsed: "184K", humanAvail: "882G", capPct: "0%",
	},
	{
		fsName: "zroot/usr/local", fsType: "zfs", mountpoint: "/usr/local",
		mountOpts: "zfs, local, noatime, nfsv4acls",
		sizeK:     926857298, usedK: 2013266, availK: 924844032,
		humanSize: "884G", humanUsed: "1.9G", humanAvail: "882G", capPct: "0%",
	},
	{
		fsName: "zroot/var/log", fsType: "zfs", mountpoint: "/var/log",
		mountOpts: "zfs, local, noatime, noexec, nosuid, nfsv4acls",
		sizeK:     924893388, usedK: 49356, availK: 924844032,
		humanSize: "882G", humanUsed: "48M", humanAvail: "882G", capPct: "0%",
	},
	{
		fsName: "zroot/var/mail", fsType: "zfs", mountpoint: "/var/mail",
		mountOpts: "zfs, local, nfsv4acls",
		sizeK:     924856730, usedK: 12698, availK: 924844032,
		humanSize: "882G", humanUsed: "12M", humanAvail: "882G", capPct: "0%",
	},
	{
		fsName: "zroot/var/tmp", fsType: "zfs", mountpoint: "/var/tmp",
		mountOpts: "zfs, local, noatime, nosuid, nfsv4acls",
		sizeK:     924844760, usedK: 728, availK: 924844032,
		humanSize: "882G", humanUsed: "728K", humanAvail: "882G", capPct: "0%",
	},
}

func matchFreeBSDMount(absPath string) freebsdMountRow {
	best := freebsdMounts[0]
	for idx := range freebsdMounts {
		row := &freebsdMounts[idx]
		if row.mountpoint == "/" {
			continue
		}
		if absPath == row.mountpoint || strings.HasPrefix(absPath, row.mountpoint+"/") {
			if len(row.mountpoint) > len(best.mountpoint) {
				best = *row
			}
		}
	}
	return best
}

func cmdDf(_ context.Context, proc *shell.Proc) int {
	unit := "512"
	showType := false
	posix := false
	var targets []string
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'h', 'H':
					unit = "h"
				case 'k':
					unit = "k"
				case 'm':
					unit = "m"
				case 'g':
					unit = "g"
				case 'T':
					showType = true
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	rows := freebsdMounts
	status := 0
	if len(targets) > 0 {
		rows = nil
		for _, tgt := range targets {
			abs := proc.Abs(tgt)
			if _, err := proc.Sh.FS.Stat(abs); err != nil {
				proc.Errorf("df: %s: No such file or directory", tgt)
				status = 1
				continue
			}
			rows = append(rows, matchFreeBSDMount(abs))
		}
		if len(rows) == 0 {
			return status
		}
	}

	sizeHdr := "512-blocks"
	availHdr := "Avail"
	if posix {
		availHdr = "Available"
	}
	switch unit {
	case "h":
		sizeHdr = "Size"
	case "k":
		if posix {
			sizeHdr = "1024-blocks"
		} else {
			sizeHdr = "1K-blocks"
		}
	case "m":
		sizeHdr = "1M-blocks"
	case "g":
		sizeHdr = "1G-blocks"
	default:
	}

	if showType {
		proc.Printf("%-18s %-6s %11s %10s %10s Capacity  Mounted on\n", "Filesystem", "Type", sizeHdr, "Used", availHdr)
	} else {
		proc.Printf("%-18s %11s %10s %10s Capacity  Mounted on\n", "Filesystem", sizeHdr, "Used", availHdr)
	}
	for idx := range rows {
		row := &rows[idx]
		var szStr, usedStr, availStr string
		switch unit {
		case "h":
			szStr, usedStr, availStr = row.humanSize, row.humanUsed, row.humanAvail
		case "k":
			szStr = strconv.FormatInt(row.sizeK, 10)
			usedStr = strconv.FormatInt(row.usedK, 10)
			availStr = strconv.FormatInt(row.availK, 10)
		case "m":
			szStr = strconv.FormatInt(row.sizeK/1024, 10)
			usedStr = strconv.FormatInt(row.usedK/1024, 10)
			availStr = strconv.FormatInt(row.availK/1024, 10)
		case "g":
			szStr = strconv.FormatInt(row.sizeK/(1024*1024), 10)
			usedStr = strconv.FormatInt(row.usedK/(1024*1024), 10)
			availStr = strconv.FormatInt(row.availK/(1024*1024), 10)
		default:
			szStr = strconv.FormatInt(row.sizeK*2, 10)
			usedStr = strconv.FormatInt(row.usedK*2, 10)
			availStr = strconv.FormatInt(row.availK*2, 10)
		}
		if showType {
			proc.Printf("%-18s %-6s %11s %10s %10s %7s   %s\n", row.fsName, row.fsType, szStr, usedStr, availStr, row.capPct, row.mountpoint)
		} else {
			proc.Printf("%-18s %11s %10s %10s %7s   %s\n", row.fsName, szStr, usedStr, availStr, row.capPct, row.mountpoint)
		}
	}
	return status
}

func cmdMount(_ context.Context, proc *shell.Proc) int {
	for idx := range freebsdMounts {
		row := &freebsdMounts[idx]
		proc.Printf("%s on %s (%s)\n", row.fsName, row.mountpoint, row.mountOpts)
	}
	return 0
}

func cmdUmount(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("umount: Operation not permitted")
		return 1
	}
	var target string
	for _, a := range proc.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target == "" {
		proc.Errorf("usage: umount [-f] special | node")
		return 1
	}
	for idx := range freebsdMounts {
		row := &freebsdMounts[idx]
		if target == row.mountpoint || target == row.fsName {
			proc.Errorf("umount: unmount of %s failed: Device busy", target)
			return 1
		}
	}
	proc.Errorf("umount: %s: unknown file system", target)
	return 1
}
