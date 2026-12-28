package openbsdarm64

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const openbsdDiskDUID = "c4b81a92e0d412f1"

type openbsdMountRow struct {
	dev        string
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

var openbsdMounts = []openbsdMountRow{
	{
		dev: "/dev/sd0a", mountpoint: "/", mountOpts: "local",
		sizeK: 1029120, usedK: 145408, availK: 832256,
		humanSize: "1005M", humanUsed: "142M", humanAvail: "813M", capPct: "15%",
	},
	{
		dev: "/dev/sd0d", mountpoint: "/tmp", mountOpts: "local, nodev, nosuid",
		sizeK: 2064384, usedK: 128, availK: 1961036,
		humanSize: "2.0G", humanUsed: "128K", humanAvail: "1.9G", capPct: "1%",
	},
	{
		dev: "/dev/sd0e", mountpoint: "/var", mountOpts: "local, nodev, nosuid",
		sizeK: 4128768, usedK: 223232, availK: 3699096,
		humanSize: "4.0G", humanUsed: "218M", humanAvail: "3.6G", capPct: "6%",
	},
	{
		dev: "/dev/sd0f", mountpoint: "/usr", mountOpts: "local, nodev",
		sizeK: 12386304, usedK: 1887436, availK: 9879552,
		humanSize: "12.0G", humanUsed: "1.8G", humanAvail: "9.6G", capPct: "16%",
	},
	{
		dev: "/dev/sd0g", mountpoint: "/home", mountOpts: "local, nodev, nosuid",
		sizeK: 39223296, usedK: 421888, availK: 36840240,
		humanSize: "38.0G", humanUsed: "412M", humanAvail: "35.7G", capPct: "1%",
	},
}

func matchOpenBSDMount(absPath string) openbsdMountRow {
	best := openbsdMounts[0]
	for idx := range openbsdMounts {
		row := &openbsdMounts[idx]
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
				case 'h':
					unit = "h"
				case 'k':
					unit = "k"
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	rows := openbsdMounts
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
			rows = append(rows, matchOpenBSDMount(abs))
		}
		if len(rows) == 0 {
			return status
		}
	}

	switch unit {
	case "h":
		proc.Printf("Filesystem     Size    Used   Avail Capacity  Mounted on\n")
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-11s %7s %7s %7s %6s    %s\n", row.dev, row.humanSize, row.humanUsed, row.humanAvail, row.capPct, row.mountpoint)
		}
	case "k":
		if posix {
			proc.Printf("Filesystem  1024-blocks      Used Available Capacity  Mounted on\n")
		} else {
			proc.Printf("Filesystem  1K-blocks      Used     Avail Capacity  Mounted on\n")
		}
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-11s %9d %9d %9d %6s    %s\n", row.dev, row.sizeK, row.usedK, row.availK, row.capPct, row.mountpoint)
		}
	default:
		if posix {
			proc.Printf("Filesystem  512-blocks      Used Available Capacity  Mounted on\n")
		} else {
			proc.Printf("Filesystem  512-blocks      Used     Avail Capacity  Mounted on\n")
		}
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-11s %10d %9d %9d %6s    %s\n", row.dev, row.sizeK*2, row.usedK*2, row.availK*2, row.capPct, row.mountpoint)
		}
	}
	return status
}

func cmdMount(_ context.Context, proc *shell.Proc) int {
	for idx := range openbsdMounts {
		row := &openbsdMounts[idx]
		proc.Printf("%s on %s type ffs (%s)\n", row.dev, row.mountpoint, row.mountOpts)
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
	for idx := range openbsdMounts {
		row := &openbsdMounts[idx]
		if target == row.mountpoint || target == row.dev {
			proc.Errorf("umount: %s: Device busy", target)
			return 1
		}
	}
	proc.Errorf("umount: %s: not currently mounted", target)
	return 1
}

func resolveOpenBSDDisk(arg string) (string, bool) {
	clean := strings.TrimPrefix(arg, "/dev/")
	switch clean {
	case "sd0", "sd0c", "rsd0", "rsd0c", openbsdDiskDUID:
		return "sd0", true
	default:
		return clean, false
	}
}

type openbsdPart struct {
	letter    string
	fstype    string
	extra     string
	comment   string
	humanSize string
	sectors   int64
	offset    int64
}

var openbsdSD0Parts = []openbsdPart{
	{letter: "a", sectors: 2058240, offset: 65536, fstype: "4.2BSD", extra: "  2048 16384 12960", comment: "# /", humanSize: "1005.0M"},
	{letter: "b", sectors: 2097152, offset: 2123776, fstype: "swap", extra: "                  ", comment: "# none", humanSize: "1024.0M"},
	{letter: "c", sectors: 124735488, offset: 0, fstype: "unused", extra: "                  ", comment: "", humanSize: "59.5G"},
	{letter: "d", sectors: 4194304, offset: 4220928, fstype: "4.2BSD", extra: "  2048 16384 12960", comment: "# /tmp", humanSize: "2.0G"},
	{letter: "e", sectors: 8388608, offset: 8415232, fstype: "4.2BSD", extra: "  2048 16384 12960", comment: "# /var", humanSize: "4.0G"},
	{letter: "f", sectors: 25165824, offset: 16803840, fstype: "4.2BSD", extra: "  2048 16384 12960", comment: "# /usr", humanSize: "12.0G"},
	{letter: "g", sectors: 79691776, offset: 41969664, fstype: "4.2BSD", extra: "  2048 16384 12960", comment: "# /home", humanSize: "38.0G"},
}

func cmdDisklabel(_ context.Context, proc *shell.Proc) int {
	human := false
	unit := ""
	diskArg := ""
	for idx := 1; idx < len(proc.Args); idx++ {
		arg := proc.Args[idx]
		switch {
		case arg == "-p" && idx+1 < len(proc.Args):
			idx++
			unit = strings.ToLower(proc.Args[idx])
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			for _, ch := range arg[1:] {
				if ch == 'h' {
					human = true
				}
			}
		case diskArg == "":
			diskArg = arg
		default:
		}
	}
	if diskArg == "" {
		proc.Errorf("usage: disklabel [-AcdEhpv] disk")
		return 1
	}
	diskName, ok := resolveOpenBSDDisk(diskArg)
	if !ok {
		proc.Errorf("disklabel: /dev/r%sc: Device not configured", strings.TrimPrefix(diskName, "r"))
		return 1
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("disklabel: /dev/r%sc: Permission denied", diskName)
		return 1
	}

	proc.Printf("# /dev/r%sc:\n", diskName)
	proc.Printf("type: SCSI\n")
	proc.Printf("disk: SCSI disk\n")
	proc.Printf("label: SD64G\n")
	proc.Printf("duid: %s\n", openbsdDiskDUID)
	proc.Printf("flags:\n")
	proc.Printf("bytes/sector: 512\n")
	proc.Printf("sectors/track: 63\n")
	proc.Printf("tracks/cylinder: 255\n")
	proc.Printf("sectors/cylinder: 16065\n")
	proc.Printf("cylinders: 7764\n")
	proc.Printf("total sectors: 124735488\n")
	proc.Printf("boundstart: 65536\n")
	proc.Printf("boundend: 124735488\n\n")
	proc.Printf("16 partitions:\n")
	proc.Printf("#                size           offset  fstype [fsize bsize   cpg]\n")
	for _, part := range openbsdSD0Parts {
		szStr := strconv.FormatInt(part.sectors, 10)
		switch {
		case human:
			szStr = part.humanSize
		case unit == "k":
			szStr = fmt.Sprintf("%.1fK", float64(part.sectors)/2.0)
		case unit == "m":
			szStr = fmt.Sprintf("%.1fM", float64(part.sectors)/2048.0)
		case unit == "g":
			szStr = fmt.Sprintf("%.1fG", float64(part.sectors)/(2048.0*1024.0))
		default:
		}
		if part.comment != "" {
			proc.Printf("  %s: %16s %16d  %6s%s %s\n", part.letter, szStr, part.offset, part.fstype, part.extra, part.comment)
		} else {
			proc.Printf("  %s: %16s %16d  %6s\n", part.letter, szStr, part.offset, part.fstype)
		}
	}
	return 0
}

func cmdFdisk(_ context.Context, proc *shell.Proc) int {
	diskArg := ""
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		diskArg = arg
		break
	}
	if diskArg == "" {
		proc.Errorf("usage: fdisk [-ev] disk")
		return 1
	}
	diskName, ok := resolveOpenBSDDisk(diskArg)
	if !ok {
		proc.Errorf("fdisk: /dev/r%sc: Device not configured", strings.TrimPrefix(diskName, "r"))
		return 1
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("fdisk: /dev/r%sc: Permission denied", diskName)
		return 1
	}
	proc.Printf("Disk: %s       geometry: 7764/255/63 [124735488 Sectors]\n", diskName)
	proc.Printf("Offset: 0       Signature: 0xAA55\n")
	proc.Printf("            Starting         Ending         LBA Info:\n")
	proc.Printf(" #: id      C   H   S -      C   H   S [       start:        size ]\n")
	proc.Printf("-------------------------------------------------------------------------------\n")
	proc.Printf(" 0: 0C      2  10   9 -      4  20  16 [       32768:       32768 ] Win95 FAT32L\n")
	proc.Printf(" 1: 00      0   0   0 -      0   0   0 [           0:           0 ] unused      \n")
	proc.Printf(" 2: 00      0   0   0 -      0   0   0 [           0:           0 ] unused      \n")
	proc.Printf("*3: A6      4  20  17 -   7764 109  33 [       65536:   124669952 ] OpenBSD     \n")
	return 0
}

func cmdSwapctl(_ context.Context, proc *shell.Proc) int {
	showList := false
	showSum := false
	unit := "512"
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'l':
				showList = true
			case 's':
				showSum = true
			case 'k':
				unit = "k"
			case 'h':
				unit = "h"
			default:
			}
		}
	}
	if !showList && !showSum {
		proc.Errorf("usage: swapctl [-A | -a | -c | -d | -l | -s] [-h | -k]")
		return 1
	}
	if showSum {
		switch unit {
		case "h":
			proc.Printf("total: 1024M allocated, 0B used, 1024M available\n")
		case "k":
			proc.Printf("total: 1048576 1K-blocks allocated, 0 used, 1048576 available\n")
		default:
			proc.Printf("total: 2097152 512-blocks allocated, 0 used, 2097152 available\n")
		}
		return 0
	}
	switch unit {
	case "h":
		proc.Printf("Device           Size     Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b       1024M       0B    1024M     0%%    0\n")
	case "k":
		proc.Printf("Device      1K-blocks      Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b     1048576         0  1048576     0%%    0\n")
	default:
		proc.Printf("Device      512-blocks     Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b      2097152        0  2097152     0%%    0\n")
	}
	return 0
}

func cmdBioctl(_ context.Context, proc *shell.Proc) int {
	target := ""
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	if target == "" {
		proc.Errorf("usage: bioctl [-hiqv] device")
		return 1
	}
	if target == "softraid0" {
		// softraid0 attaches at root in dmesg, with no configured RAID volumes.
		return 0
	}
	proc.Errorf("bioctl: Can't locate %s device", target)
	return 1
}

func cmdUsbdevs(_ context.Context, proc *shell.Proc) int {
	verbose := false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.ContainsRune(arg[1:], 'v') {
			verbose = true
		}
	}
	if verbose {
		proc.Printf("Controller /dev/usb0:\n")
		proc.Printf("addr 01: 0000:0000 Generic, xHCI root hub\n")
		proc.Printf("\t super speed, self powered, config 1, rev 1.00\n")
		proc.Printf("\t driver: uhub0\n")
		return 0
	}
	proc.Printf("addr 01: 0000:0000 Generic, xHCI root hub\n")
	return 0
}
