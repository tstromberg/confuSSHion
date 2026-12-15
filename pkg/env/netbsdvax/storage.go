package netbsdvax

import (
	"context"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

type netbsdMountRow struct {
	dev        string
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

var netbsdMounts = []netbsdMountRow{
	{
		dev: "/dev/sd0a", fsType: "ffs", mountpoint: "/", mountOpts: "local",
		sizeK: 933888, usedK: 428032, availK: 459160,
		humanSize: "912M", humanUsed: "418M", humanAvail: "448M", capPct: "48%",
	},
	{
		dev: "tmpfs", fsType: "tmpfs", mountpoint: "/tmp", mountOpts: "local",
		sizeK: 16384, usedK: 12, availK: 16372,
		humanSize: "16M", humanUsed: "12K", humanAvail: "16M", capPct: "0%",
	},
}

func matchNetBSDMount(absPath string) netbsdMountRow {
	best := netbsdMounts[0]
	for idx := range netbsdMounts {
		row := &netbsdMounts[idx]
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

	rows := netbsdMounts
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
			rows = append(rows, matchNetBSDMount(abs))
		}
		if len(rows) == 0 {
			return status
		}
	}

	switch unit {
	case "h":
		proc.Printf("Filesystem         Size       Used      Avail %%Cap Mounted on\n")
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-14s %8s %10s %10s %4s %s\n", row.dev, row.humanSize, row.humanUsed, row.humanAvail, row.capPct, row.mountpoint)
		}
	case "k":
		if posix {
			proc.Printf("Filesystem  1024-blocks       Used  Available Capacity Mounted on\n")
		} else {
			proc.Printf("Filesystem    1K-blocks       Used      Avail %%Cap Mounted on\n")
		}
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-14s %8d %10d %10d %4s %s\n", row.dev, row.sizeK, row.usedK, row.availK, row.capPct, row.mountpoint)
		}
	default:
		if posix {
			proc.Printf("Filesystem   512-blocks       Used  Available Capacity Mounted on\n")
		} else {
			proc.Printf("Filesystem   512-blocks       Used      Avail %%Cap Mounted on\n")
		}
		for idx := range rows {
			row := &rows[idx]
			proc.Printf("%-14s %8d %10d %10d %4s %s\n", row.dev, row.sizeK*2, row.usedK*2, row.availK*2, row.capPct, row.mountpoint)
		}
	}
	return status
}

func cmdMount(_ context.Context, proc *shell.Proc) int {
	for idx := range netbsdMounts {
		row := &netbsdMounts[idx]
		proc.Printf("%s on %s type %s (%s)\n", row.dev, row.mountpoint, row.fsType, row.mountOpts)
	}
	return 0
}

func cmdUmount(_ context.Context, proc *shell.Proc) int {
	var targets []string
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		proc.Errorf("usage: umount [-dfFRv] special | node")
		return 1
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("umount: %s: Operation not permitted", targets[0])
		return 1
	}
	for _, tgt := range targets {
		switch tgt {
		case "/", "/dev/sd0a":
			proc.Errorf("umount: /: Device busy")
		case "/tmp", "tmpfs":
			proc.Errorf("umount: /tmp: Device busy")
		default:
			proc.Errorf("umount: %s: not currently mounted", tgt)
		}
	}
	return 1
}

func resolveNetBSDDisk(arg string) (string, bool) {
	clean := strings.TrimPrefix(arg, "/dev/")
	switch clean {
	case "sd0", "sd0c", "rsd0", "rsd0c":
		return "sd0", true
	default:
		return clean, false
	}
}

func cmdDisklabel(_ context.Context, proc *shell.Proc) int {
	human := false
	diskArg := ""
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if strings.ContainsRune(arg[1:], 'h') {
				human = true
			}
			continue
		}
		if diskArg == "" {
			diskArg = arg
		}
	}
	if diskArg == "" {
		proc.Errorf("usage: disklabel [-ACDFMrtv] [-h] disk")
		return 1
	}
	diskName, ok := resolveNetBSDDisk(diskArg)
	if !ok {
		proc.Errorf("disklabel: /dev/r%sc: Device not configured", strings.TrimPrefix(diskName, "r"))
		return 1
	}
	if proc.Sh.FS.User != "root" && proc.Sh.FS.User != "ops" {
		proc.Errorf("disklabel: /dev/r%sc: Permission denied", diskName)
		return 1
	}

	proc.Printf("# /dev/r%sc:\n", diskName)
	proc.Printf("type: SCSI\n")
	proc.Printf("disk: RZ26\n")
	proc.Printf("label: fictitious\n")
	proc.Printf("flags:\n")
	proc.Printf("bytes/sector: 512\n")
	proc.Printf("sectors/track: 57\n")
	proc.Printf("tracks/cylinder: 14\n")
	proc.Printf("sectors/cylinder: 798\n")
	proc.Printf("cylinders: 2570\n")
	proc.Printf("total sectors: 2050860\n")
	proc.Printf("rpm: 5400\n")
	proc.Printf("interleave: 1\n")
	proc.Printf("trackskew: 0\n")
	proc.Printf("cylinderskew: 0\n")
	proc.Printf("headswitch: 0\t\t# microseconds\n")
	proc.Printf("track-to-track seek: 0\t# microseconds\n")
	proc.Printf("drivedata: 0 \n\n")
	proc.Printf("3 partitions:\n")
	proc.Printf("#        size    offset     fstype [fsize bsize cpg/sgs]\n")
	if human {
		proc.Printf(" a:      912M         0     4.2BSD   1024  8192     0  # (Cyl.      0 -   2340)\n")
		proc.Printf(" b:       89M   1868118       swap                     # (Cyl.   2341 -   2569)\n")
		proc.Printf(" c:     1001M         0     unused      0     0        # (Cyl.      0 -   2569)\n")
	} else {
		proc.Printf(" a:   1868118         0     4.2BSD   1024  8192     0  # (Cyl.      0 -   2340)\n")
		proc.Printf(" b:    182742   1868118       swap                     # (Cyl.   2341 -   2569)\n")
		proc.Printf(" c:   2050860         0     unused      0     0        # (Cyl.      0 -   2569)\n")
	}
	return 0
}

func cmdDkctl(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 3 {
		proc.Errorf("usage: dkctl device command [arg [...]]")
		return 1
	}
	diskName, ok := resolveNetBSDDisk(proc.Args[1])
	if !ok {
		proc.Errorf("dkctl: /dev/r%sc: Device not configured", strings.TrimPrefix(diskName, "r"))
		return 1
	}
	rawDev := "/dev/r" + diskName + "c"
	switch proc.Args[2] {
	case "getcache":
		proc.Printf("%s: read cache enabled\n", rawDev)
		proc.Printf("%s: write-back cache disabled\n", rawDev)
		proc.Printf("%s: read cache enable is changeable\n", rawDev)
		proc.Printf("%s: write cache enable is changeable\n", rawDev)
		proc.Printf("%s: cache parameters are savable\n", rawDev)
		return 0
	case "listwedges":
		proc.Printf("%s: no wedges configured\n", rawDev)
		return 0
	case "strategy":
		proc.Printf("%s: disksort\n", rawDev)
		return 0
	default:
		proc.Errorf("dkctl: unknown command: %s", proc.Args[2])
		return 1
	}
}

func printNetBSDSwapTable(proc *shell.Proc, unit string) {
	switch unit {
	case "h":
		proc.Printf("Device           Size     Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b         89M       0B      89M     0%%    0\n")
	case "k":
		proc.Printf("Device      1K-blocks      Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b       91371         0    91371     0%%    0\n")
	case "m":
		proc.Printf("Device      1M-blocks      Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b          89         0       89     0%%    0\n")
	default:
		proc.Printf("Device      512-blocks     Used    Avail Capacity  Priority\n")
		proc.Printf("/dev/sd0b       182742        0   182742     0%%    0\n")
	}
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
			case 'm':
				unit = "m"
			case 'h':
				unit = "h"
			default:
			}
		}
	}
	if !showList && !showSum {
		proc.Errorf("usage: swapctl [-A | -a | -c | -d | -l | -s] [-h | -k | -m]")
		return 1
	}
	if showSum {
		switch unit {
		case "h":
			proc.Printf("total: 89M allocated, 0B used, 89M available\n")
		case "k":
			proc.Printf("total: 91371 1K-blocks allocated, 0 used, 91371 available\n")
		case "m":
			proc.Printf("total: 89 1M-blocks allocated, 0 used, 89 available\n")
		default:
			proc.Printf("total: 182742 512-blocks allocated, 0 used, 182742 available\n")
		}
		return 0
	}
	printNetBSDSwapTable(proc, unit)
	return 0
}

func cmdDrvctl(_ context.Context, proc *shell.Proc) int {
	listMode := false
	treeMode := false
	dev := ""
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'l':
					listMode = true
				case 't':
					treeMode = true
				default:
				}
			}
			continue
		}
		if dev == "" {
			dev = arg
		}
	}
	if !listMode && !treeMode {
		proc.Errorf("usage: drvctl -l [-t] [device]")
		return 1
	}
	if treeMode {
		switch dev {
		case "", "mainbus0":
			proc.Printf("mainbus0\n")
			proc.Printf("  cpu0\n")
			proc.Printf("  vsbus0\n")
			proc.Printf("    le0\n")
			proc.Printf("    asc0\n")
			proc.Printf("      scsibus0\n")
			proc.Printf("        sd0\n")
		case "vsbus0":
			proc.Printf("vsbus0\n")
			proc.Printf("  le0\n")
			proc.Printf("  asc0\n")
			proc.Printf("    scsibus0\n")
			proc.Printf("      sd0\n")
		case "asc0":
			proc.Printf("asc0\n")
			proc.Printf("  scsibus0\n")
			proc.Printf("    sd0\n")
		case "scsibus0":
			proc.Printf("scsibus0\n")
			proc.Printf("  sd0\n")
		case "sd0", "cpu0", "le0":
			proc.Printf("%s\n", dev)
		default:
			proc.Errorf("drvctl: %s: No such device", dev)
			return 1
		}
		return 0
	}
	switch dev {
	case "":
		proc.Printf("mainbus0\n")
	case "mainbus0":
		proc.Printf("cpu0\nvsbus0\n")
	case "vsbus0":
		proc.Printf("le0\nasc0\n")
	case "asc0":
		proc.Printf("scsibus0\n")
	case "scsibus0":
		proc.Printf("sd0\n")
	case "sd0", "cpu0", "le0":
	default:
		proc.Errorf("drvctl: %s: No such device", dev)
		return 1
	}
	return 0
}

func cmdPstat(_ context.Context, proc *shell.Proc) int {
	showSwap := false
	showTables := false
	unit := "512"
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 's':
				showSwap = true
			case 'T':
				showTables = true
			case 'k':
				unit = "k"
			case 'h':
				unit = "h"
			default:
			}
		}
	}
	if showTables {
		proc.Printf(" 42/1772 files\n")
		proc.Printf("  0M/89M swap space\n")
		return 0
	}
	if showSwap {
		printNetBSDSwapTable(proc, unit)
		return 0
	}
	proc.Errorf("usage: pstat [-fhknsTv]")
	return 1
}
