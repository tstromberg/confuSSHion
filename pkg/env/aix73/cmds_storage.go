package aix73

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	rootVGID   = "00f8a41c00004c000000018a"
	hdisk0PVID = "00f8a41c4c00a1b2"
	diskSizeMB = 102400
	ppSizeMB   = 256
	totalPPs   = 399
	usedPPs    = 154
	freePPs    = 245
)

type logicalVol struct {
	name   string
	lvType string
	state  string
	mount  string
	dist   string
	lvID   string
	pps    int
}

// rootvgLVs is the single source of truth for logical volumes in rootvg.
// Sum of PPs: 1 + 32 + 1 + 40 + 40 + 20 + 20 = 154 (matches usedPPs).
var rootvgLVs = []logicalVol{
	{name: "hd5", lvType: "boot", pps: 1, state: "closed/syncd", mount: "N/A", dist: "01..00..00..00..00", lvID: rootVGID + ".1"},
	{name: "hd6", lvType: "paging", pps: 32, state: "open/syncd", mount: "N/A", dist: "00..32..00..00..00", lvID: rootVGID + ".2"},
	{name: "hd8", lvType: "jfs2log", pps: 1, state: "open/syncd", mount: "N/A", dist: "00..00..01..00..00", lvID: rootVGID + ".3"},
	{name: "hd4", lvType: "jfs2", pps: 40, state: "open/syncd", mount: "/", dist: "00..00..40..00..00", lvID: rootVGID + ".4"},
	{name: "hd2", lvType: "jfs2", pps: 40, state: "open/syncd", mount: "/usr", dist: "00..00..39..01..00", lvID: rootVGID + ".5"},
	{name: "hd9var", lvType: "jfs2", pps: 20, state: "open/syncd", mount: "/var", dist: "00..00..00..20..00", lvID: rootVGID + ".6"},
	{name: "hd3", lvType: "jfs2", pps: 20, state: "open/syncd", mount: "/tmp", dist: "00..00..00..20..00", lvID: rootVGID + ".7"},
}

type jfs2Mount struct {
	dev      string
	mount    string
	gbTotal  string
	gbFree   string
	mbTotal  string
	mbFree   string
	kbTotal  int
	kbFree   int
	pctUsed  int
	iused    int
	pctIused int
}

var aixMounts = []jfs2Mount{
	{
		dev: "/dev/hd4", mount: "/",
		gbTotal: "10.00", gbFree: "7.42", mbTotal: "10240.00", mbFree: "7598.08",
		kbTotal: 10485760, kbFree: 7780432, pctUsed: 26, iused: 14820, pctIused: 2,
	},
	{
		dev: "/dev/hd2", mount: "/usr",
		gbTotal: "10.00", gbFree: "5.84", mbTotal: "10240.00", mbFree: "5980.16",
		kbTotal: 10485760, kbFree: 6123684, pctUsed: 42, iused: 62140, pctIused: 5,
	},
	{
		dev: "/dev/hd9var", mount: "/var",
		gbTotal: "5.00", gbFree: "4.12", mbTotal: "5120.00", mbFree: "4218.88",
		kbTotal: 5242880, kbFree: 4320133, pctUsed: 18, iused: 8420, pctIused: 1,
	},
	{
		dev: "/dev/hd3", mount: "/tmp",
		gbTotal: "5.00", gbFree: "4.98", mbTotal: "5120.00", mbFree: "5099.52",
		kbTotal: 5242880, kbFree: 5221908, pctUsed: 1, iused: 84, pctIused: 1,
	},
}

func (e *Env) cmdLsattr(_ context.Context, p *shell.Proc) int {
	dev := "sys0"
	attrFilter := ""
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case (arg == "-l" || (strings.HasPrefix(arg, "-") && strings.Contains(arg, "l"))) && i+1 < len(p.Args):
			dev = p.Args[i+1]
			i++
		case (arg == "-a" || (strings.HasPrefix(arg, "-") && strings.Contains(arg, "a"))) && i+1 < len(p.Args):
			attrFilter = p.Args[i+1]
			i++
		default:
		}
	}
	type attrRow struct{ key, val, desc, userSet string }
	var rows []attrRow
	switch dev {
	case "sys0":
		rows = []attrRow{
			{"frequency", "3800000000", "Processor Speed", "False"},
			{"modelname", "IBM,9009-42A", "Machine name", "False"},
			{"realmem", "33554432", "Amount of usable physical memory in Kbytes", "False"},
			{"systemid", "IBM,0278A41C4", "Hardware system identifier", "False"},
		}
	case "hdisk0":
		rows = []attrRow{
			{"PCM", "PCM/friend/vscsi", "Path Control Module", "False"},
			{"algorithm", "fail_over", "Algorithm", "True"},
			{"hcheck_cmd", "test_unit_rdy", "Health Check Command", "True"},
			{"hcheck_interval", "60", "Health Check Interval", "True"},
			{"max_transfer", "0x40000", "Maximum TRANSFER Size", "True"},
			{"pvid", hdisk0PVID + "0000000000000000", "Physical volume identifier", "False"},
			{"queue_depth", "16", "Queue DEPTH", "True"},
			{"reserve_policy", "no_reserve", "Reserve Policy", "True"},
			{"size_in_mb", strconv.Itoa(diskSizeMB), "Size in Megabytes", "False"},
		}
	case "en0":
		rows = []attrRow{
			{"alias4", "", "IPv4 Alias including Subnet Mask", "True"},
			{"mtu", "1500", "Maximum IP Packet Size for This Device", "True"},
			{"netaddr", e.Config.IPv4, "Internet Address", "True"},
			{"netmask", "255.255.255.0", "Subnet Mask", "True"},
			{"state", "up", "Current Interface Status", "True"},
		}
	case "ent0":
		rows = []attrRow{
			{"alt_addr", "0x000000000000", "Alternate Ethernet Address", "True"},
			{"buf_mode", "min", "Receive Buffer Mode", "True"},
			{"chg_vlan", "no", "Enable Virtual LAN Tagging", "True"},
			{"copy_buffs", "32", "Transmit Copy Buffers", "True"},
			{"media_speed", "Auto_Negotiation", "Media Speed", "True"},
			{"use_alt_addr", "no", "Enable Alternate Ethernet Address", "True"},
		}
	case "proc0", "proc2", "proc4", "proc6":
		rows = []attrRow{
			{"frequency", "3800000000", "Processor Speed", "False"},
			{"smt_enabled", "true", "Processor SMT enabled", "False"},
			{"smt_threads", "4", "Processor SMT threads", "False"},
			{"state", "enable", "Processor state", "False"},
			{"type", "PowerPC_POWER9", "Processor type", "False"},
		}
	default:
		p.Errorf("lsattr: 0514-519 The following device was not found in the customized\n\tdevice configuration database:\n\t%s", dev)
		return 1
	}
	for _, row := range rows {
		if attrFilter != "" && row.key != attrFilter {
			continue
		}
		p.Printf("%-15s %-16s %-42s %s\n", row.key, row.val, row.desc, row.userSet)
	}
	return 0
}

func cmdBootinfo(_ context.Context, p *shell.Proc) int {
	for i := 1; i < len(p.Args); i++ {
		switch p.Args[i] {
		case "-b":
			p.Printf("hdisk0\n")
			return 0
		case "-s":
			disk := ""
			if i+1 < len(p.Args) {
				disk = p.Args[i+1]
			}
			if disk == "hdisk0" || disk == "/dev/hdisk0" || disk == "/dev/rhdisk0" {
				p.Printf("%d\n", diskSizeMB)
				return 0
			}
			p.Printf("0\n")
			return 1
		case "-r":
			p.Printf("33554432\n")
			return 0
		case "-p":
			p.Printf("chrp\n")
			return 0
		case "-K", "-y":
			p.Printf("64\n")
			return 0
		default:
		}
	}
	p.Printf("64\n")
	return 0
}

func cmdLsvg(_ context.Context, p *shell.Proc) int {
	listLV := false
	listPV := false
	var vgName string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "l") {
				listLV = true
			}
			if strings.Contains(arg, "p") {
				listPV = true
			}
			continue
		}
		vgName = arg
	}
	if vgName == "" && !listLV && !listPV {
		p.Printf("rootvg\n")
		return 0
	}
	if vgName == "" {
		vgName = "rootvg"
	}
	if vgName != "rootvg" {
		p.Errorf("0516-306 : Unable to find volume group %s in the Device\n\tConfiguration Database.", vgName)
		return 1
	}
	if listPV {
		p.Printf("rootvg:\n")
		p.Printf("PV_NAME           PV STATE          TOTAL PPs   FREE PPs    FREE DISTRIBUTION\n")
		p.Printf("hdisk0            active            %-11d %-11d 80..48..00..37..80\n", totalPPs, freePPs)
		return 0
	}
	if listLV {
		p.Printf("rootvg:\n")
		p.Printf("LV NAME             TYPE       LPs     PPs     PVs  LV STATE      MOUNT POINT\n")
		for _, lv := range rootvgLVs {
			p.Printf("%-19s %-10s %-7d %-7d 1    %-13s %s\n", lv.name, lv.lvType, lv.pps, lv.pps, lv.state, lv.mount)
		}
		return 0
	}
	p.Printf("VOLUME GROUP:       rootvg                   VG IDENTIFIER:  %s\n", rootVGID)
	p.Printf("VG STATE:           active                   PP SIZE:        %d megabyte(s)\n", ppSizeMB)
	p.Printf("VG PERMISSION:      read/write               TOTAL PPs:      %d (%d megabytes)\n", totalPPs, totalPPs*ppSizeMB)
	p.Printf("MAX LVs:            256                      FREE PPs:       %d (%d megabytes)\n", freePPs, freePPs*ppSizeMB)
	p.Printf("LVs:                %d                        USED PPs:       %d (%d megabytes)\n", len(rootvgLVs), usedPPs, usedPPs*ppSizeMB)
	p.Printf("OPEN LVs:           6                        QUORUM:         2 (Enabled)\n")
	p.Printf("TOTAL PVs:          1                        VG DESCRIPTORS: 2\n")
	p.Printf("STALE PVs:          0                        STALE PPs:      0\n")
	p.Printf("ACTIVE PVs:         1                        AUTO ON:        yes\n")
	return 0
}

func cmdLspv(_ context.Context, p *shell.Proc) int {
	listLV := false
	var pvName string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "l") {
				listLV = true
			}
			continue
		}
		pvName = arg
	}
	if pvName == "" {
		p.Printf("hdisk0          %s                    rootvg          active\n", hdisk0PVID)
		return 0
	}
	if pvName != "hdisk0" {
		p.Errorf("0516-306 : Unable to find physical volume %s in the Device\n\tConfiguration Database.", pvName)
		return 1
	}
	if listLV {
		p.Printf("hdisk0:\n")
		p.Printf("LV NAME               LPs     PPs     DISTRIBUTION          MOUNT POINT\n")
		for _, lv := range rootvgLVs {
			p.Printf("%-21s %-7d %-7d %-21s %s\n", lv.name, lv.pps, lv.pps, lv.dist, lv.mount)
		}
		return 0
	}
	p.Printf("PHYSICAL VOLUME:    hdisk0                   VOLUME GROUP:     rootvg\n")
	p.Printf("PV IDENTIFIER:      %s         VG IDENTIFIER     %s\n", hdisk0PVID, rootVGID)
	p.Printf("PV STATE:           active\n")
	p.Printf("STALE PARTITIONS:   0                        ALLOCATABLE:      yes\n")
	p.Printf("PP SIZE:            %d megabyte(s)          LOGICAL VOLUMES:  %d\n", ppSizeMB, len(rootvgLVs))
	p.Printf("TOTAL PPs:          %d (%d megabytes)   VG DESCRIPTORS:   2\n", totalPPs, totalPPs*ppSizeMB)
	p.Printf("FREE PPs:           %d (%d megabytes)    HOT SPARE:        no\n", freePPs, freePPs*ppSizeMB)
	p.Printf("USED PPs:           %d (%d megabytes)    MAX REQUEST:      256 kilobytes\n", usedPPs, usedPPs*ppSizeMB)
	p.Printf("FREE DISTRIBUTION:  80..48..00..37..80\n")
	p.Printf("USED DISTRIBUTION:  00..32..80..42..00\n")
	return 0
}

func cmdLslv(_ context.Context, p *shell.Proc) int {
	listPV := false
	var lvName string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "l") {
				listPV = true
			}
			continue
		}
		lvName = arg
	}
	if lvName == "" {
		p.Errorf("Usage: lslv [-l | -m] LogicalVolume")
		return 1
	}
	var found *logicalVol
	for i := range rootvgLVs {
		if rootvgLVs[i].name == lvName {
			found = &rootvgLVs[i]
			break
		}
	}
	if found == nil {
		p.Errorf("0516-306 lslv: Unable to find logical volume %s in the Device\n\tConfiguration Database.", lvName)
		return 1
	}
	if listPV {
		p.Printf("%s:%s\n", found.name, found.mount)
		p.Printf("PV                COPIES        IN BAND       DISTRIBUTION\n")
		p.Printf("hdisk0            %03d:000:000   100%%          %s\n", found.pps, found.dist)
		return 0
	}
	lvState := "opened/syncd"
	if found.state == "closed/syncd" {
		lvState = "closed/syncd"
	}
	p.Printf("LOGICAL VOLUME:     %-22s VOLUME GROUP:   rootvg\n", found.name)
	p.Printf("LV IDENTIFIER:      %-22s PERMISSION:     read/write\n", found.lvID)
	p.Printf("VG STATE:           active/complete        LV STATE:       %s\n", lvState)
	p.Printf("TYPE:               %-22s WRITE VERIFY:   off\n", found.lvType)
	p.Printf("MAX LPs:            512                    PP SIZE:        %d megabyte(s)\n", ppSizeMB)
	p.Printf("COPIES:             1                      SCHED POLICY:   parallel\n")
	p.Printf("LPs:                %-22d PPs:            %d\n", found.pps, found.pps)
	p.Printf("STALE PPs:          0                      BB POLICY:      relocatable\n")
	p.Printf("INTER-POLICY:       minimum                RELOCATABLE:    yes\n")
	p.Printf("INTRA-POLICY:       center                 UPPER BOUND:    32\n")
	p.Printf("MOUNT POINT:        %-22s LABEL:          %s\n", found.mount, found.mount)
	return 0
}

func cmdLsps(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-s") {
		p.Printf("Total Paging Space   Percent Used\n")
		p.Printf("      8192MB               1%%\n")
		return 0
	}
	p.Printf("Page Space      Physical Volume   Volume Group    Size %%Used   Active    Auto    Type   Chksum\n")
	p.Printf("hd6             hdisk0            rootvg        8192MB     1      yes     yes      lv        0\n")
	return 0
}

func cmdLspath(_ context.Context, p *shell.Proc) int {
	header := slices.Contains(p.Args[1:], "-H")
	if header {
		p.Printf("status  name   parent\n\n")
	}
	p.Printf("Enabled hdisk0 vscsi0\n")
	return 0
}

func cmdBootlist(_ context.Context, p *shell.Proc) int {
	showOnly := slices.Contains(p.Args[1:], "-o")
	if !showOnly && p.Sh.FS.User != "root" {
		p.Errorf("bootlist: 0514-518 Cannot access the CuDv object class in the device\n\tconfiguration database.")
		return 1
	}
	p.Printf("hdisk0 blv=hd5 pathid=0\n")
	return 0
}

func cmdIostat(_ context.Context, p *shell.Proc) int {
	diskOnly := false
	detailed := false
	var nums []int
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if strings.Contains(arg, "D") {
				detailed = true
			}
			if strings.Contains(arg, "d") {
				diskOnly = true
			}
			continue
		}
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			nums = append(nums, n)
		}
	}
	samples := 1
	if len(nums) >= 2 {
		samples = min(nums[1], 10)
	}
	p.Printf("\nSystem configuration: lcpu=16 drives=1 paths=1 vdisks=1\n\n")
	for range samples {
		if detailed {
			p.Printf("hdisk0          xfer:  %%tm_act      bps      tps      bread      bwrtn\n")
			p.Printf("                          0.4    49.4K      4.1      16.2K      33.2K\n")
			p.Printf("                read:      rps  avgserv  minserv  maxserv   timeouts      fails\n")
			p.Printf("                          1.2      0.6      0.2      4.8           0          0\n")
			p.Printf("               write:      wps  avgserv  minserv  maxserv   timeouts      fails\n")
			p.Printf("                          2.9      0.8      0.2      6.1           0          0\n")
			p.Printf("               queue:  avgtime  mintime  maxtime  avgwqsz    avgsqsz     sqfull\n")
			p.Printf("                          0.0      0.0      0.2      0.0        0.0         0.0\n\n")
			continue
		}
		if !diskOnly {
			p.Printf("tty:      tin         tout    avg-cpu: %% user %% sys %% idle %% iowait physc %% entc\n")
			p.Printf("          0.0          4.2                1.4   0.6   98.0      0.0  0.04    2.0\n\n")
		}
		p.Printf("Disks:        %% tm_act     Kbps      tps    Kb_read   Kb_wrtn\n")
		p.Printf("hdisk0           0.4      48.2       4.1    1482910   3240812\n")
	}
	return 0
}

func cmdGetconf(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: getconf [ -v specification ] system_var\n       getconf [ -v specification ] path_var pathname")
		return 1
	}
	switch p.Args[1] {
	case "DISK_SIZE":
		if len(p.Args) < 3 {
			p.Errorf("getconf: Missing pathname argument")
			return 1
		}
		disk := p.Args[2]
		if disk == "/dev/hdisk0" || disk == "/dev/rhdisk0" || disk == "hdisk0" {
			p.Printf("%d\n", diskSizeMB)
			return 0
		}
		p.Errorf("getconf: Cannot open %s", disk)
		return 1
	case "REAL_MEMORY":
		p.Printf("33554432\n")
	case "HARDWARE_BITMODE", "KERNEL_BITMODE", "LONG_BIT":
		p.Printf("64\n")
	case "PAGE_SIZE", "PAGESIZE":
		p.Printf("4096\n")
	default:
		p.Errorf("getconf: Invalid argument")
		return 1
	}
	return 0
}

func cmdLsfs(_ context.Context, p *shell.Proc) int {
	p.Printf("Name            Nodename   Mount Pt               VFS   Size    Options    Auto Accounting\n")
	for i := range aixMounts {
		mnt := &aixMounts[i]
		p.Printf("%-15s --         %-22s jfs2  %-7d --         yes  no\n", mnt.dev, mnt.mount, mnt.kbTotal*2)
	}
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	var useGB, useMB, useKB, posix bool
	var operands []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'g':
				useGB = true
			case 'm':
				useMB = true
			case 'k':
				useKB = true
			case 'P':
				posix = true
			case 'I', 'M', 'i', 't', 'v', 's':
			default:
				// Authentic IBM AIX df rejects GNU -h!
				p.Errorf("df: Not a recognized flag: %c\n"+
					"Usage: df [-P] | [-I|-M|-i|-t|-v] [-k|-m|-g] [-s] [-F FileSystem] [filesystem ...]", ch)
				return 1
			}
		}
	}

	var selected []jfs2Mount
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: A file or directory in the path name does not exist.", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range aixMounts {
				mp := aixMounts[idx].mount
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, aixMounts[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = aixMounts
	}

	if posix {
		mult := 2
		hdr := "512-blocks"
		if useKB {
			mult = 1
			hdr = "1024-blocks"
		}
		p.Printf("Filesystem    %11s %10s %10s Capacity Mounted on\n", hdr, "Used", "Available")
		for i := range selected {
			mnt := &selected[i]
			used := mnt.kbTotal - mnt.kbFree
			p.Printf("%-13s %11d %10d %10d %7d%% %s\n",
				mnt.dev, mnt.kbTotal*mult, used*mult, mnt.kbFree*mult, mnt.pctUsed, mnt.mount)
		}
		return exitCode
	}

	switch {
	case useGB:
		p.Printf("Filesystem    GB blocks      Free %%Used    Iused %%Iused Mounted on\n")
		for i := range selected {
			mnt := &selected[i]
			p.Printf("%-13s %9s %9s %4d%% %8d %5d%% %s\n",
				mnt.dev, mnt.gbTotal, mnt.gbFree, mnt.pctUsed, mnt.iused, mnt.pctIused, mnt.mount)
		}
	case useMB:
		p.Printf("Filesystem    MB blocks      Free %%Used    Iused %%Iused Mounted on\n")
		for i := range selected {
			mnt := &selected[i]
			p.Printf("%-13s %9s %9s %4d%% %8d %5d%% %s\n",
				mnt.dev, mnt.mbTotal, mnt.mbFree, mnt.pctUsed, mnt.iused, mnt.pctIused, mnt.mount)
		}
	case useKB:
		p.Printf("Filesystem    1024-blocks      Free %%Used    Iused %%Iused Mounted on\n")
		for i := range selected {
			mnt := &selected[i]
			p.Printf("%-13s %11d %9d %4d%% %8d %5d%% %s\n",
				mnt.dev, mnt.kbTotal, mnt.kbFree, mnt.pctUsed, mnt.iused, mnt.pctIused, mnt.mount)
		}
	default:
		p.Printf("Filesystem    512-blocks      Free %%Used    Iused %%Iused Mounted on\n")
		for i := range selected {
			mnt := &selected[i]
			p.Printf("%-13s %10d %9d %4d%% %8d %5d%% %s\n",
				mnt.dev, mnt.kbTotal*2, mnt.kbFree*2, mnt.pctUsed, mnt.iused, mnt.pctIused, mnt.mount)
		}
	}
	return exitCode
}

func (e *Env) cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("  node       mounted        mounted over    vfs       date        options\n")
	p.Printf("-------- ---------------  ---------------  ------ ------------ ---------------\n")
	for i := range aixMounts {
		mnt := &aixMounts[i]
		p.Printf("         %-16s %-16s jfs2   %s rw,log=/dev/hd8\n", mnt.dev, mnt.mount, e.BootTime.UTC().Format("Jan 02 15:04"))
	}
	return 0
}
