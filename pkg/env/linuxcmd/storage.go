package linuxcmd

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// MountInfo describes one mounted filesystem.
type MountInfo struct {
	Device     string
	Mountpoint string
	FSType     string
	Options    string
	SizeKB     uint64
	UsedKB     uint64
	AvailKB    uint64
}

// DiskDevice describes a Linux block device, partition, or device-mapper volume
// used across lsblk, fdisk, blkid, and /proc/partitions.
type DiskDevice struct {
	Name        string
	DevPath     string
	Parent      string
	Model       string
	DiskID      string
	FSType      string
	UUID        string
	PartUUID    string
	PartLabel   string
	Label       string
	Type        string
	PartType    string
	Mountpoint  string
	SizeHuman   string
	FdiskSize   string
	FSAvail     string
	FSUsePct    string
	BlockSize   string
	SizeBytes   uint64
	StartSector uint64
	EndSector   uint64
	Sectors     uint64
	SectorSize  int
	Major       int
	Minor       int
	RM          int
	RO          int
	IsDisk      bool
}

// FormatProcPartitions renders /proc/partitions from block device metadata.
func FormatProcPartitions(devs []DiskDevice) string {
	var sb strings.Builder
	sb.WriteString("major minor  #blocks  name\n\n")
	for i := range devs {
		dev := &devs[i]
		name := dev.Name
		if dev.Type == "lvm" {
			name = fmt.Sprintf("dm-%d", dev.Minor)
		}
		fmt.Fprintf(&sb, "%4d %8d %10d %s\n", dev.Major, dev.Minor, dev.Sectors/2, name)
	}
	return sb.String()
}

// FormatProcMounts renders /proc/mounts from mount table entries.
func FormatProcMounts(mounts []MountInfo) string {
	var sb strings.Builder
	for i := range mounts {
		mnt := &mounts[i]
		fmt.Fprintf(&sb, "%s %s %s %s 0 0\n", mnt.Device, mnt.Mountpoint, mnt.FSType, mnt.Options)
	}
	return sb.String()
}

// GNUHumanKB formats a KiB quantity using GNU coreutils df -h ceiling rules.
func GNUHumanKB(kb uint64) string {
	if kb == 0 {
		return "0"
	}
	switch {
	case kb >= 1<<30:
		val := float64(kb) / (1 << 30)
		if val < 10.0 {
			return fmt.Sprintf("%.1fT", math.Ceil(val*10)/10)
		}
		return fmt.Sprintf("%.0fT", math.Ceil(val))
	case kb >= 1<<20:
		val := float64(kb) / (1 << 20)
		if val < 10.0 {
			return fmt.Sprintf("%.1fG", math.Ceil(val*10)/10)
		}
		return fmt.Sprintf("%.0fG", math.Ceil(val))
	case kb >= 1<<10:
		val := float64(kb) / (1 << 10)
		if val < 10.0 {
			return fmt.Sprintf("%.1fM", math.Ceil(val*10)/10)
		}
		return fmt.Sprintf("%.0fM", math.Ceil(val))
	default:
		return fmt.Sprintf("%dK", kb)
	}
}

// GNUUsePct computes GNU coreutils df Use% as ceil(Used * 100 / (Used + Avail)).
func GNUUsePct(usedKB, availKB uint64) uint64 {
	if usedKB == 0 {
		return 0
	}
	nonRoot := usedKB + availKB
	if nonRoot == 0 {
		return 100
	}
	return (usedKB*100 + nonRoot - 1) / nonRoot
}

func longestMountMatch(absPath string, mounts []MountInfo) *MountInfo {
	var best *MountInfo
	bestLen := -1
	for i := range mounts {
		mnt := &mounts[i]
		if mnt.SizeKB == 0 {
			continue
		}
		mp := mnt.Mountpoint
		matched := absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/")
		if matched && len(mp) > bestLen {
			best = mnt
			bestLen = len(mp)
		}
	}
	return best
}

// RunDf implements GNU coreutils df(1) with -h, -T, -m, -k, -P, -a, and path filtering.
func RunDf(proc *shell.Proc, mounts []MountInfo) int {
	var human, showType, megabytes, showAll, posix bool
	var operands []string
	endOpts := false
	for idx := 1; idx < len(proc.Args); idx++ {
		arg := proc.Args[idx]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			switch arg {
			case "--human-readable":
				human = true
			case "--print-type":
				showType = true
			case "--megabytes":
				megabytes = true
			case "--portability":
				posix = true
			case "--all":
				showAll = true
			default:
			}
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
				case 'T':
					showType = true
				case 'm':
					megabytes = true
				case 'k':
					human = false
					megabytes = false
				case 'P':
					posix = true
				case 'a':
					showAll = true
				default:
				}
			}
			continue
		}
		operands = append(operands, arg)
	}

	var selected []MountInfo
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := proc.Abs(op)
			if _, err := proc.Sh.FS.Stat(absPath); err != nil {
				proc.Errorf("df: %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			if match := longestMountMatch(absPath, mounts); match != nil {
				selected = append(selected, *match)
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		for i := range mounts {
			if mounts[i].SizeKB > 0 || showAll {
				selected = append(selected, mounts[i])
			}
		}
	}

	div := uint64(1)
	sizeHdr := "1K-blocks"
	useHdr := "Use%"
	if posix {
		sizeHdr = "1024-blocks"
		useHdr = "Capacity"
	}
	if megabytes && !human {
		div = 1024
		sizeHdr = "1M-blocks"
	}
	devWidth := 15
	for i := range selected {
		if len(selected[i].Device) > devWidth {
			devWidth = len(selected[i].Device)
		}
	}

	switch {
	case showType && human:
		proc.Printf("%-*s %-9s %6s %6s %6s %5s %s\n", devWidth, "Filesystem", "Type", "Size", "Used", "Avail", useHdr, "Mounted on")
	case showType:
		proc.Printf("%-*s %-9s %11s %11s %11s %5s %s\n", devWidth, "Filesystem", "Type", sizeHdr, "Used", "Available", useHdr, "Mounted on")
	case human:
		proc.Printf("%-*s %6s %6s %6s %5s %s\n", devWidth, "Filesystem", "Size", "Used", "Avail", useHdr, "Mounted on")
	default:
		proc.Printf("%-*s %11s %11s %11s %5s %s\n", devWidth, "Filesystem", sizeHdr, "Used", "Available", useHdr, "Mounted on")
	}

	for i := range selected {
		mnt := &selected[i]
		pctStr := "-"
		if mnt.SizeKB > 0 {
			pctStr = fmt.Sprintf("%d%%", GNUUsePct(mnt.UsedKB, mnt.AvailKB))
		}
		switch {
		case showType && human:
			proc.Printf("%-*s %-9s %6s %6s %6s %5s %s\n",
				devWidth, mnt.Device, mnt.FSType, GNUHumanKB(mnt.SizeKB), GNUHumanKB(mnt.UsedKB), GNUHumanKB(mnt.AvailKB), pctStr, mnt.Mountpoint)
		case showType:
			proc.Printf("%-*s %-9s %11d %11d %11d %5s %s\n",
				devWidth, mnt.Device, mnt.FSType, mnt.SizeKB/div, mnt.UsedKB/div, mnt.AvailKB/div, pctStr, mnt.Mountpoint)
		case human:
			proc.Printf("%-*s %6s %6s %6s %5s %s\n",
				devWidth, mnt.Device, GNUHumanKB(mnt.SizeKB), GNUHumanKB(mnt.UsedKB), GNUHumanKB(mnt.AvailKB), pctStr, mnt.Mountpoint)
		default:
			proc.Printf("%-*s %11d %11d %11d %5s %s\n",
				devWidth, mnt.Device, mnt.SizeKB/div, mnt.UsedKB/div, mnt.AvailKB/div, pctStr, mnt.Mountpoint)
		}
	}
	return exitCode
}

// RunMount implements Linux util-linux mount(8) listing and permission checks.
func RunMount(proc *shell.Proc, mounts []MountInfo) int {
	var fsType string
	var pos []string
	var usedOpts, mountAction bool
	for idx := 1; idx < len(proc.Args); idx++ {
		arg := proc.Args[idx]
		switch {
		case arg == "-t" || arg == "--types":
			if idx+1 < len(proc.Args) {
				idx++
				fsType = proc.Args[idx]
			}
		case strings.HasPrefix(arg, "--types="):
			fsType = strings.TrimPrefix(arg, "--types=")
		case arg == "-o" || arg == "--options":
			usedOpts = true
			mountAction = true
			if idx+1 < len(proc.Args) {
				idx++
			}
		case strings.HasPrefix(arg, "--options=") || arg == "-a" || arg == "--all" ||
			arg == "-B" || arg == "--bind" || arg == "-R" || arg == "--rbind" || arg == "-r" || arg == "-w":
			mountAction = true
		case strings.HasPrefix(arg, "-"):
			// Listing flags such as -l, -v.
		default:
			pos = append(pos, arg)
		}
	}

	if len(pos) > 0 || mountAction {
		if proc.Sh.FS.User != "root" {
			if usedOpts {
				proc.Errorf("mount: only root can use \"--options\" option")
			} else {
				proc.Errorf("mount: must be superuser to use mount.")
			}
			return 1
		}
		if len(pos) >= 2 {
			target := pos[len(pos)-1]
			if _, err := proc.Sh.FS.Stat(proc.Abs(target)); err != nil {
				proc.Errorf("mount: %s: mount point does not exist.", target)
				return 32
			}
			proc.Errorf("mount: %s: special device %s does not exist.", target, pos[0])
			return 32
		}
		if len(pos) == 1 {
			proc.Errorf("mount: %s: can't find in /etc/fstab.", pos[0])
			return 1
		}
		return 0
	}

	var filterTypes []string
	if fsType != "" {
		filterTypes = strings.Split(fsType, ",")
	}
	for i := range mounts {
		mnt := &mounts[i]
		if len(filterTypes) > 0 && !slices.Contains(filterTypes, mnt.FSType) {
			continue
		}
		proc.Printf("%s on %s type %s (%s)\n", mnt.Device, mnt.Mountpoint, mnt.FSType, mnt.Options)
	}
	return 0
}

// RunUmount implements Linux util-linux umount(8) privilege and mount checks.
// When mounts is nil, active mountpoints are read from /proc/mounts.
func RunUmount(proc *shell.Proc, mounts []MountInfo) int {
	var targets []string
	for _, a := range proc.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		proc.Errorf("umount: bad usage\nTry 'umount --help' for more information.")
		return 1
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("umount: %s: must be superuser to unmount.", targets[0])
		return 32
	}
	if mounts == nil {
		if raw, err := proc.Sh.FS.ReadFile("/proc/mounts"); err == nil {
			for line := range strings.Lines(string(raw)) {
				if f := strings.Fields(line); len(f) >= 2 {
					mounts = append(mounts, MountInfo{Device: f[0], Mountpoint: f[1]})
				}
			}
		}
	}
	for _, t := range targets {
		abs := proc.Abs(t)
		mounted := false
		for i := range mounts {
			if mounts[i].Mountpoint == abs || mounts[i].Device == t {
				mounted = true
				break
			}
		}
		if mounted {
			proc.Errorf("umount: %s: target is busy.", t)
		} else {
			proc.Errorf("umount: %s: not mounted.", t)
		}
	}
	return 32
}

type lsblkOpts struct {
	cols       []string
	targets    []string
	fsMode     bool
	paths      bool
	noDeps     bool
	bytesMode  bool
	jsonMode   bool
	noHeadings bool
	flat       bool
}

func parseLsblkArgs(args []string) lsblkOpts {
	var opts lsblkOpts
	for idx := 1; idx < len(args); idx++ {
		arg := args[idx]
		switch {
		case arg == "--fs":
			opts.fsMode = true
		case arg == "--paths":
			opts.paths = true
		case arg == "--nodeps":
			opts.noDeps = true
		case arg == "--bytes":
			opts.bytesMode = true
		case arg == "--json":
			opts.jsonMode = true
		case arg == "--noheadings":
			opts.noHeadings = true
		case arg == "--raw" || arg == "--list":
			opts.flat = true
		case arg == "-o" || arg == "--output":
			if idx+1 < len(args) {
				idx++
				opts.cols = parseColList(args[idx])
			}
		case strings.HasPrefix(arg, "--output="):
			opts.cols = parseColList(strings.TrimPrefix(arg, "--output="))
		case strings.HasPrefix(arg, "-o") && len(arg) > 2:
			opts.cols = parseColList(arg[2:])
		case len(arg) > 1 && arg[0] == '-' && arg[1] != '-':
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'f':
					opts.fsMode = true
				case 'p':
					opts.paths = true
				case 'd':
					opts.noDeps = true
				case 'b':
					opts.bytesMode = true
				case 'J':
					opts.jsonMode = true
				case 'n':
					opts.noHeadings = true
				case 'r', 'l':
					opts.flat = true
				default:
				}
			}
		default:
			opts.targets = append(opts.targets, arg)
		}
	}
	return opts
}

func parseColList(raw string) []string {
	var cols []string
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.ToUpper(strings.TrimSpace(part))
		if part != "" {
			cols = append(cols, part)
		}
	}
	return cols
}

type lsblkRow struct {
	dev    *DiskDevice
	prefix string
}

func buildLsblkTree(devs []DiskDevice, opts lsblkOpts) ([]lsblkRow, error) {
	children := make(map[string][]*DiskDevice)
	var roots []*DiskDevice
	for i := range devs {
		dev := &devs[i]
		if dev.Parent == "" {
			roots = append(roots, dev)
		} else {
			children[dev.Parent] = append(children[dev.Parent], dev)
		}
	}

	if len(opts.targets) > 0 {
		roots = nil
		for _, target := range opts.targets {
			found := false
			for i := range devs {
				if devs[i].DevPath == target || devs[i].Name == target {
					roots = append(roots, &devs[i])
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("lsblk: %s: not a block device", target)
			}
		}
	}

	var rows []lsblkRow
	var walk func(dev *DiskDevice, treePrefix, childIndent string)
	walk = func(dev *DiskDevice, treePrefix, childIndent string) {
		rows = append(rows, lsblkRow{dev: dev, prefix: treePrefix})
		if opts.noDeps {
			return
		}
		kids := children[dev.Name]
		for idx, kid := range kids {
			isLast := idx == len(kids)-1
			if opts.flat {
				walk(kid, "", "")
				continue
			}
			branch := "├─"
			nextIndent := childIndent + "│ "
			if isLast {
				branch = "└─"
				nextIndent = childIndent + "  "
			}
			walk(kid, childIndent+branch, nextIndent)
		}
	}
	for _, root := range roots {
		walk(root, "", "")
	}
	return rows, nil
}

func lsblkCell(row *lsblkRow, col string, opts lsblkOpts) string {
	dev := row.dev
	switch col {
	case "NAME":
		base := dev.Name
		if opts.paths {
			base = dev.DevPath
		}
		return row.prefix + base
	case "PATH":
		return dev.DevPath
	case "MAJ:MIN":
		return fmt.Sprintf("%d:%d", dev.Major, dev.Minor)
	case "RM":
		return strconv.Itoa(dev.RM)
	case "RO":
		return strconv.Itoa(dev.RO)
	case "SIZE":
		if opts.bytesMode {
			return strconv.FormatUint(dev.SizeBytes, 10)
		}
		return dev.SizeHuman
	case "TYPE":
		return dev.Type
	case "MOUNTPOINT", "MOUNTPOINTS":
		return dev.Mountpoint
	case "FSTYPE":
		return dev.FSType
	case "UUID":
		return dev.UUID
	case "PARTUUID":
		return dev.PartUUID
	case "LABEL":
		return dev.Label
	case "PARTLABEL":
		return dev.PartLabel
	case "MODEL":
		return dev.Model
	case "FSAVAIL":
		return dev.FSAvail
	case "FSUSE%":
		return dev.FSUsePct
	case "PKNAME":
		return dev.Parent
	default:
		return ""
	}
}

func lsblkRightAlign(col string) bool {
	switch col {
	case "RM", "SIZE", "RO", "FSAVAIL", "FSUSE%":
		return true
	default:
		return false
	}
}

func lsblkJSONNode(dev *DiskDevice, children map[string][]*DiskDevice, cols []string, opts lsblkOpts) map[string]any {
	obj := make(map[string]any, len(cols)+1)
	row := &lsblkRow{dev: dev}
	for _, col := range cols {
		key := strings.ToLower(col)
		switch col {
		case "RM":
			obj[key] = dev.RM != 0
		case "RO":
			obj[key] = dev.RO != 0
		case "SIZE":
			if opts.bytesMode {
				obj[key] = dev.SizeBytes
			} else {
				obj[key] = dev.SizeHuman
			}
		case "MOUNTPOINTS":
			if dev.Mountpoint == "" {
				obj[key] = []any{nil}
			} else {
				obj[key] = []string{dev.Mountpoint}
			}
		default:
			val := lsblkCell(row, col, opts)
			if val == "" {
				obj[key] = nil
			} else {
				obj[key] = val
			}
		}
	}
	if !opts.noDeps {
		if kids := children[dev.Name]; len(kids) > 0 {
			kidObjs := make([]map[string]any, 0, len(kids))
			for _, kid := range kids {
				kidObjs = append(kidObjs, lsblkJSONNode(kid, children, cols, opts))
			}
			obj["children"] = kidObjs
		}
	}
	return obj
}

// RunLsblk implements util-linux lsblk(8) supporting -f, -p, -d, -b, -o, -J, -n, -r/-l.
func RunLsblk(proc *shell.Proc, devs []DiskDevice) int {
	opts := parseLsblkArgs(proc.Args)
	cols := opts.cols
	if len(cols) == 0 {
		if opts.fsMode {
			cols = []string{"NAME", "FSTYPE", "LABEL", "UUID", "FSAVAIL", "FSUSE%", "MOUNTPOINTS"}
		} else {
			cols = []string{"NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"}
		}
	}

	if opts.jsonMode {
		children := make(map[string][]*DiskDevice)
		var roots []*DiskDevice
		for i := range devs {
			if devs[i].Parent == "" {
				roots = append(roots, &devs[i])
			} else {
				children[devs[i].Parent] = append(children[devs[i].Parent], &devs[i])
			}
		}
		top := make([]map[string]any, 0, len(roots))
		for _, root := range roots {
			top = append(top, lsblkJSONNode(root, children, cols, opts))
		}
		payload, err := json.MarshalIndent(map[string]any{"blockdevices": top}, "", "   ")
		if err != nil {
			proc.Errorf("lsblk: %v", err)
			return 1
		}
		proc.Printf("%s\n", string(payload))
		return 0
	}

	rows, err := buildLsblkTree(devs, opts)
	if err != nil {
		proc.Errorf("%v", err)
		return 32
	}

	widths := make([]int, len(cols))
	for ci, col := range cols {
		widths[ci] = len(col)
	}
	grid := make([][]string, len(rows))
	for ri := range rows {
		cells := make([]string, len(cols))
		for ci, col := range cols {
			val := lsblkCell(&rows[ri], col, opts)
			cells[ci] = val
			if runeLen := len([]rune(val)); runeLen > widths[ci] {
				widths[ci] = runeLen
			}
		}
		grid[ri] = cells
	}

	printRow := func(cells []string) {
		var line strings.Builder
		for ci, val := range cells {
			if ci > 0 {
				line.WriteByte(' ')
			}
			pad := widths[ci] - len([]rune(val))
			if ci == len(cells)-1 {
				line.WriteString(val)
				continue
			}
			if lsblkRightAlign(cols[ci]) {
				line.WriteString(strings.Repeat(" ", pad))
				line.WriteString(val)
			} else {
				line.WriteString(val)
				line.WriteString(strings.Repeat(" ", pad))
			}
		}
		proc.Printf("%s\n", line.String())
	}

	if !opts.noHeadings {
		printRow(cols)
	}
	for _, cells := range grid {
		printRow(cells)
	}
	return 0
}

func fdiskPermError(proc *shell.Proc, disks []*DiskDevice, targets []string) int {
	if len(targets) > 0 {
		for _, target := range targets {
			if _, err := proc.Sh.FS.Stat(proc.Abs(target)); err != nil {
				proc.Errorf("fdisk: cannot open %s: No such file or directory", target)
			} else {
				proc.Errorf("fdisk: cannot open %s: Permission denied", target)
			}
		}
		return 1
	}
	for _, disk := range disks {
		proc.Errorf("fdisk: cannot open %s: Permission denied", disk.DevPath)
	}
	return 1
}

func printFdiskDisk(proc *shell.Proc, disk *DiskDevice, parts []*DiskDevice) {
	secSize := disk.SectorSize
	if secSize == 0 {
		secSize = 512
	}
	proc.Printf("Disk %s: %s, %d bytes, %d sectors\n", disk.DevPath, disk.FdiskSize, disk.SizeBytes, disk.Sectors)
	if disk.Model != "" {
		proc.Printf("Disk model: %s\n", disk.Model)
	}
	proc.Printf("Units: sectors of 1 * 512 = 512 bytes\n")
	proc.Printf("Sector size (logical/physical): %d bytes / %d bytes\n", secSize, secSize)
	proc.Printf("I/O size (minimum/optimal): %d bytes / %d bytes\n", secSize, secSize)
	if disk.DiskID != "" {
		proc.Printf("Disklabel type: gpt\n")
		proc.Printf("Disk identifier: %s\n", disk.DiskID)
	}
	if len(parts) == 0 {
		return
	}
	devW := len("Device")
	for _, part := range parts {
		if len(part.DevPath) > devW {
			devW = len(part.DevPath)
		}
	}
	proc.Printf("\n%-*s %10s %10s %10s %6s %s\n", devW, "Device", "Start", "End", "Sectors", "Size", "Type")
	for _, part := range parts {
		proc.Printf("%-*s %10d %10d %10d %6s %s\n",
			devW, part.DevPath, part.StartSector, part.EndSector, part.Sectors, part.SizeHuman, part.PartType)
	}
}

// RunFdisk implements util-linux fdisk(8) listing (-l) with authentic root checks and GPT tables.
func RunFdisk(proc *shell.Proc, devs []DiskDevice) int {
	listMode := false
	var targets []string
	for idx := 1; idx < len(proc.Args); idx++ {
		arg := proc.Args[idx]
		switch {
		case arg == "-l" || arg == "--list":
			listMode = true
		case arg == "-h" || arg == "--help":
			proc.Printf("Usage:\n fdisk [options] <disk>      change partition table\n fdisk [options] -l [<disk>] list partition table(s)\n")
			return 0
		case strings.HasPrefix(arg, "-"):
		default:
			targets = append(targets, arg)
		}
	}
	if !listMode && len(targets) == 0 {
		proc.Errorf("fdisk: bad usage\nTry 'fdisk --help' for more information.")
		return 1
	}

	var disks []*DiskDevice
	partsByDisk := make(map[string][]*DiskDevice)
	for i := range devs {
		if devs[i].IsDisk {
			disks = append(disks, &devs[i])
		}
		if devs[i].Type == "part" && devs[i].Parent != "" {
			partsByDisk[devs[i].Parent] = append(partsByDisk[devs[i].Parent], &devs[i])
		}
	}
	if proc.Sh.FS.User != "root" {
		return fdiskPermError(proc, disks, targets)
	}

	selected := disks
	if len(targets) > 0 {
		selected = nil
		for _, target := range targets {
			var match *DiskDevice
			for _, disk := range disks {
				if disk.DevPath == target {
					match = disk
					break
				}
			}
			if match == nil {
				proc.Errorf("fdisk: cannot open %s: No such file or directory", target)
				return 1
			}
			selected = append(selected, match)
		}
	}
	if !listMode {
		proc.Errorf("fdisk: cannot operate interactively on %s: not a tty", targets[0])
		return 1
	}
	for di, disk := range selected {
		if di > 0 {
			proc.Printf("\n")
		}
		printFdiskDisk(proc, disk, partsByDisk[disk.Name])
	}
	return 0
}

// RunBlkid implements util-linux blkid(8).
func RunBlkid(proc *shell.Proc, devs []DiskDevice) int {
	var targets []string
	var matchTag, outFormat string
	for idx := 1; idx < len(proc.Args); idx++ {
		arg := proc.Args[idx]
		switch {
		case arg == "-s" && idx+1 < len(proc.Args):
			idx++
			matchTag = strings.ToUpper(proc.Args[idx])
		case arg == "-o" && idx+1 < len(proc.Args):
			idx++
			outFormat = proc.Args[idx]
		case strings.HasPrefix(arg, "-"):
		default:
			targets = append(targets, arg)
		}
	}

	printed := 0
	for i := range devs {
		dev := &devs[i]
		if dev.FSType == "" && dev.UUID == "" {
			continue
		}
		if len(targets) > 0 && !slices.Contains(targets, dev.DevPath) {
			continue
		}
		printed++
		if outFormat == "value" && matchTag != "" {
			if val := blkidTag(dev, matchTag); val != "" {
				proc.Printf("%s\n", val)
			}
			continue
		}
		var attrs []string
		addAttr := func(tag, val string) {
			if val == "" {
				return
			}
			if matchTag != "" && matchTag != tag {
				return
			}
			attrs = append(attrs, fmt.Sprintf("%s=%q", tag, val))
		}
		addAttr("LABEL", dev.Label)
		addAttr("UUID", dev.UUID)
		addAttr("BLOCK_SIZE", dev.BlockSize)
		addAttr("TYPE", dev.FSType)
		addAttr("PARTLABEL", dev.PartLabel)
		addAttr("PARTUUID", dev.PartUUID)
		if len(attrs) > 0 {
			proc.Printf("%s: %s\n", dev.DevPath, strings.Join(attrs, " "))
		}
	}
	if len(targets) > 0 && printed == 0 {
		return 2
	}
	return 0
}

func blkidTag(dev *DiskDevice, tag string) string {
	switch tag {
	case "LABEL":
		return dev.Label
	case "UUID":
		return dev.UUID
	case "BLOCK_SIZE":
		return dev.BlockSize
	case "TYPE":
		return dev.FSType
	case "PARTLABEL":
		return dev.PartLabel
	case "PARTUUID":
		return dev.PartUUID
	default:
		return ""
	}
}

type findmntOpts struct {
	fsType     string
	cols       []string
	targets    []string
	listMode   bool
	noHeadings bool
	dfMode     bool
}

func parseFindmntArgs(args []string) findmntOpts {
	var opts findmntOpts
	for idx := 1; idx < len(args); idx++ {
		arg := args[idx]
		switch {
		case arg == "-l" || arg == "--list" || arg == "-r" || arg == "--raw":
			opts.listMode = true
		case arg == "-n" || arg == "--noheadings":
			opts.noHeadings = true
		case arg == "-D" || arg == "--df":
			opts.dfMode = true
		case (arg == "-t" || arg == "--types") && idx+1 < len(args):
			idx++
			opts.fsType = args[idx]
		case (arg == "-o" || arg == "--output") && idx+1 < len(args):
			idx++
			opts.cols = parseColList(args[idx])
		case strings.HasPrefix(arg, "-"):
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'l', 'r':
					opts.listMode = true
				case 'n':
					opts.noHeadings = true
				case 'D':
					opts.dfMode = true
				default:
				}
			}
		default:
			opts.targets = append(opts.targets, arg)
		}
	}
	return opts
}

func filterFindmntMounts(mounts []MountInfo, opts findmntOpts) []MountInfo {
	var filterTypes []string
	if opts.fsType != "" {
		filterTypes = strings.Split(opts.fsType, ",")
	}
	var filtered []MountInfo
	for i := range mounts {
		mnt := mounts[i]
		if len(filterTypes) > 0 && !slices.Contains(filterTypes, mnt.FSType) {
			continue
		}
		if len(opts.targets) > 0 {
			matched := false
			for _, tgt := range opts.targets {
				if mnt.Mountpoint == path.Clean(tgt) || mnt.Device == tgt {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, mnt)
	}
	return filtered
}

func findmntCell(row *findmntRow, col string) string {
	switch col {
	case "TARGET":
		return row.target
	case "SOURCE":
		return row.mnt.Device
	case "FSTYPE":
		return row.mnt.FSType
	case "OPTIONS":
		return row.mnt.Options
	default:
		return ""
	}
}

// RunFindmnt implements util-linux findmnt(8).
func RunFindmnt(proc *shell.Proc, mounts []MountInfo) int {
	opts := parseFindmntArgs(proc.Args)
	if opts.dfMode {
		return findmntDf(proc, mounts, opts.noHeadings)
	}
	filtered := filterFindmntMounts(mounts, opts)
	if len(opts.targets) > 0 && len(filtered) == 0 {
		return 1
	}

	cols := opts.cols
	if len(cols) == 0 {
		cols = []string{"TARGET", "SOURCE", "FSTYPE", "OPTIONS"}
	}
	var rows []findmntRow
	if opts.listMode || len(opts.targets) > 0 || opts.fsType != "" {
		for i := range filtered {
			rows = append(rows, findmntRow{mnt: &filtered[i], target: filtered[i].Mountpoint})
		}
	} else {
		rows = buildFindmntTree(filtered)
	}

	widths := make([]int, len(cols))
	for ci, col := range cols {
		widths[ci] = len(col)
	}
	grid := make([][]string, len(rows))
	for ri := range rows {
		cells := make([]string, len(cols))
		for ci, col := range cols {
			val := findmntCell(&rows[ri], col)
			cells[ci] = val
			if runeLen := len([]rune(val)); runeLen > widths[ci] {
				widths[ci] = runeLen
			}
		}
		grid[ri] = cells
	}

	printLine := func(cells []string) {
		var sb strings.Builder
		for ci, val := range cells {
			if ci > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(val)
			if ci < len(cells)-1 {
				sb.WriteString(strings.Repeat(" ", widths[ci]-len([]rune(val))))
			}
		}
		proc.Printf("%s\n", sb.String())
	}
	if !opts.noHeadings {
		printLine(cols)
	}
	for _, cells := range grid {
		printLine(cells)
	}
	return 0
}

type findmntRow struct {
	mnt    *MountInfo
	target string
}

func buildFindmntTree(mounts []MountInfo) []findmntRow {
	var root *MountInfo
	var others []*MountInfo
	for i := range mounts {
		if mounts[i].Mountpoint == "/" {
			root = &mounts[i]
		} else {
			others = append(others, &mounts[i])
		}
	}
	if root == nil {
		rows := make([]findmntRow, len(mounts))
		for i := range mounts {
			rows[i] = findmntRow{mnt: &mounts[i], target: mounts[i].Mountpoint}
		}
		return rows
	}

	parentOf := make(map[string]string, len(others))
	for _, oth := range others {
		mp := oth.Mountpoint
		bestParent := "/"
		for _, cand := range others {
			if cand.Mountpoint != mp && strings.HasPrefix(mp, cand.Mountpoint+"/") && len(cand.Mountpoint) > len(bestParent) {
				bestParent = cand.Mountpoint
			}
		}
		parentOf[mp] = bestParent
	}
	kids := make(map[string][]*MountInfo)
	for _, oth := range others {
		par := parentOf[oth.Mountpoint]
		kids[par] = append(kids[par], oth)
	}

	var rows []findmntRow
	rows = append(rows, findmntRow{mnt: root, target: "/"})
	var walk func(parent, indent string)
	walk = func(parent, indent string) {
		children := kids[parent]
		for idx, child := range children {
			isLast := idx == len(children)-1
			branch := "├─"
			nextIndent := indent + "│ "
			if isLast {
				branch = "└─"
				nextIndent = indent + "  "
			}
			rows = append(rows, findmntRow{mnt: child, target: indent + branch + child.Mountpoint})
			walk(child.Mountpoint, nextIndent)
		}
	}
	walk("/", "")
	return rows
}

func findmntDf(proc *shell.Proc, mounts []MountInfo, noHeadings bool) int {
	if !noHeadings {
		proc.Printf("%-23s %-9s %6s %6s %6s %5s %s\n", "SOURCE", "FSTYPE", "SIZE", "USED", "AVAIL", "USE%", "TARGET")
	}
	for i := range mounts {
		mnt := &mounts[i]
		if mnt.SizeKB == 0 {
			continue
		}
		proc.Printf("%-23s %-9s %6s %6s %6s %4d%% %s\n",
			mnt.Device, mnt.FSType, GNUHumanKB(mnt.SizeKB), GNUHumanKB(mnt.UsedKB), GNUHumanKB(mnt.AvailKB),
			GNUUsePct(mnt.UsedKB, mnt.AvailKB), mnt.Mountpoint)
	}
	return 0
}

// RunSwapon implements util-linux swapon(8) backed by /proc/swaps.
func RunSwapon(proc *shell.Proc) int {
	summary := false
	var targets []string
	for _, arg := range proc.Args[1:] {
		switch arg {
		case "-s", "--summary":
			summary = true
		case "--show", "-a", "--all", "--bytes", "--noheadings":
		default:
			if !strings.HasPrefix(arg, "-") {
				targets = append(targets, arg)
			}
		}
	}
	if len(targets) > 0 {
		if proc.Sh.FS.User != "root" {
			proc.Errorf("swapon: %s: swapon failed: Operation not permitted", targets[0])
			return 1
		}
		proc.Errorf("swapon: %s: swapon failed: Device or resource busy", targets[0])
		return 1
	}

	raw, err := proc.Sh.FS.ReadFile("/proc/swaps")
	if err != nil {
		return 0
	}
	if summary {
		proc.Printf("%s", string(raw))
		return 0
	}

	type swapRow struct {
		name, typ, size, used, prio string
	}
	var rows []swapRow
	first := true
	for line := range strings.Lines(string(raw)) {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		sizeKB, err1 := strconv.ParseUint(fields[2], 10, 64)
		usedKB, err2 := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		usedStr := "0B"
		if usedKB > 0 {
			usedStr = GNUHumanKB(usedKB)
		}
		rows = append(rows, swapRow{
			name: fields[0],
			typ:  fields[1],
			size: GNUHumanKB(sizeKB),
			used: usedStr,
			prio: fields[4],
		})
	}
	if len(rows) == 0 {
		return 0
	}
	nameW := len("NAME")
	typeW := len("TYPE")
	for _, row := range rows {
		if len(row.name) > nameW {
			nameW = len(row.name)
		}
		if len(row.typ) > typeW {
			typeW = len(row.typ)
		}
	}
	proc.Printf("%-*s %-*s %4s %4s %4s\n", nameW, "NAME", typeW, "TYPE", "SIZE", "USED", "PRIO")
	for _, row := range rows {
		proc.Printf("%-*s %-*s %4s %4s %4s\n", nameW, row.name, typeW, row.typ, row.size, row.used, row.prio)
	}
	return 0
}

// RunLsusb implements usbutils lsusb(8).
func RunLsusb(proc *shell.Proc, lines []string) int {
	for _, line := range lines {
		proc.Printf("%s\n", line)
	}
	return 0
}
