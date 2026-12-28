package solaris11

import (
	"context"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (e *Env) cmdPsrinfo(_ context.Context, p *shell.Proc) int {
	phys := false
	verbose := false
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "p") {
				phys = true
			}
			if strings.Contains(arg, "v") {
				verbose = true
			}
		}
	}
	hw := e.Hardware
	bootStr := e.BootTime.Format("01/02/2006 15:04:05")
	switch {
	case phys && verbose:
		p.Printf("The physical processor has %d cores and %d virtual processors (0-%d)\n", hw.Cores, hw.Strands, hw.Strands-1)
		p.Printf("  The core has %d virtual processors\n", hw.Strands/hw.Cores)
		p.Printf("    %s (chipid 0, clock %d MHz)\n", hw.CPUModel, hw.ClockMHz)
	case phys:
		p.Printf("%d\n", hw.Sockets)
	case verbose:
		for id := range hw.Strands {
			p.Printf("Status of virtual processor %d as of: %s\n", id, time.Now().UTC().Format("01/02/2006 15:04:05"))
			p.Printf("  on-line since %s.\n", bootStr)
			p.Printf("  The sparcv9 processor operates at %d MHz,\n", hw.ClockMHz)
			p.Printf("        and has a sparcv9 floating point processor.\n")
		}
	default:
		for id := range hw.Strands {
			p.Printf("%d\ton-line   since %s\n", id, bootStr)
		}
	}
	return 0
}

func (e *Env) cmdPrtconf(_ context.Context, p *shell.Proc) int {
	hw := e.Hardware
	if slices.Contains(p.Args[1:], "-V") {
		p.Printf("OBP 4.35.3 2014/04/18 14:10\n")
		return 0
	}
	p.Printf("System Configuration:  Oracle Corporation  %s\n", hw.Arch)
	p.Printf("Memory size: %d Megabytes\n", hw.MemoryMB)
	p.Printf("System Peripherals (Software Nodes):\n\n")
	p.Printf("%s\n", hw.Platform)
	p.Printf("    packages (driver not attached)\n")
	p.Printf("    chosen (driver not attached)\n")
	p.Printf("    openprom (driver not attached)\n")
	p.Printf("    virtual-devices, instance #0\n")
	p.Printf("        console, instance #0\n")
	p.Printf("    pci@400, instance #0\n")
	p.Printf("        pci@2, instance #0\n")
	p.Printf("            pci@0, instance #0\n")
	p.Printf("                pci@4, instance #1\n")
	p.Printf("                    network, instance #0 (igb0)\n")
	p.Printf("                    network, instance #1 (igb1)\n")
	p.Printf("                    scsi@0, instance #0 (mpt_sas0)\n")
	p.Printf("                        iport@f, instance #0\n")
	p.Printf("                            disk@w5000cca0163b2d14,0, instance #0 (sd0)\n")
	p.Printf("    pseudo, instance #0\n")
	return 0
}

func (e *Env) cmdPrtdiag(_ context.Context, p *shell.Proc) int {
	hw := e.Hardware
	p.Printf("System Configuration:  %s\n", hw.Model)
	p.Printf("System clock frequency: 1424 MHz\n")
	p.Printf("Memory size: %d Megabytes\n\n", hw.MemoryMB)
	p.Printf("==================================== CPUs ====================================\n")
	p.Printf("              CPU                 CPU                         \n")
	p.Printf("Location      ID   Freq           Implementation       Mask   \n")
	p.Printf("------------  ---  -------------  -------------------  -------\n")
	p.Printf("/SYS/MB/CMP0  0    %d MHz       %s             2.1    \n\n", hw.ClockMHz, hw.CPUModel)
	p.Printf("============================ Memory Configuration ============================\n")
	p.Printf("Segment Table:\n")
	p.Printf("--------------------------------------------------------------\n")
	p.Printf("Base           Segment        Interleave     Bank     Contains\n")
	p.Printf("Address        Size           Factor         Size     Modules\n")
	p.Printf("--------------------------------------------------------------\n")
	p.Printf("0x0            32 GB          2              16 GB    /SYS/MB/CMP0/BOB00/CH0/D0\n")
	return 0
}

func cmdIsainfo(_ context.Context, p *shell.Proc) int {
	if len(p.Args) == 1 {
		p.Printf("sparcv9 sparc\n")
		return 0
	}
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-b":
			p.Printf("64\n")
			return 0
		case "-k", "-n":
			p.Printf("sparcv9\n")
			return 0
		case "-v":
			p.Printf("64-bit sparcv9 applications\n")
			p.Printf("\tcrc32c cbcond pause mont mpmul sha512 sha256 sha1 md5 camellia kasumi\n")
			p.Printf("\tdes aes ima hpc vis3 fmaf asi_blk_init vis2 vis popc\n")
			p.Printf("32-bit sparc applications\n")
			p.Printf("\tcrc32c cbcond pause mont mpmul sha512 sha256 sha1 md5 camellia kasumi\n")
			p.Printf("\tdes aes ima hpc vis3 fmaf asi_blk_init vis2 vis popc v8plus div32 mul32\n")
			return 0
		default:
		}
	}
	p.Printf("sparcv9 sparc\n")
	return 0
}

func cmdZonename(_ context.Context, p *shell.Proc) int {
	p.Printf("global\n")
	return 0
}

func (e *Env) cmdZoneadm(_ context.Context, p *shell.Proc) int {
	verbose := false
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "v") {
			verbose = true
		}
	}
	if !verbose {
		for _, z := range e.Zones {
			p.Printf("%s\n", z.Name)
		}
		return 0
	}
	p.Printf("  ID NAME             STATUS      PATH                         BRAND      IP    \n")
	for _, z := range e.Zones {
		p.Printf("%4d %-16s %-11s %-28s %-10s %s\n", z.ID, z.Name, z.Status, z.Path, z.Brand, z.IPType)
	}
	return 0
}

func (e *Env) cmdZfs(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("missing command\nusage: zfs command args ...")
		return 2
	}
	switch p.Args[1] {
	case "list":
		scripted := false
		var cols []string
		for i := 2; i < len(p.Args); i++ {
			switch p.Args[i] {
			case "-H":
				scripted = true
			case "-o":
				if i+1 < len(p.Args) {
					i++
					cols = strings.Split(p.Args[i], ",")
				}
			default:
			}
		}
		if len(cols) == 0 {
			cols = []string{"name", "used", "avail", "refer", "mountpoint"}
		}
		if !scripted {
			p.Printf("NAME                        USED  AVAIL  REFER  MOUNTPOINT\n")
		}
		for _, ds := range e.Datasets {
			if scripted {
				var vals []string
				for _, col := range cols {
					vals = append(vals, zfsColVal(ds, col))
				}
				p.Printf("%s\n", strings.Join(vals, "\t"))
				continue
			}
			p.Printf("%-26s %5s  %5s  %5s  %s\n",
				ds.Name, posixcmd.FormatHumanBytes(ds.UsedBytes), posixcmd.FormatHumanBytes(ds.AvailBytes),
				posixcmd.FormatHumanBytes(ds.ReferBytes), ds.Mountpoint)
		}
		return 0
	case "get":
		p.Printf("NAME                PROPERTY    VALUE       SOURCE\n")
		p.Printf("rpool/ROOT/solaris  mountpoint  /           local\n")
		p.Printf("rpool/ROOT/solaris  compression off         default\n")
		return 0
	default:
		p.Errorf("zfs: unrecognized command '%s'", p.Args[1])
		return 2
	}
}

func zfsColVal(ds Dataset, col string) string {
	switch col {
	case "name":
		return ds.Name
	case "used":
		return posixcmd.FormatHumanBytes(ds.UsedBytes)
	case "avail", "available":
		return posixcmd.FormatHumanBytes(ds.AvailBytes)
	case "refer", "referenced":
		return posixcmd.FormatHumanBytes(ds.ReferBytes)
	case "mountpoint":
		return ds.Mountpoint
	case "type":
		return ds.Type
	default:
		return "-"
	}
}

func (e *Env) cmdZpool(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("missing command\nusage: zpool command args ...")
		return 2
	}
	switch p.Args[1] {
	case "list":
		scripted := false
		var cols []string
		for i := 2; i < len(p.Args); i++ {
			switch p.Args[i] {
			case "-H":
				scripted = true
			case "-o":
				if i+1 < len(p.Args) {
					i++
					cols = strings.Split(p.Args[i], ",")
				}
			default:
			}
		}
		if !scripted {
			p.Printf("NAME    SIZE  ALLOC   FREE  CAP  DEDUP  HEALTH  ALTROOT\n")
		}
		for i := range e.ZPools {
			pool := &e.ZPools[i]
			if scripted {
				if len(cols) == 0 {
					cols = []string{"name", "size", "alloc", "free", "cap", "dedup", "health", "altroot"}
				}
				var vals []string
				for _, col := range cols {
					vals = append(vals, zpoolColVal(pool, col))
				}
				p.Printf("%s\n", strings.Join(vals, "\t"))
				continue
			}
			p.Printf("%-6s %5s  %5s  %5s  %2d%%  %4.2fx  %-6s  -\n",
				pool.Name, posixcmd.FormatHumanBytes(pool.SizeBytes), posixcmd.FormatHumanBytes(pool.UsedBytes),
				posixcmd.FormatHumanBytes(pool.FreeBytes), pool.CapPct, pool.Dedup, pool.State)
		}
		return 0
	case "status":
		return e.zpoolStatus(p)
	case "iostat":
		return e.zpoolIostat(p)
	case "history":
		return e.zpoolHistory(p)
	case "get":
		return e.zpoolGet(p)
	case "scrub":
		return e.zpoolScrub(p)
	default:
		p.Errorf("zpool: unrecognized command '%s'", p.Args[1])
		return 2
	}
}

func (e *Env) findZPool(name string) *ZPool {
	for i := range e.ZPools {
		if e.ZPools[i].Name == name {
			return &e.ZPools[i]
		}
	}
	return nil
}

func (e *Env) zpoolStatus(p *shell.Proc) int {
	healthOnly := false
	var targets []string
	for _, arg := range p.Args[2:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "x") {
				healthOnly = true
			}
			continue
		}
		targets = append(targets, arg)
	}
	for _, name := range targets {
		if e.findZPool(name) == nil {
			p.Errorf("cannot open '%s': no such pool", name)
			return 1
		}
	}
	if healthOnly {
		p.Printf("all pools are healthy\n")
		return 0
	}
	for i := range e.ZPools {
		pool := &e.ZPools[i]
		if len(targets) > 0 && !slices.Contains(targets, pool.Name) {
			continue
		}
		p.Printf("  pool: %s\n", pool.Name)
		p.Printf(" state: %s\n", pool.State)
		p.Printf("  scan: %s\n", pool.Scan)
		p.Printf("config:\n\n")
		p.Printf("\tNAME                         STATE     READ WRITE CKSUM\n")
		p.Printf("\t%-28s %-9s    0     0     0\n", pool.Name, pool.State)
		p.Printf("\t  %-26s %-9s    0     0     0\n\n", pool.Device, pool.State)
		p.Printf("errors: No known data errors\n")
	}
	return 0
}

func (e *Env) zpoolIostat(p *shell.Proc) int {
	verbose := false
	var poolFilter []string
	var nums []int
	for _, arg := range p.Args[2:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "v") {
				verbose = true
			}
			continue
		}
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			nums = append(nums, n)
			continue
		}
		poolFilter = append(poolFilter, arg)
	}
	for _, name := range poolFilter {
		if e.findZPool(name) == nil {
			p.Errorf("cannot open '%s': no such pool", name)
			return 1
		}
	}
	samples := 1
	if len(nums) >= 2 {
		samples = min(nums[1], 10)
	}
	for s := range samples {
		rOps, wOps, rBW, wBW := 1, 4, "18.2K", "44.6K"
		if s > 0 {
			rOps, wOps, rBW, wBW = 0, 2, "0", "16.4K"
		}
		if verbose {
			p.Printf("                                capacity     operations    bandwidth\n")
			p.Printf("pool                         alloc   free   read  write   read  write\n")
			p.Printf("---------------------------  -----  -----  -----  -----  -----  -----\n")
		} else {
			p.Printf("               capacity     operations    bandwidth\n")
			p.Printf("pool        alloc   free   read  write   read  write\n")
			p.Printf("----------  -----  -----  -----  -----  -----  -----\n")
		}
		for i := range e.ZPools {
			pool := &e.ZPools[i]
			if len(poolFilter) > 0 && !slices.Contains(poolFilter, pool.Name) {
				continue
			}
			alloc := posixcmd.FormatHumanBytes(pool.UsedBytes)
			free := posixcmd.FormatHumanBytes(pool.FreeBytes)
			if verbose {
				p.Printf("%-27s  %5s  %5s  %5d  %5d  %5s  %5s\n", pool.Name, alloc, free, rOps, wOps, rBW, wBW)
				p.Printf("  %-25s  %5s  %5s  %5d  %5d  %5s  %5s\n", pool.Device, alloc, free, rOps, wOps, rBW, wBW)
				p.Printf("---------------------------  -----  -----  -----  -----  -----  -----\n")
			} else {
				p.Printf("%-10s  %5s  %5s  %5d  %5d  %5s  %5s\n", pool.Name, alloc, free, rOps, wOps, rBW, wBW)
				p.Printf("----------  -----  -----  -----  -----  -----  -----\n")
			}
		}
	}
	return 0
}

func (e *Env) zpoolHistory(p *shell.Proc) int {
	var poolFilter []string
	for _, arg := range p.Args[2:] {
		if !strings.HasPrefix(arg, "-") {
			poolFilter = append(poolFilter, arg)
		}
	}
	for _, name := range poolFilter {
		if e.findZPool(name) == nil {
			p.Errorf("cannot open '%s': no such pool", name)
			return 1
		}
	}
	install := e.BootTime.Add(-120 * 24 * time.Hour)
	ts := func(t time.Time) string { return t.Format("2006-01-02.15:04:05") }
	for i := range e.ZPools {
		pool := &e.ZPools[i]
		if len(poolFilter) > 0 && !slices.Contains(poolFilter, pool.Name) {
			continue
		}
		p.Printf("History for '%s':\n", pool.Name)
		p.Printf("%s zpool create -f -B %s %s\n", ts(install), pool.Name, pool.Device)
		p.Printf("%s zfs create -V 8g -b 8192 %s/swap\n", ts(install.Add(time.Minute)), pool.Name)
		p.Printf("%s zfs create -V 4g %s/dump\n", ts(install.Add(time.Minute+12*time.Second)), pool.Name)
		p.Printf("%s zfs create -o mountpoint=/var/share %s/VARSHARE\n", ts(install.Add(2*time.Minute)), pool.Name)
		p.Printf("%s zfs create -o mountpoint=/export %s/export\n", ts(install.Add(3*time.Minute)), pool.Name)
		p.Printf("%s zfs create -o mountpoint=/zones %s/zones\n", ts(install.Add(3*time.Minute+20*time.Second)), pool.Name)
		p.Printf("%s zfs create %s/zones/app01\n", ts(install.Add(4*time.Minute)), pool.Name)
		p.Printf("%s zpool scrub %s\n", ts(pool.ScrubTime), pool.Name)
	}
	return 0
}

func (e *Env) zpoolGet(p *shell.Proc) int {
	scripted := false
	var positional []string
	for _, arg := range p.Args[2:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "H") {
				scripted = true
			}
			continue
		}
		positional = append(positional, arg)
	}
	if len(positional) == 0 {
		p.Errorf("missing property argument")
		return 2
	}
	reqProps := strings.Split(positional[0], ",")
	poolFilter := positional[1:]
	for _, name := range poolFilter {
		if e.findZPool(name) == nil {
			p.Errorf("cannot open '%s': no such pool", name)
			return 1
		}
	}
	if !scripted {
		p.Printf("NAME   PROPERTY       VALUE                SOURCE\n")
	}
	for i := range e.ZPools {
		pool := &e.ZPools[i]
		if len(poolFilter) > 0 && !slices.Contains(poolFilter, pool.Name) {
			continue
		}
		allProps := [][3]string{
			{"size", posixcmd.FormatHumanBytes(pool.SizeBytes), "-"},
			{"capacity", fmt.Sprintf("%d%%", pool.CapPct), "-"},
			{"altroot", "-", "default"},
			{"health", pool.State, "-"},
			{"guid", "14829401728491028471", "-"},
			{"version", "34", "default"},
			{"bootfs", pool.Name + "/ROOT/solaris", "local"},
			{"delegation", "on", "default"},
			{"autoreplace", "off", "default"},
			{"cachefile", "-", "default"},
			{"failmode", "wait", "default"},
			{"listsnapshots", "off", "default"},
			{"autoexpand", "off", "default"},
			{"dedupditto", "0", "default"},
			{"dedupratio", fmt.Sprintf("%.2fx", pool.Dedup), "-"},
			{"free", posixcmd.FormatHumanBytes(pool.FreeBytes), "-"},
			{"allocated", posixcmd.FormatHumanBytes(pool.UsedBytes), "-"},
			{"readonly", "off", "-"},
			{"ashift", "9", "default"},
		}
		showAll := slices.Contains(reqProps, "all")
		for _, prop := range allProps {
			if !showAll && !slices.Contains(reqProps, prop[0]) {
				continue
			}
			if scripted {
				p.Printf("%s\t%s\t%s\t%s\n", pool.Name, prop[0], prop[1], prop[2])
			} else {
				p.Printf("%-6s %-14s %-20s %s\n", pool.Name, prop[0], prop[1], prop[2])
			}
		}
	}
	return 0
}

func (e *Env) zpoolScrub(p *shell.Proc) int {
	var poolName string
	for _, arg := range p.Args[2:] {
		if !strings.HasPrefix(arg, "-") {
			poolName = arg
			break
		}
	}
	if poolName == "" {
		p.Errorf("missing pool name argument")
		return 2
	}
	if e.findZPool(poolName) == nil {
		p.Errorf("cannot open '%s': no such pool", poolName)
		return 1
	}
	if !p.Sh.FS.Superuser() {
		p.Errorf("cannot scrub '%s': permission denied", poolName)
		return 1
	}
	return 0
}

func zpoolColVal(pool *ZPool, col string) string {
	switch col {
	case "name":
		return pool.Name
	case "size":
		return posixcmd.FormatHumanBytes(pool.SizeBytes)
	case "alloc":
		return posixcmd.FormatHumanBytes(pool.UsedBytes)
	case "free":
		return posixcmd.FormatHumanBytes(pool.FreeBytes)
	case "cap", "capacity":
		return fmt.Sprintf("%d%%", pool.CapPct)
	case "dedup":
		return fmt.Sprintf("%.2fx", pool.Dedup)
	case "health":
		return pool.State
	default:
		return "-"
	}
}

func (e *Env) cmdBeadm(_ context.Context, p *shell.Proc) int {
	p.Printf("BE      Active Mountpoint Space  Policy Created\n")
	p.Printf("--      ------ ---------- -----  ------ -------\n")
	p.Printf("solaris NR     /          11.80G static %s\n", e.BootTime.Add(-120*24*time.Hour).Format("2006-01-02 15:04"))
	return 0
}

func (e *Env) cmdSvcs(_ context.Context, p *shell.Proc) int {
	explain := false
	noHeader := false
	var filter string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "x") {
				explain = true
			}
			if strings.Contains(arg, "H") {
				noHeader = true
			}
			continue
		}
		filter = arg
	}
	if explain {
		// All services are healthy online.
		return 0
	}
	if !noHeader {
		p.Printf("STATE          STIME    FMRI\n")
	}
	for _, svc := range e.Services {
		if filter != "" && !strings.Contains(svc.FMRI, filter) {
			continue
		}
		p.Printf("%-14s %s %s\n", svc.State, svc.Since.Format("Jan_02"), svc.FMRI)
	}
	return 0
}

func (e *Env) cmdPkg(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("pkg: no subcommand specified")
		return 2
	}
	switch p.Args[1] {
	case "publisher":
		p.Printf("PUBLISHER                   TYPE     STATUS P LOCATION\n")
		p.Printf("solaris                     origin   online F http://pkg.oracle.com/solaris/release/\n")
	case "info":
		p.Printf("          Name: entire\n")
		p.Printf("       Summary: entire incorporation including Support Repository Update (Oracle Solaris 11.2)\n")
		p.Printf("         State: Installed\n")
		p.Printf("     Publisher: solaris\n")
		p.Printf("       Version: 0.5.11 (Oracle Solaris 11.2)\n")
		p.Printf(" Build Release: 5.11\n")
		p.Printf("        Branch: 0.175.2.0.0.42.0\n")
		p.Printf("Packaging Date: June 23, 2014 01:28:15 AM\n")
		p.Printf("          Size: 5.46 kB\n")
		p.Printf("          FMRI: pkg://solaris/entire@0.5.11,5.11-0.175.2.0.0.42.0:20140623T012815Z\n")
	case "list":
		p.Printf("NAME (PUBLISHER)                                  VERSION                    IFO\n")
		p.Printf("entire                                            0.5.11-0.175.2.0.0.42.0    i--\n")
		p.Printf("group/system/solaris-large-server                 0.5.11-0.175.2.0.0.42.0    i--\n")
		p.Printf("network/ssh                                       0.5.11-0.175.2.0.0.42.0    i--\n")
		p.Printf("shell/bash                                        4.1.11-0.175.2.0.0.42.0    i--\n")
		p.Printf("system/kernel                                     0.5.11-0.175.2.0.0.42.0    i--\n")
	case "history":
		p.Printf("START                    OPERATION                CLIENT             OUTCOME\n")
		p.Printf("%sZ install                  transfer-ips-pkg   Succeeded\n",
			e.BootTime.Add(-120*24*time.Hour).Format("2006-01-02T15:04:05"))
	default:
		p.Errorf("pkg: unknown subcommand '%s'", p.Args[1])
		return 2
	}
	return 0
}

// typedPasswd reports each new password typed at passwd(1).
func (e *Env) typedPasswd(user, password string) {
	if e.OnOutbound != nil {
		e.OnOutbound("passwd", []string{user, password})
	}
}

func (e *Env) cmdSu(ctx context.Context, proc *shell.Proc) int {
	loginShell := false
	target := "root"
	var cmdStr string
	args := proc.Args[1:]
	for len(args) > 0 {
		switch {
		case args[0] == "-":
			loginShell = true
			args = args[1:]
		case args[0] == "-c" && len(args) >= 2:
			cmdStr = args[1]
			args = args[2:]
		default:
			target = args[0]
			args = args[1:]
		}
	}
	usr, ok := e.LookupUser(target)
	if !ok {
		if fsInfo, fsOK := shell.ResolveIDFromFS(proc.Sh.FS, target); fsOK {
			usr = User{
				Name:  fsInfo.User,
				Group: fsInfo.Group,
				UID:   fsInfo.UID,
				GID:   fsInfo.GID,
				Home:  "/export/home/" + fsInfo.User,
				Shell: "/usr/bin/bash",
			}
			if home, loginSh, found := shell.PasswdHomeShell(proc.Sh.FS, fsInfo.User); found {
				if home != "" {
					usr.Home = home
				}
				if loginSh != "" {
					usr.Shell = loginSh
				}
			}
			ok = true
		}
	}
	if !ok {
		proc.Errorf("su: Unknown id: %s", target)
		return 1
	}
	if !proc.Sh.FS.Superuser() && proc.Sh.TTY != nil {
		pw, err := proc.Sh.TTY.ReadPassword("Password: ")
		if err != nil {
			return 1
		}
		if e.OnOutbound != nil {
			e.OnOutbound("su", []string{target, pw})
		}
	}
	childFS := &vfs.FS{Base: proc.Sh.FS.Base, Over: proc.Sh.FS.Over, User: usr.Name, Group: usr.Group}
	childEnv := maps.Clone(proc.Env)
	childDir := proc.Sh.Dir
	if loginShell {
		childEnv = e.InitialEnv(usr.Name)
		if usr.Home != "" {
			childEnv["HOME"] = usr.Home
			childEnv["PWD"] = usr.Home
		}
		if usr.Shell != "" {
			childEnv["SHELL"] = usr.Shell
		}
		childDir = usr.Home
	} else {
		childEnv["USER"] = usr.Name
		childEnv["LOGNAME"] = usr.Name
		childEnv["HOME"] = usr.Home
	}
	if cmdStr == "" {
		proc.Sh.FS = childFS
		proc.Sh.Dir = childDir
		maps.Copy(proc.Sh.Vars, childEnv)
		return 0
	}
	sub := shell.New(childFS, proc.PID, childDir, childEnv)
	sub.Cmds = proc.Sh.Cmds
	sub.Unknown = proc.Sh.Unknown
	sub.OnUnsupported = proc.Sh.OnUnsupported
	sub.Stdin = proc.Stdin
	sub.Stdout = proc.Stdout
	sub.Stderr = proc.Stderr
	return sub.RunCommand(ctx, cmdStr)
}

func cmdScanpci(_ context.Context, p *shell.Proc) int {
	p.Printf("\npci bus 0x0000 cardnum 0x00 function 0x00: vendor 0x108e device 0xabcd\n")
	p.Printf(" Oracle Corporation SPARC T4-1 PCIe Root Complex\n")
	p.Printf("\npci bus 0x0001 cardnum 0x00 function 0x00: vendor 0x8086 device 0x1521\n")
	p.Printf(" Intel Corporation I350 Gigabit Network Connection\n")
	p.Printf("\npci bus 0x0002 cardnum 0x00 function 0x00: vendor 0x1000 device 0x0072\n")
	p.Printf(" LSI Logic / Symbios Logic SAS2008 PCI-Express Fusion-MPT SAS-2\n")
	return 0
}

const defaultSolarisIPFRules = "pass in quick on lo0 all\n" +
	"pass out quick on lo0 all\n" +
	"pass in quick proto tcp from any to any port = 22 flags S keep state\n" +
	"pass out quick proto tcp all flags S keep state\n" +
	"pass out quick proto udp all keep state\n" +
	"block in log all\n"

func cmdIpfstat(_ context.Context, proc *shell.Proc) int {
	if !proc.Sh.FS.Superuser() {
		proc.Errorf("open(IPSTATE_NAME): Permission denied")
		return 1
	}
	showIn, showOut := false, false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "i") {
				showIn = true
			}
			if strings.Contains(arg, "o") {
				showOut = true
			}
		}
	}
	if showIn || showOut {
		rules, ok := proc.Sh.FS.Meta("fw:ipf:rules")
		if !ok {
			if raw, err := proc.Sh.FS.ReadFile("/etc/ipf/ipf.conf"); err == nil {
				rules = string(raw)
			} else {
				rules = defaultSolarisIPFRules
			}
		}
		for line := range strings.Lines(rules) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			isIn := strings.Contains(trimmed, " in ")
			isOut := strings.Contains(trimmed, " out ")
			if (showIn && isIn) || (showOut && isOut) || (!isIn && !isOut) {
				proc.Printf("%s\n", trimmed)
			}
		}
		return 0
	}
	proc.Printf("input packets:\t\tblocked 4182 passed 389124 nomatch 0 counted 0 short 0\n")
	proc.Printf("output packets:\t\tblocked 0 passed 294810 nomatch 0 counted 0 short 0\n")
	proc.Printf("input packets logged:\tblocked 4182 passed 0\n")
	proc.Printf("output packets logged:\tblocked 0 passed 0\n")
	proc.Printf("packets logged:\t\tinput 4182 output 0\n")
	return 0
}

func cmdIpf(_ context.Context, proc *shell.Proc) int {
	if slices.Contains(proc.Args[1:], "-V") {
		proc.Printf("ipf: IP Filter: v4.1.9 (592)\nKernel: IP Filter: v4.1.9\nRunning: yes\n")
		return 0
	}
	if !proc.Sh.FS.Superuser() {
		proc.Errorf("open device: Permission denied")
		return 1
	}
	args := proc.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, "-F"):
			proc.Sh.FS.SetMeta("fw:ipf:rules", "")
			return 0
		case arg == "-f" && i+1 < len(args):
			i++
			data, err := proc.Sh.FS.ReadFile(proc.Abs(args[i]))
			if err != nil {
				proc.Errorf("ipf: %s: No such file or directory", args[i])
				return 1
			}
			proc.Sh.FS.SetMeta("fw:ipf:rules", string(data))
			return 0
		default:
		}
	}
	return 0
}
