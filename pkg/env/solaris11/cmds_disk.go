package solaris11

import (
	"context"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cmdFormat implements Solaris 11.2 SPARC /usr/sbin/format(1M).
// Non-root users are rejected; root sees the SAS disk selection menu and exits
// cleanly without blocking on EOF or non-interactive stdin.
func cmdFormat(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("format: permission denied")
		return 1
	}
	p.Printf("Searching for disks...done\n\n\n")
	p.Printf("AVAILABLE DISK SELECTIONS:\n")
	p.Printf("       0. %s <HITACHI-H109030SESUN300G-A35A cyl 46873 alt 2 hd 20 sec 625>\n", diskLinkBase)
	p.Printf("          %s/%s\n", strings.TrimPrefix(diskDeviceDir, "/devices"), diskDeviceBase)
	p.Printf("Specify disk (enter its number): \n")
	return 0
}

// cmdIostat implements Solaris 11.2 /usr/bin/iostat(1M) supporting -En, -en,
// -xnz, -x, -n, -e, -E, and default summary output.
func cmdIostat(_ context.Context, p *shell.Proc) int {
	var errFull, errShort, extended, devName bool
	var nums []int
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'E':
					errFull = true
				case 'e':
					errShort = true
				case 'x':
					extended = true
				case 'n':
					devName = true
				case 'z', 'c', 'd', 'M', 'r', 't', 'T', 'I', 'p', 'P', 'm':
				default:
					p.Errorf("iostat: illegal option -- %c", arg[i])
					return 1
				}
			}
			continue
		}
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			nums = append(nums, n)
		}
	}

	disk := "sd0"
	if devName {
		disk = diskLinkBase
	}
	if errFull {
		p.Printf("%s Soft Errors: 0 Hard Errors: 0 Transport Errors: 0 \n", disk)
		p.Printf("Vendor: HITACHI  Product: H109030SESUN300G Revision: A35A Serial No: 1328B1E4A2 \n")
		p.Printf("Size: 300.00GB <300000000000 bytes>\n")
		p.Printf("Media Error: 0 Device Not Ready: 0 No Device: 0 Recoverable: 0 \n")
		p.Printf("Illegal Request: 0 Predictive Failure Analysis: 0 \n")
		return 0
	}
	if errShort {
		p.Printf("  ---- errors ---\n")
		p.Printf("  s/w h/w trn tot device\n")
		p.Printf("    0   0   0   0 %s\n", disk)
		return 0
	}

	samples := 1
	if len(nums) >= 2 {
		samples = min(nums[1], 10)
	}
	if extended {
		for s := range samples {
			p.Printf("                    extended device statistics              \n")
			p.Printf("    r/s    w/s   kr/s   kw/s wait actv wsvc_t asvc_t  %%w  %%b device\n")
			if s == 0 {
				p.Printf("    0.8    3.6   18.2   44.6  0.0  0.0    0.0    1.2   0   1 %s\n", disk)
			} else {
				p.Printf("    0.0    2.0    0.0   16.4  0.0  0.0    0.0    0.8   0   0 %s\n", disk)
			}
		}
		return 0
	}

	p.Printf("   tty        sd0           cpu\n")
	p.Printf(" tin tout kps tps serv  us sy wt id\n")
	for s := range samples {
		if s == 0 {
			p.Printf("   0    4  63   4    1   0  1  0 99\n")
		} else {
			p.Printf("   0    2  16   2    1   0  1  0 99\n")
		}
	}
	return 0
}

// cmdPrtvtoc implements Solaris 11.2 SPARC /usr/sbin/prtvtoc(1M) for the
// HITACHI-H109030SESUN300G SAS boot disk.
func cmdPrtvtoc(_ context.Context, p *shell.Proc) int {
	noHeader := false
	shortMode := false
	var target string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if strings.Contains(arg, "h") {
				noHeader = true
			}
			if strings.Contains(arg, "s") {
				shortMode = true
			}
			continue
		}
		target = arg
	}
	if target == "" {
		p.Errorf("Usage: prtvtoc [ -fhs ] rawdisk")
		return 1
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("prtvtoc: %s: Permission denied", target)
		return 1
	}
	abs := p.Abs(target)
	if _, err := p.Sh.FS.Stat(abs); err != nil {
		p.Errorf("prtvtoc: %s: %s", target, vfsErrMsg(err))
		return 1
	}
	if !strings.Contains(abs, diskLinkBase) {
		p.Errorf("prtvtoc: %s: No such device or address", target)
		return 1
	}
	if !noHeader && !shortMode {
		p.Printf("* %s partition map\n", target)
		p.Printf("*\n")
		p.Printf("* Dimensions:\n")
		p.Printf("*     512 bytes/sector\n")
		p.Printf("*     625 sectors/track\n")
		p.Printf("*      20 tracks/cylinder\n")
		p.Printf("*   12500 sectors/cylinder\n")
		p.Printf("*   46875 cylinders\n")
		p.Printf("*   46873 accessible cylinders\n")
		p.Printf("*\n")
		p.Printf("* Flags:\n")
		p.Printf("*   1: unmountable\n")
		p.Printf("*  10: read-only\n")
		p.Printf("*\n")
		p.Printf("* Unallocated space:\n")
		p.Printf("*       First     Sector    Last\n")
		p.Printf("*       Sector     Count    Sector\n")
		p.Printf("*           0     12500     12499\n")
		p.Printf("*\n")
	}
	if !noHeader {
		p.Printf("*                          First     Sector    Last\n")
		p.Printf("* Partition  Tag  Flags    Sector     Count    Sector  Mount Directory\n")
	}
	p.Printf("       0      2    00      12500 585900000 585912499\n")
	p.Printf("       2      5    01          0 585912500 585912499\n")
	return 0
}

// cmdCfgadm implements Solaris 11.2 /usr/sbin/cfgadm(1M) listing SAS and USB
// attachment points consistent with /devices and /dev/dsk.
func cmdCfgadm(_ context.Context, p *shell.Proc) int {
	showAll := false
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "a") {
			showAll = true
		}
	}
	p.Printf("Ap_Id                          Type         Receptacle   Occupant     Condition\n")
	p.Printf("c0                             scsi-sas     connected    configured   unknown\n")
	if showAll {
		p.Printf("c0::w5000cca0163b2d14,0        disk-path    connected    configured   unknown\n")
	}
	p.Printf("usb0/1                         unknown      empty        unconfigured ok\n")
	p.Printf("usb0/2                         unknown      empty        unconfigured ok\n")
	return 0
}

// cmdDumpadm implements Solaris 11.2 /usr/sbin/dumpadm(1M) showing the
// dedicated rpool/dump ZFS volume configuration.
func cmdDumpadm(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && p.Sh.FS.User != "root" {
			p.Errorf("dumpadm: failed to open /dev/dump: Permission denied")
			return 1
		}
	}
	p.Printf("      Dump content: kernel pages\n")
	p.Printf("       Dump device: /dev/zvol/dsk/rpool/dump (dedicated)\n")
	p.Printf("Savecore directory: /var/crash\n")
	p.Printf("  Savecore enabled: yes\n")
	p.Printf("   Save compressed: on\n")
	return 0
}
