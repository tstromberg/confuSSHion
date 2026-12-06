package unixcmd

import (
	"context"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// PCIDevice is one device lspci(8) lists.
type PCIDevice struct {
	Slot    string // "01:00.0"
	Class   string // "Ethernet controller"
	ClassID string // "0200"
	Desc    string // "Intel Corporation I350 Gigabit Network Connection (rev 01)"
	ID      string // vendor:device, "8086:1521"
	Driver  string // kernel driver and module, "igb"; may be empty
}

// Lspci returns pciutils lspci(8) over devs.
func Lspci(devs []PCIDevice) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		var n, nn, k, v bool
		for _, arg := range p.Args[1:] {
			if !strings.HasPrefix(arg, "-") {
				continue
			}
			switch c := strings.Count(arg, "n"); {
			case c >= 2:
				nn = true
			case c == 1:
				n = true
			default:
			}
			k = k || strings.Contains(arg, "k")
			v = v || strings.Contains(arg, "v")
		}
		for _, d := range devs {
			desc, rev, _ := strings.Cut(d.Desc, " (rev ")
			if rev != "" {
				rev = " (rev " + rev
			}
			switch {
			case nn:
				p.Printf("%s %s [%s]: %s [%s]%s\n", d.Slot, d.Class, d.ClassID, desc, d.ID, rev)
			case n:
				p.Printf("%s %s: %s%s\n", d.Slot, d.ClassID, d.ID, rev)
			default:
				p.Printf("%s %s: %s\n", d.Slot, d.Class, d.Desc)
			}
			if (k || v) && d.Driver != "" {
				p.Printf("\tKernel driver in use: %s\n\tKernel modules: %s\n", d.Driver, d.Driver)
			}
			if v {
				p.Printf("\n")
			}
		}
		return 0
	}
}

// DMI is the SMBIOS system information dmidecode(8) reports.
type DMI struct {
	Version      string // dmidecode's own version, "3.6"
	Manufacturer string
	Product      string
	Extra        []string // further "Key: value" System Information lines
}

// Dmidecode returns dmidecode(8) over dmi.
func Dmidecode(dmi DMI) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if p.Sh.FS.User != "root" {
			if strings.HasPrefix(dmi.Version, "2.") {
				p.Errorf("/dev/mem: Permission denied") // before the sysfs SMBIOS tables
			} else {
				p.Errorf("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied")
			}
			return 1
		}
		p.Printf("# dmidecode %s\nSystem Information\n\tManufacturer: %s\n\tProduct Name: %s\n",
			dmi.Version, dmi.Manufacturer, dmi.Product)
		for _, l := range dmi.Extra {
			p.Printf("\t%s\n", l)
		}
		return 0
	}
}

// Dmesg returns dmesg(1) printing lines. Like the kernel, it refuses
// non-root users unless /proc/sys/kernel/dmesg_restrict reads 0, so a
// persona's sysctl and dmesg always agree; a host without the file is
// treated as restricted, as modern distributions configure it.
func Dmesg(lines []string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		restricted := true
		if b, err := p.Sh.FS.ReadFile("/proc/sys/kernel/dmesg_restrict"); err == nil {
			restricted = strings.TrimSpace(string(b)) != "0"
		}
		if restricted && p.Sh.FS.User != "root" {
			p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
			return 1
		}
		for _, l := range lines {
			p.Printf("%s\n", l)
		}
		return 0
	}
}
