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
		var slotFilter, idFilter string
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case arg == "-s" && i+1 < len(p.Args):
				i++
				slotFilter = strings.ToLower(strings.TrimPrefix(p.Args[i], "0000:"))
				continue
			case strings.HasPrefix(arg, "-s") && len(arg) > 2:
				slotFilter = strings.ToLower(strings.TrimPrefix(arg[2:], "0000:"))
				continue
			case arg == "-d" && i+1 < len(p.Args):
				i++
				idFilter = strings.ToLower(p.Args[i])
				continue
			case strings.HasPrefix(arg, "-d") && len(arg) > 2:
				idFilter = strings.ToLower(arg[2:])
				continue
			case !strings.HasPrefix(arg, "-"):
				continue
			default:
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
			if slotFilter != "" && !strings.HasPrefix(strings.ToLower(d.Slot), slotFilter) {
				continue
			}
			if idFilter != "" && !pciIDMatch(d.ID, idFilter) {
				continue
			}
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

func pciIDMatch(devID, filter string) bool {
	devV, devD, _ := strings.Cut(strings.ToLower(devID), ":")
	filV, filD, _ := strings.Cut(strings.ToLower(filter), ":")
	if filV != "" && filV != "*" && devV != filV {
		return false
	}
	if filD != "" && filD != "*" && devD != filD {
		return false
	}
	return true
}

// DMI is the SMBIOS system information dmidecode(8) reports.
type DMI struct {
	Version          string   // dmidecode's own version, "3.7"
	SMBIOSVersion    string   // e.g. "3.7.0"; omitted if empty
	Manufacturer     string
	Product          string
	Extra            []string // further "Key: value" System Information lines
	BIOSVendor       string
	BIOSVersion      string
	BIOSDate         string
	BaseboardVendor  string
	BaseboardProduct string
	BaseboardExtra   []string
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
		var types []string
		var strKey string
		addTypes := func(raw string) {
			for tok := range strings.SplitSeq(strings.ToLower(raw), ",") {
				if tok = strings.TrimSpace(tok); tok != "" {
					types = append(types, tok)
				}
			}
		}
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case (arg == "-t" || arg == "--type") && i+1 < len(p.Args):
				i++
				addTypes(p.Args[i])
			case strings.HasPrefix(arg, "--type="):
				addTypes(strings.TrimPrefix(arg, "--type="))
			case (arg == "-s" || arg == "--string") && i+1 < len(p.Args):
				i++
				strKey = strings.ToLower(p.Args[i])
			case strings.HasPrefix(arg, "--string="):
				strKey = strings.ToLower(strings.TrimPrefix(arg, "--string="))
			default:
			}
		}
		if strKey != "" {
			extraVal := func(prefix string) string {
				for _, l := range dmi.Extra {
					if v, ok := strings.CutPrefix(l, prefix); ok {
						return strings.TrimSpace(v)
					}
				}
				return ""
			}
			switch strKey {
			case "system-manufacturer":
				p.Printf("%s\n", dmi.Manufacturer)
			case "system-product-name":
				p.Printf("%s\n", dmi.Product)
			case "system-version":
				p.Printf("%s\n", extraVal("Version:"))
			case "system-serial-number":
				p.Printf("%s\n", extraVal("Serial Number:"))
			case "system-uuid":
				p.Printf("%s\n", extraVal("UUID:"))
			case "bios-vendor":
				p.Printf("%s\n", dmi.BIOSVendor)
			case "bios-version":
				p.Printf("%s\n", dmi.BIOSVersion)
			case "bios-release-date":
				p.Printf("%s\n", dmi.BIOSDate)
			case "baseboard-manufacturer":
				if dmi.BaseboardVendor != "" {
					p.Printf("%s\n", dmi.BaseboardVendor)
				} else {
					p.Printf("%s\n", dmi.Manufacturer)
				}
			case "baseboard-product-name":
				if dmi.BaseboardProduct != "" {
					p.Printf("%s\n", dmi.BaseboardProduct)
				} else {
					p.Printf("%s\n", dmi.Product)
				}
			default:
				p.Errorf("Invalid string keyword: %s", strKey)
				return 1
			}
			return 0
		}
		p.Printf("# dmidecode %s\n", dmi.Version)
		if dmi.SMBIOSVersion != "" {
			p.Printf("Getting SMBIOS data from sysfs.\nSMBIOS %s present.\n\n", dmi.SMBIOSVersion)
		}
		wantBIOS, wantSystem, wantBaseboard := false, false, false
		if len(types) == 0 {
			wantSystem = true
		} else {
			for _, t := range types {
				switch t {
				case "bios", "0":
					wantBIOS = true
				case "system", "1":
					wantSystem = true
				case "baseboard", "2":
					wantBaseboard = true
				default:
				}
			}
			if !wantBIOS && !wantSystem && !wantBaseboard {
				wantSystem = true
			}
		}
		printed := 0
		if wantBIOS && (dmi.BIOSVendor != "" || dmi.BIOSVersion != "") {
			title := "BIOS Information"
			if dmi.Version >= "3.7" {
				title = "Platform Firmware Information"
			}
			p.Printf("Handle 0x0000, DMI type 0, 26 bytes\n%s\n", title)
			if dmi.BIOSVendor != "" {
				p.Printf("\tVendor: %s\n", dmi.BIOSVendor)
			}
			if dmi.BIOSVersion != "" {
				p.Printf("\tVersion: %s\n", dmi.BIOSVersion)
			}
			if dmi.BIOSDate != "" {
				p.Printf("\tRelease Date: %s\n", dmi.BIOSDate)
			}
			printed++
		}
		if wantSystem {
			if printed > 0 {
				p.Printf("\n")
			}
			if dmi.SMBIOSVersion != "" {
				p.Printf("Handle 0x0001, DMI type 1, 27 bytes\n")
			}
			p.Printf("System Information\n\tManufacturer: %s\n\tProduct Name: %s\n",
				dmi.Manufacturer, dmi.Product)
			for _, l := range dmi.Extra {
				p.Printf("\t%s\n", l)
			}
			printed++
		}
		if wantBaseboard {
			if printed > 0 {
				p.Printf("\n")
			}
			vendor, product := dmi.BaseboardVendor, dmi.BaseboardProduct
			if vendor == "" {
				vendor = dmi.Manufacturer
			}
			if product == "" {
				product = dmi.Product
			}
			p.Printf("Handle 0x0002, DMI type 2, 15 bytes\nBase Board Information\n\tManufacturer: %s\n\tProduct Name: %s\n", vendor, product)
			for _, l := range dmi.BaseboardExtra {
				p.Printf("\t%s\n", l)
			}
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
