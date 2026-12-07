package unixcmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Memory is a Linux host's /proc/meminfo, in KiB.
type Memory struct {
	TotalKB, FreeKB, SharedKB, BuffersKB, CachedKB, SReclaimableKB, AvailableKB int
	SwapTotalKB, SwapFreeKB                                                     int
}

const procps3FreeUsage = `usage: free [-b|-k|-m|-g] [-l] [-o] [-t] [-s delay] [-c count] [-V]
  -b,-k,-m,-g show output in bytes, KB, MB, or GB
  -l show detailed low and high memory statistics
  -o use old format (no -/+buffers/cache line)
  -t display total for RAM + swap
  -s update every [delay] seconds
  -c update [count] times
  -V display version information and exit`

// Free returns procps free(1) for h's lineage over mem.
func Free(h *Host, mem Memory) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if h.Style == LinuxLegacy {
			// procps 3.2.x free uses plain getopt("bkmglotc:s:V"): no -h, no long options.
			for _, arg := range p.Args[1:] {
				if len(arg) < 2 || arg[0] != '-' {
					continue
				}
				if i := strings.IndexFunc(arg[1:], func(c rune) bool { return !strings.ContainsRune("bkmglotcsV", c) }); i >= 0 {
					p.Errorf("free: invalid option -- '%c'\n%s", arg[1+i], procps3FreeUsage)
					return 1
				}
			}
		}
		mul, div, human := 1, 1, false
		for _, arg := range p.Args[1:] {
			switch arg {
			case "-b", "--bytes":
				mul, div = 1024, 1
			case "-k", "--kibi", "--kilo":
				mul, div = 1, 1
			case "-m", "--mebi", "--mega":
				mul, div = 1, 1024
			case "-g", "--gibi", "--giga":
				mul, div = 1, 1024*1024
			case "-h", "--human":
				human = h.Style == Linux
			case "-V", "--version":
				if h.Style == LinuxLegacy {
					p.Printf("procps version %s\n", h.Procps)
				} else {
					p.Printf("free from procps-ng %s\n", h.Procps)
				}
				return 0
			default:
			}
		}
		scale := func(kb int) string {
			if human {
				return humanKB(kb)
			}
			return strconv.Itoa(kb * mul / div)
		}
		swapUsed := mem.SwapTotalKB - mem.SwapFreeKB
		if h.Style == LinuxLegacy {
			used := mem.TotalKB - mem.FreeKB
			p.Printf("             total       used       free     shared    buffers     cached\n")
			p.Printf("Mem:    %10s %10s %10s %10s %10s %10s\n", scale(mem.TotalKB), scale(used), scale(mem.FreeKB),
				scale(mem.SharedKB), scale(mem.BuffersKB), scale(mem.CachedKB))
			cache := mem.BuffersKB + mem.CachedKB
			p.Printf("-/+ buffers/cache: %10s %10s\n", scale(used-cache), scale(mem.FreeKB+cache))
			p.Printf("Swap:   %10s %10s %10s\n", scale(mem.SwapTotalKB), scale(swapUsed), scale(mem.SwapFreeKB))
			return 0
		}
		cache := mem.BuffersKB + mem.CachedKB + mem.SReclaimableKB
		used := max(mem.TotalKB-mem.FreeKB-cache, 0)
		if !strings.HasPrefix(h.Procps, "3.") && mem.AvailableKB > 0 {
			// procps-ng 4 computes used as total - available so large shmem does
			// not double-subtract from used.
			used = max(mem.TotalKB-mem.AvailableKB, 0)
		}
		p.Printf("               total        used        free      shared  buff/cache   available\n")
		p.Printf("Mem:    %12s%12s%12s%12s%12s%12s\n", scale(mem.TotalKB), scale(used),
			scale(mem.FreeKB), scale(mem.SharedKB), scale(cache), scale(mem.AvailableKB))
		p.Printf("Swap:   %12s%12s%12s\n", scale(mem.SwapTotalKB), scale(swapUsed), scale(mem.SwapFreeKB))
		return 0
	}
}

// humanKB formats kb as procps-ng free -h (scale_size) does: the first
// unit in which "%.1f" or else a truncated integer fits in five characters,
// as in "4.2Gi", "62Gi", or "0B".
func humanKB(kb int) string {
	if kb == 0 {
		return "0B"
	}
	v := float64(kb)
	for _, u := range []string{"Ki", "Mi", "Gi", "Ti"} {
		if s := fmt.Sprintf("%.1f%s", v, u); len(s) <= 5 {
			return s
		}
		if s := fmt.Sprintf("%d%s", int(v), u); len(s) <= 5 || u == "Ti" {
			return s
		}
		v /= 1024
	}
	return ""
}

// Vmstat returns procps vmstat(1) for h's lineage over mem.
func Vmstat(h *Host, mem Memory) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		swpd := mem.SwapTotalKB - mem.SwapFreeKB
		mid := fmt.Sprintf("%6d %6d %6d %6d    0    0     1     2   44  118  0  0 99  0  0",
			swpd, mem.FreeKB, mem.BuffersKB, mem.CachedKB)
		cpu, cols := "-----cpu-----", " us sy id wa st"
		sys := "--system--"
		if h.Style == Linux {
			sys = "-system--"
			if !strings.HasPrefix(h.Procps, "3.") {
				// procps-ng 4 reports guest time.
				cpu, cols, mid = "-------cpu-------", cols+" gu", mid+"  0"
			} else {
				cpu = "------cpu-----"
			}
		}
		p.Printf("procs -----------memory---------- ---swap-- -----io---- %s %s\n", sys, cpu)
		p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs%s\n", cols)
		p.Printf(" 1  0 %s\n", mid)
		return 0
	}
}
