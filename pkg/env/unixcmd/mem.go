package unixcmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Memory is a Linux host's /proc/meminfo, in KiB.
type Memory struct {
	TotalKB, FreeKB, SharedKB, BuffersKB, CachedKB, SReclaimableKB, AvailableKB int
	SwapTotalKB, SwapFreeKB                                                     int
	// Drifts makes the figures move a little from one moment to the next,
	// alike in free, top, and /proc/meminfo.
	Drifts bool
}

// At returns the figures as of now.
func (m Memory) At(now time.Time) Memory {
	if !m.Drifts {
		return m
	}
	shift := int(mix64(uint64(now.Unix()/3)*0x9e3779b97f4a7c15)%16384) - 8192 //nolint:gosec // ±8 MiB
	m.FreeKB += shift &^ 3
	m.CachedKB -= shift / 2 &^ 3
	m.AvailableKB += shift / 2 &^ 3
	return m
}

// UsedKB returns the memory in use as h's procps reckons it: since 4.0,
// whatever is not available.
func (m Memory) UsedKB(h *Host) int {
	if !strings.HasPrefix(h.Procps, "3.") && m.AvailableKB > 0 {
		return max(m.TotalKB-m.AvailableKB, 0)
	}
	return max(m.TotalKB-m.FreeKB-m.BuffersKB-m.CachedKB-m.SReclaimableKB, 0)
}

// Meminfo returns a 6.8 kernel's /proc/meminfo.
func (m Memory) Meminfo() string {
	var b strings.Builder
	anon := max(m.TotalKB-m.FreeKB-m.BuffersKB-m.CachedKB-m.SReclaimableKB, 0) * 93 / 100 &^ 3
	file := m.BuffersKB + m.CachedKB - m.SharedKB
	for _, f := range []struct {
		name string
		kb   int
	}{
		{"MemTotal", m.TotalKB},
		{"MemFree", m.FreeKB},
		{"MemAvailable", m.AvailableKB},
		{"Buffers", m.BuffersKB},
		{"Cached", m.CachedKB},
		{"SwapCached", 0},
		{"Active", anon/5&^3 + file*2/5&^3},
		{"Inactive", anon - anon/5&^3 + file - file*2/5&^3},
		{"Active(anon)", anon / 5 &^ 3},
		{"Inactive(anon)", anon - anon/5&^3},
		{"Active(file)", file * 2 / 5 &^ 3},
		{"Inactive(file)", file - file*2/5&^3},
		{"Unevictable", 27_640},
		{"Mlocked", 27_640},
		{"SwapTotal", m.SwapTotalKB},
		{"SwapFree", m.SwapFreeKB},
		{"Zswap", 0},
		{"Zswapped", 0},
		{"Dirty", 1_284},
		{"Writeback", 0},
		{"AnonPages", anon},
		{"Mapped", 1_418_240},
		{"Shmem", m.SharedKB},
		{"KReclaimable", m.SReclaimableKB},
		{"Slab", m.SReclaimableKB + 318_452},
		{"SReclaimable", m.SReclaimableKB},
		{"SUnreclaim", 318_452},
		{"KernelStack", 21_888},
		{"PageTables", 71_204},
		{"SecPageTables", 0},
		{"NFS_Unstable", 0},
		{"Bounce", 0},
		{"WritebackTmp", 0},
		{"CommitLimit", m.SwapTotalKB + m.TotalKB/2},
		{"Committed_AS", anon * 21 / 10 &^ 3},
		{"VmallocTotal", 34_359_738_367},
		{"VmallocUsed", 186_420},
		{"VmallocChunk", 0},
		{"Percpu", 33_280},
		{"HardwareCorrupted", 0},
		{"AnonHugePages", 0},
		{"ShmemHugePages", 0},
		{"ShmemPmdMapped", 0},
		{"FileHugePages", 0},
		{"FilePmdMapped", 0},
		{"Unaccepted", 0},
		{"HugePages_Total", 0},
		{"HugePages_Free", 0},
		{"HugePages_Rsvd", 0},
		{"HugePages_Surp", 0},
		{"Hugepagesize", 2_048},
		{"Hugetlb", 0},
		{"DirectMap4k", 612_148},
		{"DirectMap2M", 18_155_520},
		{"DirectMap1G", 49_283_072},
	} {
		unit := " kB"
		if strings.HasPrefix(f.name, "HugePages_") {
			unit = ""
		}
		fmt.Fprintf(&b, "%-15s %8d%s\n", f.name+":", f.kb, unit)
	}
	return b.String()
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
		cur := mem.At(time.Now())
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
		swapUsed := cur.SwapTotalKB - cur.SwapFreeKB
		if h.Style == LinuxLegacy {
			used := cur.TotalKB - cur.FreeKB
			p.Printf("             total       used       free     shared    buffers     cached\n")
			p.Printf("Mem:    %10s %10s %10s %10s %10s %10s\n", scale(cur.TotalKB), scale(used), scale(cur.FreeKB),
				scale(cur.SharedKB), scale(cur.BuffersKB), scale(cur.CachedKB))
			cache := cur.BuffersKB + cur.CachedKB
			p.Printf("-/+ buffers/cache: %10s %10s\n", scale(used-cache), scale(cur.FreeKB+cache))
			p.Printf("Swap:   %10s %10s %10s\n", scale(cur.SwapTotalKB), scale(swapUsed), scale(cur.SwapFreeKB))
			return 0
		}
		cache := cur.BuffersKB + cur.CachedKB + cur.SReclaimableKB
		used := cur.UsedKB(h)
		p.Printf("               total        used        free      shared  buff/cache   available\n")
		p.Printf("Mem:    %12s%12s%12s%12s%12s%12s\n", scale(cur.TotalKB), scale(used),
			scale(cur.FreeKB), scale(cur.SharedKB), scale(cache), scale(cur.AvailableKB))
		p.Printf("Swap:   %12s%12s%12s\n", scale(cur.SwapTotalKB), scale(swapUsed), scale(cur.SwapFreeKB))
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
		procs, _, busy := p.Sh.FS.Workload().Snapshot()
		running := 1
		for _, job := range procs {
			if job.CPUPct > 0 {
				running++
			}
		}
		userCPU := int(busy * 98)
		mid := fmt.Sprintf("%6d %6d %6d %6d    0    0     1     2   44  118 %2d  0 %2d  0  0",
			swpd, mem.FreeKB, mem.BuffersKB, mem.CachedKB, userCPU, 99-userCPU)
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
		p.Printf("%2d  0 %s\n", running, mid)
		return 0
	}
}
