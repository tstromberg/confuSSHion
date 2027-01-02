package linuxcmd

import (
	"fmt"
	"strconv"
	"strings"
)

// IceLakeFlags are an Ice Lake-SP Xeon's as a 6.8 kernel lists them.
const IceLakeFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe " +
	"syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf pni " +
	"pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid dca sse4_1 sse4_2 x2apic movbe popcnt " +
	"tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb cat_l3 ssbd mba ibrs ibpb stibp " +
	"ibrs_enhanced tpr_shadow flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f " +
	"avx512dq rdseed adx smap avx512ifma clflushopt clwb intel_pt avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves " +
	"cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local split_lock_detect wbnoinvd dtherm ida arat pln pts hwp hwp_act_window hwp_epp " +
	"hwp_pkg_req vnmi avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg tme avx512_vpopcntdq " +
	"la57 rdpid fsrm md_clear pconfig flush_l1d arch_capabilities"

// IceLake is a server with one Ice Lake-SP Xeon. Hyper-threading is off in
// its firmware, so that APIC IDs are even.
type IceLake struct {
	Model   string
	Bugs    string // that its kernel knows of
	Cores   int
	MHz     int // nominal
	MaxMHz  int
	CacheKB int  // of L3
	Old     bool // whether the kernel is older than 6.6
}

func (c *IceLake) flags() string {
	if !c.Old {
		return IceLakeFlags
	}
	return strings.NewReplacer("cat_l3 ssbd", "cat_l3 invpcid_single ssbd",
		"tpr_shadow flex", "tpr_shadow vnmi flex", "hwp_pkg_req vnmi", "hwp_pkg_req").Replace(IceLakeFlags)
}

// CPUInfo returns /proc/cpuinfo.
func (c *IceLake) CPUInfo() string {
	var b strings.Builder
	for i := range c.Cores {
		mhz := 800.0 + float64(i*i*7919%(c.MHz-800))
		fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 106\n"+
			"model name\t: %s\nstepping\t: 6\nmicrocode\t: 0xd0003f5\ncpu MHz\t\t: %.3f\ncache size\t: %d KB\n"+
			"physical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\napicid\t\t: %d\ninitial apicid\t: %d\n"+
			"fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 27\nwp\t\t: yes\nflags\t\t: %s\n"+
			"vmx flags\t: vnmi preemption_timer posted_intr invvpid ept_x_only ept_ad ept_1gb flexpriority apicv tsc_offset vtpr mtf "+
			"vapic ept vpid unrestricted_guest vapic_reg vid ple shadow_vmcs pml ept_mode_based_exec tsc_scaling\n"+
			"bugs\t\t: %s\nbogomips\t: %d.00\n"+
			"clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 57 bits virtual\npower management:\n\n",
			i, c.Model, mhz, c.CacheKB, c.Cores, i, c.Cores, i*2, i*2, c.flags(), c.Bugs, 2*c.MHz)
	}
	return b.String()
}

// A Vulnerability is a file of /sys/devices/system/cpu/vulnerabilities as
// lscpu prints it.
type Vulnerability struct{ Name, Status string }

// Lscpu returns what util-linux 2.37 and later print on a terminal, for
// unixcmd.PrintLscpu. Scaling, which they tell since 2.39, may be empty.
func (c *IceLake) Lscpu(scaling string, vulns []Vulnerability) []string {
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	add("Architecture: x86_64")
	add("  CPU op-mode(s): 32-bit, 64-bit")
	add("  Address sizes: 46 bits physical, 57 bits virtual")
	add("  Byte Order: Little Endian")
	add("CPU(s): %d", c.Cores)
	add("  On-line CPU(s) list: 0-%d", c.Cores-1)
	add("Vendor ID: GenuineIntel")
	add("  Model name: %s", c.Model)
	add("    CPU family: 6")
	add("    Model: 106")
	add("    Thread(s) per core: 1")
	add("    Core(s) per socket: %d", c.Cores)
	add("    Socket(s): 1")
	add("    Stepping: 6")
	if scaling != "" {
		add("    CPU(s) scaling MHz: %s", scaling)
	}
	add("    CPU max MHz: %d.0000", c.MaxMHz)
	add("    CPU min MHz: 800.0000")
	add("    BogoMIPS: %d.00", 2*c.MHz)
	add("    Flags: %s", c.flags())
	add("Virtualization features:")
	add("  Virtualization: VT-x")
	add("Caches (sum of all):")
	add("  L1d: %d KiB (%d instances)", 48*c.Cores, c.Cores)
	add("  L1i: %d KiB (%d instances)", 32*c.Cores, c.Cores)
	add("  L2: %d MiB (%d instances)", c.Cores*5/4, c.Cores)
	add("  L3: %d MiB (1 instance)", c.CacheKB/1024)
	add("NUMA:")
	add("  NUMA node(s): 1")
	add("  NUMA node0 CPU(s): 0-%d", c.Cores-1)
	add("Vulnerabilities:")
	for _, v := range vulns {
		add("  %s: %s", v.Name, v.Status)
	}
	return lines
}

// Lscpu233 returns what util-linux 2.33 prints, which neither groups nor
// sums up anything and puts the model before its name.
func (c *IceLake) Lscpu233() string {
	var b strings.Builder
	for _, f := range [][2]string{
		{"Architecture", "x86_64"},
		{"CPU op-mode(s)", "32-bit, 64-bit"},
		{"Byte Order", "Little Endian"},
		{"Address sizes", "46 bits physical, 57 bits virtual"},
		{"CPU(s)", strconv.Itoa(c.Cores)},
		{"On-line CPU(s) list", fmt.Sprintf("0-%d", c.Cores-1)},
		{"Thread(s) per core", "1"},
		{"Core(s) per socket", strconv.Itoa(c.Cores)},
		{"Socket(s)", "1"},
		{"NUMA node(s)", "1"},
		{"Vendor ID", "GenuineIntel"},
		{"CPU family", "6"},
		{"Model", "106"},
		{"Model name", c.Model},
		{"Stepping", "6"},
		{"CPU MHz", "800.000"},
		{"CPU max MHz", fmt.Sprintf("%d.0000", c.MaxMHz)},
		{"CPU min MHz", "800.0000"},
		{"BogoMIPS", fmt.Sprintf("%d.00", 2*c.MHz)},
		{"Virtualization", "VT-x"},
		{"L1d cache", "48K"},
		{"L1i cache", "32K"},
		{"L2 cache", "1280K"},
		{"L3 cache", fmt.Sprintf("%dK", c.CacheKB)},
		{"NUMA node0 CPU(s)", fmt.Sprintf("0-%d", c.Cores-1)},
		{"Flags", c.flags()},
	} {
		fmt.Fprintf(&b, "%-20s %s\n", f[0]+":", f[1])
	}
	return b.String()
}
