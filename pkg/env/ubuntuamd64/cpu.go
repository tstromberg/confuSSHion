package ubuntuamd64

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cpuFlags are an Ice Lake-SP Xeon's as a 6.8 kernel lists them.
const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe " +
	"syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf pni " +
	"pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid dca sse4_1 sse4_2 x2apic movbe popcnt " +
	"tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb cat_l3 ssbd mba ibrs ibpb stibp " +
	"ibrs_enhanced tpr_shadow flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f " +
	"avx512dq rdseed adx smap avx512ifma clflushopt clwb intel_pt avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves " +
	"cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local split_lock_detect wbnoinvd dtherm ida arat pln pts hwp hwp_act_window hwp_epp " +
	"hwp_pkg_req vnmi avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg tme avx512_vpopcntdq " +
	"la57 rdpid fsrm md_clear pconfig flush_l1d arch_capabilities"

// cpuinfo returns /proc/cpuinfo. Hyper-threading is off in the firmware, so
// APIC IDs are even.
func cpuinfo() string {
	var b strings.Builder
	for i := range cpuCores {
		mhz := 800.0 + float64(i*i*7919%1600)
		fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 106\n"+
			"model name\t: %s\nstepping\t: 6\nmicrocode\t: 0xd0003f5\ncpu MHz\t\t: %.3f\ncache size\t: 24576 KB\n"+
			"physical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\napicid\t\t: %d\ninitial apicid\t: %d\n"+
			"fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 27\nwp\t\t: yes\nflags\t\t: %s\n"+
			"vmx flags\t: vnmi preemption_timer posted_intr invvpid ept_x_only ept_ad ept_1gb flexpriority apicv tsc_offset vtpr mtf "+
			"vapic ept vpid unrestricted_guest vapic_reg vid ple shadow_vmcs pml ept_mode_based_exec tsc_scaling\n"+
			"bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs mmio_stale_data eibrs_pbrsb gds bhi\nbogomips\t: 4800.00\n"+
			"clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 57 bits virtual\npower management:\n\n",
			i, cpuModelName, mhz, cpuCores, i, cpuCores, i*2, i*2, cpuFlags)
	}
	return b.String()
}

func cmdLscpu(_ context.Context, p *shell.Proc) int {
	var lines []string
	add := func(indent int, key, val string) {
		lines = append(lines, strings.TrimRight(fmt.Sprintf("%-25s %s", strings.Repeat(" ", indent)+key+":", val), " "))
	}
	add(0, "Architecture", "x86_64")
	add(2, "CPU op-mode(s)", "32-bit, 64-bit")
	add(2, "Address sizes", "46 bits physical, 57 bits virtual")
	add(2, "Byte Order", "Little Endian")
	add(0, "CPU(s)", strconv.Itoa(cpuCores))
	add(2, "On-line CPU(s) list", fmt.Sprintf("0-%d", cpuCores-1))
	add(0, "Vendor ID", "GenuineIntel")
	add(2, "Model name", cpuModelName)
	add(4, "CPU family", "6")
	add(4, "Model", "106")
	add(4, "Thread(s) per core", "1")
	add(4, "Core(s) per socket", strconv.Itoa(cpuCores))
	add(4, "Socket(s)", "1")
	add(4, "Stepping", "6")
	add(4, "CPU(s) scaling MHz", "41%")
	add(4, "CPU max MHz", "3400.0000")
	add(4, "CPU min MHz", "800.0000")
	add(4, "BogoMIPS", "4800.00")
	add(4, "Flags", cpuFlags)
	add(0, "Virtualization features", "")
	add(2, "Virtualization", "VT-x")
	add(0, "Caches (sum of all)", "")
	add(2, "L1d", "768 KiB (16 instances)")
	add(2, "L1i", "512 KiB (16 instances)")
	add(2, "L2", "20 MiB (16 instances)")
	add(2, "L3", "24 MiB (1 instance)")
	add(0, "NUMA", "")
	add(2, "NUMA node(s)", "1")
	add(2, "NUMA node0 CPU(s)", fmt.Sprintf("0-%d", cpuCores-1))
	add(0, "Vulnerabilities", "")
	const none = "Not affected"
	for _, v := range [][2]string{
		{"Gather data sampling", "Mitigation; Microcode"},
		{"Itlb multihit", none},
		{"L1tf", none},
		{"Mds", none},
		{"Meltdown", none},
		{"Mmio stale data", "Mitigation; Clear CPU buffers; SMT disabled"},
		{"Reg file data sampling", none},
		{"Retbleed", none},
		{"Spec rstack overflow", none},
		{"Spec store bypass", "Mitigation; Speculative Store Bypass disabled via prctl"},
		{"Spectre v1", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"},
		{"Spectre v2", "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI BHI_DIS_S"},
		{"Srbds", none},
		{"Tsx async abort", none},
	} {
		add(2, v[0], v[1])
	}
	unixcmd.PrintLscpu(p, lines)
	return 0
}
