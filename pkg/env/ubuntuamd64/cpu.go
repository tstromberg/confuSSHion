package ubuntuamd64

import "github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"

// cpu is what /proc/cpuinfo and lscpu describe.
var cpu = linuxcmd.IceLake{
	Model: cpuModelName, Cores: cpuCores, MHz: 2400, MaxMHz: 3400, CacheKB: 24576,
	Bugs: "spectre_v1 spectre_v2 spec_store_bypass swapgs mmio_stale_data eibrs_pbrsb gds bhi",
}

// lscpuLines is what lscpu prints on a terminal.
var lscpuLines = cpu.Lscpu("41%", []linuxcmd.Vulnerability{
	{Name: "Gather data sampling", Status: "Mitigation; Microcode"},
	{Name: "Itlb multihit", Status: "Not affected"},
	{Name: "L1tf", Status: "Not affected"},
	{Name: "Mds", Status: "Not affected"},
	{Name: "Meltdown", Status: "Not affected"},
	{Name: "Mmio stale data", Status: "Mitigation; Clear CPU buffers; SMT disabled"},
	{Name: "Reg file data sampling", Status: "Not affected"},
	{Name: "Retbleed", Status: "Not affected"},
	{Name: "Spec rstack overflow", Status: "Not affected"},
	{Name: "Spec store bypass", Status: "Mitigation; Speculative Store Bypass disabled via prctl"},
	{Name: "Spectre v1", Status: "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"},
	{
		Name:   "Spectre v2",
		Status: "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI SW loop, KVM SW loop",
	},
	{Name: "Srbds", Status: "Not affected"},
	{Name: "Tsx async abort", Status: "Not affected"},
})
