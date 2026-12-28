package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/endeavouros"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/netlinkgpon"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/wolfi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestLinuxProcAndSysConsistency verifies that every Linux persona exposes a
// consistent, authentic /proc and /sys tree, including a working /proc/self/exe
// symlink whose ELF header matches the persona's architecture and CheckELF.
type linuxProcfsCase struct {
	p            env.Persona
	name         string
	wantSelfExe  string
	wantNIC      string
	wantLoMTU    string
	wantDmesg    string
	wantMachine  elf.Machine
	wantClass    elf.Class
	wantEndian   elf.Data
	wantCgroupV2 bool
	wantDT       bool
	wantDMI      bool
	isBusyBox    bool
	isContainer  bool
}

func TestLinuxProcAndSysConsistency(t *testing.T) {
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return p
	}

	cases := []linuxProcfsCase{
		{
			name: "openwrt", p: must(openwrt.New(nil, openwrt.Config{})),
			wantClass: elf.ELFCLASS32, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_MIPS,
			wantSelfExe: "/bin/busybox", wantNIC: "br-lan", wantLoMTU: "65536", wantDmesg: "0",
			wantCgroupV2: true, wantDT: true, isBusyBox: true,
		},
		{
			name: "hisilicon", p: must(hisilicon.New(nil, hisilicon.Config{})),
			wantClass: elf.ELFCLASS32, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_ARM,
			wantSelfExe: "/bin/busybox", wantNIC: "eth0", wantLoMTU: "16436", wantDmesg: "0",
			isBusyBox: true,
		},
		{
			name: "netlinkgpon", p: must(netlinkgpon.New(nil, netlinkgpon.Config{})),
			wantClass: elf.ELFCLASS32, wantEndian: elf.ELFDATA2MSB, wantMachine: elf.EM_MIPS,
			wantSelfExe: "/bin/busybox", wantNIC: "br0", wantLoMTU: "65536", wantDmesg: "0",
			isBusyBox: true,
		},
		{
			name: "wolfi", p: must(wolfi.New(nil, wolfi.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/busybox", wantNIC: "eth0", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true, isBusyBox: true, isContainer: true,
		},
		{
			name: "ubuntu-amd64", p: must(ubuntuamd64.New(nil, ubuntuamd64.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "eno1", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "endeavouros", p: must(endeavouros.New(nil, endeavouros.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "eno1", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "debian-amd64", p: must(debianamd64.New(nil, debianamd64.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "enp8s0", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "debian-riscv", p: must(debianriscv.New(nil, debianriscv.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_RISCV,
			wantSelfExe: "/usr/bin/bash", wantNIC: "end0", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDT: true,
		},
		{
			name: "fedora", p: must(fedora.New(nil, fedora.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "eno1", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "almalinux", p: must(almalinux.New(nil, almalinux.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "eno1", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "astralinux", p: must(astralinux.New(nil, astralinux.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "ens192", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "openeuler", p: must(openeuler.New(nil, openeuler.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_LOONGARCH,
			wantSelfExe: "/usr/bin/bash", wantNIC: "enp3s0", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "opensuse", p: must(opensuse.New(nil, opensuse.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe: "/bin/bash", wantNIC: "eth0", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDMI: true,
		},
		{
			name: "raspios", p: must(raspios.New(nil, raspios.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_AARCH64,
			wantSelfExe: "/usr/bin/bash", wantNIC: "eth0", wantLoMTU: "65536", wantDmesg: "1",
			wantCgroupV2: true, wantDT: true,
		},
		{
			name: "redstar", p: must(redstar.New(nil, redstar.Config{})),
			wantClass: elf.ELFCLASS32, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_386,
			wantSelfExe: "/bin/bash", wantNIC: "eth0", wantLoMTU: "16436", wantDmesg: "0",
			wantDMI: true,
		},
		{
			name: "nixos", p: must(nixos.New(nil, nixos.Config{})),
			wantClass: elf.ELFCLASS64, wantEndian: elf.ELFDATA2LSB, wantMachine: elf.EM_X86_64,
			wantSelfExe:  "/nix/store/9g53s4a9kv7k5xbfjhyaxjymgw62di6r-bash-interactive-5.3p9/bin/bash",
			wantNIC:      "enp12s0",
			wantLoMTU:    "65536",
			wantDmesg:    "1",
			wantCgroupV2: true, wantDMI: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			verifyLinuxProcAndSys(t, &c)
		})
	}
}

func verifyLinuxProcAndSys(t *testing.T, tc *linuxProcfsCase) {
	t.Helper()
	requiredProcFiles := []string{
		"/proc/cpuinfo", "/proc/meminfo", "/proc/version", "/proc/uptime",
		"/proc/loadavg", "/proc/mounts", "/proc/cmdline", "/proc/stat",
		"/proc/filesystems", "/proc/partitions", "/proc/swaps", "/proc/modules",
		"/proc/1/cmdline", "/proc/1/comm", "/proc/1/exe", "/proc/1/status", "/proc/1/environ", "/proc/1/maps",
		"/proc/self/cmdline", "/proc/self/comm", "/proc/self/exe", "/proc/self/status", "/proc/self/environ",
		"/proc/self/stat", "/proc/self/maps", "/proc/self/mounts",
		"/proc/self/fd/0", "/proc/self/fd/1", "/proc/self/fd/2",
		"/proc/net/dev", "/proc/net/route", "/proc/net/tcp", "/proc/net/arp",
		"/proc/sys/kernel/hostname", "/proc/sys/kernel/osrelease",
		"/proc/sys/kernel/ostype", "/proc/sys/kernel/version",
		"/proc/sys/kernel/pid_max", "/proc/sys/kernel/randomize_va_space",
		"/proc/sys/kernel/dmesg_restrict",
		"/proc/sys/vm/nr_hugepages", "/proc/sys/vm/swappiness",
		"/proc/sys/vm/overcommit_memory", "/proc/sys/vm/max_map_count",
		"/proc/sys/fs/file-max", "/proc/sys/net/core/somaxconn",
		"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding",
	}

	fsys := &vfs.FS{
		Base:  tc.p.Info().Base,
		Over:  vfs.NewOverlay(nil),
		User:  "root",
		Group: "root",
	}

	for _, p := range requiredProcFiles {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}

	if upNode, err := fsys.Stat("/proc/uptime"); err != nil || upNode.Gen == nil {
		t.Errorf("/proc/uptime must use a dynamic Gen function so uptime ticks across reads (err=%v)", err)
	}
	if loadNode, err := fsys.Stat("/proc/loadavg"); err != nil || loadNode.Gen == nil {
		t.Errorf("/proc/loadavg must use a dynamic Gen function so load averages drift over time (err=%v)", err)
	}

	procEntries, err := fsys.ReadDir("/proc")
	if err != nil {
		t.Fatalf("ReadDir(/proc): %v", err)
	}
	pidDirs, nonPIDs := 0, 0
	for _, name := range procEntries {
		allDigits := name != ""
		for i := range len(name) {
			if name[i] < '0' || name[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			pidDirs++
		} else {
			nonPIDs++
		}
	}
	if tc.isContainer {
		if pidDirs < 3 || pidDirs > 12 {
			t.Errorf("/proc numeric PID dirs = %d, want 3..12 for isolated container PID namespace", pidDirs)
		}
		if _, statErr := fsys.Stat("/proc/2"); statErr == nil {
			t.Errorf("container /proc should not expose host kthreadd (/proc/2)")
		}
	} else if pidDirs < 30 {
		t.Errorf("/proc numeric PID dirs = %d, want >= 30", pidDirs)
	}
	if nonPIDs < 45 {
		t.Errorf("/proc non-PID entries = %d, want >= 45", nonPIDs)
	}

	verifyLinuxProcSelfExe(t, fsys, tc)
	verifyLinuxSysfs(t, fsys, tc)
}

func verifyLinuxELF(t *testing.T, tc *linuxProcfsCase, label string, data []byte) {
	t.Helper()
	if len(data) < 52 {
		t.Fatalf("%s: len=%d, want >= 52 bytes", label, len(data))
	}
	if string(data[:4]) != "\x7fELF" {
		t.Fatalf("%s: magic=%q, want \\x7fELF", label, data[:4])
	}
	if elf.Class(data[4]) != tc.wantClass {
		t.Errorf("%s: class=%v, want %v", label, elf.Class(data[4]), tc.wantClass)
	}
	if elf.Data(data[5]) != tc.wantEndian {
		t.Errorf("%s: endian=%v, want %v", label, elf.Data(data[5]), tc.wantEndian)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if tc.wantEndian == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	if got := elf.Machine(bo.Uint16(data[18:20])); got != tc.wantMachine {
		t.Errorf("%s: machine=%v, want %v", label, got, tc.wantMachine)
	}
	if msg := tc.p.CheckELF(data, "./probe"); msg != "" {
		t.Errorf("%s: CheckELF rejected own binary: %s", label, msg)
	}
}

func verifyLinuxProcSelfExe(t *testing.T, fsys *vfs.FS, tc *linuxProcfsCase) {
	t.Helper()
	link, err := fsys.Lstat("/proc/self/exe")
	if err != nil {
		t.Fatalf("Lstat(/proc/self/exe): %v", err)
	}
	if link.Mode&fs.ModeSymlink == 0 || link.Target != tc.wantSelfExe {
		t.Errorf("/proc/self/exe symlink = (%v, %q), want symlink -> %q", link.Mode, link.Target, tc.wantSelfExe)
	}
	exeBytes, err := fsys.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatalf("ReadFile(/proc/self/exe): %v", err)
	}
	verifyLinuxELF(t, tc, "/proc/self/exe", exeBytes)

	initBytes, err := fsys.ReadFile("/proc/1/exe")
	if err != nil {
		t.Fatalf("ReadFile(/proc/1/exe): %v", err)
	}
	verifyLinuxELF(t, tc, "/proc/1/exe", initBytes)

	sh := shell.New(fsys, 1200, "/root", tc.p.InitialEnv("root"))
	sh.Cmds = tc.p.Commands()
	var outBuf, errBuf bytes.Buffer
	sh.Stdout, sh.Stderr = &outBuf, &errBuf
	probeCmd := "cat /proc/self/exe"
	if tc.isBusyBox {
		probeCmd = "/bin/busybox cat /proc/self/exe || cat /proc/self/exe"
	}
	if code := sh.RunCommand(t.Context(), probeCmd); code != 0 || errBuf.Len() != 0 {
		t.Fatalf("%q => exit=%d stderr=%q", probeCmd, code, errBuf.String())
	}
	verifyLinuxELF(t, tc, probeCmd, outBuf.Bytes())

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "command -v readlink"); code != 0 {
		t.Fatalf("locate readlink: exit=%d stderr=%q", code, errBuf.String())
	}
	// The command opening /proc/self/exe is readlink itself, including BusyBox
	// where readlink is an applet of a shared executable.
	wantReadlink, err := fsys.Real(strings.TrimSpace(outBuf.String()))
	if err != nil {
		t.Fatalf("resolve readlink %q: %v", outBuf.String(), err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "readlink /proc/self/exe"); code != 0 || strings.TrimSpace(outBuf.String()) != wantReadlink {
		t.Errorf("readlink /proc/self/exe => exit=%d out=%q err=%q, want %q", code, outBuf.String(), errBuf.String(), wantReadlink)
	}

	if raw, err := fsys.ReadFile("/proc/self/status"); err != nil || !strings.Contains(string(raw), "TracerPid:\t0") {
		t.Errorf("/proc/self/status missing TracerPid:\\t0: err=%v body=%q", err, string(raw))
	}
	if raw, err := fsys.ReadFile("/proc/sys/kernel/dmesg_restrict"); err != nil || strings.TrimSpace(string(raw)) != tc.wantDmesg {
		t.Errorf("dmesg_restrict = %q (err=%v), want %q", string(raw), err, tc.wantDmesg)
	}
}

func verifyLinuxSysfs(t *testing.T, fsys *vfs.FS, tc *linuxProcfsCase) {
	t.Helper()
	for _, p := range []string{
		"/sys/devices/system/cpu/online",
		"/sys/devices/system/cpu/present",
		"/sys/devices/system/cpu/possible",
		"/sys/class/net/lo/address",
		"/sys/class/net/lo/operstate",
		"/sys/class/net/lo/mtu",
		"/sys/class/net/" + tc.wantNIC + "/address",
		"/sys/class/net/" + tc.wantNIC + "/operstate",
		"/sys/class/net/" + tc.wantNIC + "/mtu",
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	if raw, err := fsys.ReadFile("/sys/class/net/lo/mtu"); err != nil || strings.TrimSpace(string(raw)) != tc.wantLoMTU {
		t.Errorf("/sys/class/net/lo/mtu = %q (err=%v), want %q", string(raw), err, tc.wantLoMTU)
	}
	if blocks, err := fsys.ReadDir("/sys/block"); err != nil || len(blocks) == 0 {
		t.Errorf("/sys/block = (%v, %v), want >= 1 block device", blocks, err)
	}

	assertOptionalPath(t, fsys, "/sys/fs/cgroup/cgroup.controllers", tc.wantCgroupV2, "cgroup v2")
	assertOptionalPath(t, fsys, "/sys/firmware/devicetree/base/model", tc.wantDT, "devicetree")
	for _, dmiKey := range []string{"sys_vendor", "product_name", "bios_vendor", "board_vendor"} {
		assertOptionalPath(t, fsys, "/sys/class/dmi/id/"+dmiKey, tc.wantDMI, "DMI")
	}
}

func assertOptionalPath(t *testing.T, fsys *vfs.FS, path string, want bool, label string) {
	t.Helper()
	_, err := fsys.Stat(path)
	if want && err != nil {
		t.Errorf("expected %s (%s): %v", path, label, err)
	}
	if !want && err == nil {
		t.Errorf("unexpected %s (%s) on this platform", path, label)
	}
}
