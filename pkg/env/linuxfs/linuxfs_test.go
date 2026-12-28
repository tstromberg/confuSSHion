package linuxfs

import (
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestELFHeader(t *testing.T) {
	tests := []struct {
		name    string
		class   elf.Class
		endian  elf.Data
		typ     elf.Type
		machine elf.Machine
	}{
		{"x86_64-pie", elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64},
		{"i386-exec", elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_386},
		{"mipsel-exec", elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_MIPS},
		{"mipsbe-exec", elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_MIPS},
		{"arm32-exec", elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_ARM},
		{"aarch64-pie", elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_AARCH64},
		{"riscv64-pie", elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_RISCV},
		{"loongarch64-pie", elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_LOONGARCH},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr := ELFHeader(tc.class, tc.endian, tc.typ, tc.machine)
			if len(hdr) != 64 {
				t.Fatalf("len(hdr) = %d, want 64", len(hdr))
			}
			if string(hdr[:4]) != "\x7fELF" {
				t.Fatalf("magic = %q, want \\x7fELF", hdr[:4])
			}
			if elf.Class(hdr[4]) != tc.class {
				t.Errorf("class = %v, want %v", elf.Class(hdr[4]), tc.class)
			}
			if elf.Data(hdr[5]) != tc.endian {
				t.Errorf("endian = %v, want %v", elf.Data(hdr[5]), tc.endian)
			}
			var bo binary.ByteOrder = binary.LittleEndian
			if tc.endian == elf.ELFDATA2MSB {
				bo = binary.BigEndian
			}
			if got := elf.Type(bo.Uint16(hdr[16:18])); got != tc.typ {
				t.Errorf("type = %v, want %v", got, tc.typ)
			}
			if got := elf.Machine(bo.Uint16(hdr[18:20])); got != tc.machine {
				t.Errorf("machine = %v, want %v", got, tc.machine)
			}
		})
	}
}

func TestLoginFilesPreserveInstalledConfig(t *testing.T) {
	profile := &vfs.Node{Mode: 0o640, Owner: "root", Group: "root", Data: []byte("export SITE=local\n"), Size: 18}
	nodes := map[string]*vfs.Node{
		"/":            {Mode: fs.ModeDir | 0o755},
		"/etc":         {Mode: fs.ModeDir | 0o755},
		"/etc/profile": profile,
	}
	SeedLoginFiles(nodes, LoginRedHat, time.Now())
	if nodes["/etc/profile"] != profile {
		t.Error("startup fixture replaced the installed profile")
	}
	if n := nodes["/etc/bashrc"]; n == nil || n.Mode != 0o644 || len(n.Data) == 0 {
		t.Error("missing readable Fedora startup file")
	}
	if nodes["/etc/bash.bashrc"] != nil {
		t.Error("Fedora fixture includes a Debian startup filename")
	}
}

func TestApplyPopulatesProcAndSys(t *testing.T) {
	nodes := map[string]*vfs.Node{
		"/":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 4096},
		"/bin": {Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", Target: "usr/bin"},
		"/lib": {Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", Target: "usr/lib"},
	}
	hdr := ELFHeader(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_MIPS)
	Apply(nodes, &Spec{
		BootTime:      time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Hostname:      "router-be",
		KernelRelease: "3.18.21",
		KernelVersion: "#1 SMP",
		Cmdline:       "console=ttyS0,115200",
		CPUCores:      2,
		BigEndian:     true,
		ELFHeader:     hdr,
		InitComm:      "init",
		InitCmdline:   "init\x00",
		InitExe:       "/bin/busybox",
		SelfComm:      "sh",
		SelfCmdline:   "sh\x00",
		SelfExe:       "/bin/busybox",
		LibcPath:      "/lib/libuClibc-0.9.33.2.so",
		Bits:          32,
		DmesgRestrict: "0",
		IPForward:     "1",
		Interfaces: []NetInterface{
			{Name: "br0", MAC: "d4:60:e3:2a:91:40", IPv4: "192.168.1.1", Gateway: "10.64.12.1"},
		},
		ListenTCP: []ListenSocket{
			{Port: 22},
			{Port: 80},
		},
		Procs: []ProcEntry{
			{PID: 412, PPID: 1, Comm: "dropbear", Cmdline: "/usr/sbin/dropbear\x00-p\x0022\x00", Exe: "/usr/sbin/dropbear"},
		},
		BlockDevices: []BlockDevice{
			{Name: "mtdblock0", Size: 512, Rotational: 0},
		},
	})
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatalf("vfs.NewBase: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	exe, err := fsys.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatalf("ReadFile(/proc/self/exe): %v", err)
	}
	if len(exe) < 52 || string(exe[:4]) != "\x7fELF" {
		t.Fatalf("invalid ELF from /proc/self/exe: len=%d", len(exe))
	}
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/proc/1/maps", "/bin/busybox"},
		{"/proc/412/maps", "/usr/sbin/dropbear"},
	} {
		data, err := fsys.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", tc.path, err)
		}
		if !strings.Contains(string(data), tc.want) || !strings.Contains(string(data), "/lib/libuClibc-0.9.33.2.so") {
			t.Errorf("%s missing %q or libc:\n%s", tc.path, tc.want, data)
		}
	}
	if _, err := fsys.Stat("/proc/2/maps"); err == nil {
		t.Errorf("kernel thread /proc/2/maps should not be synthesized")
	}
	route, err := fsys.ReadFile("/proc/net/route")
	if err != nil {
		t.Fatalf("ReadFile(/proc/net/route): %v", err)
	}
	// Big-endian MIPS: 10.64.12.1 -> 0A400C01, 192.168.1.0 -> C0A80100.
	if !strings.Contains(string(route), "0A400C01") || !strings.Contains(string(route), "C0A80100") {
		t.Errorf("unexpected BE route:\n%s", route)
	}
	online, err := fsys.ReadFile("/sys/devices/system/cpu/online")
	if err != nil || string(online) != "0-1\n" {
		t.Errorf("cpu/online = %q, err=%v", online, err)
	}
}
