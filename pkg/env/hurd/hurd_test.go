package hurd

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestHurdCommandsAndTranslators(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	info := e.Info()
	if info.Name != "hurd" || info.Arch != "i686-AT386" || !info.SupportsTelnet() {
		t.Fatalf("unexpected Info: %+v", info)
	}

	// Accept 32-bit i386 ELF, reject 64-bit x86_64 ELF.
	elf32 := []byte{
		0x7f, 'E', 'L', 'F', 0x01, 0x01, 0x01, 0x03,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x03, 0x00,
	}
	if msg := e.CheckELF(elf32, "./hurd32"); msg != "" {
		t.Errorf("CheckELF(i386) = %q, want empty", msg)
	}
	elf64 := []byte{
		0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x3e, 0x00,
	}
	if msg := e.CheckELF(elf64, "./miner64"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(x86_64) = %q, want Exec format error", msg)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q", p.Path)
		return 127
	}

	checks := []struct {
		cmd     string
		wantOut string
		wantRC  int
	}{
		{"uname -a", "GNU wildebeest 0.9 GNU-Mach 1.8", 0},
		{"uname -s", "GNU", 0},
		{"dpkg --print-architecture", "hurd-i386", 0},
		{"showtrans /servers/socket/2", "/hurd/pfinet", 0},
		{"showtrans /dev/null", "/hurd/null", 0},
		{"fsysopts /", "/hurd/ext2fs.static", 0},
		{"settrans /tmp/missing /hurd/hello", "", 1},
		{"settrans -c /tmp/hello /hurd/hello && showtrans /tmp/hello", "/hurd/hello", 0},
		{"portinfo 1", "Mach port rights", 0},
		{"vminfo 1", "libc.so.0.3", 0},
		{"storeinfo /", "wd0s1", 0},
		{"showtrans /dev/wd0s1", "/hurd/storeio -T typed part:1:@/dev/rumpdisk:wd0", 0},
		{"showtrans /dev/eth0", "/hurd/devnode -M /dev/netdde eth0", 0},
		{"showtrans /servers/bus/pci", "/hurd/pci-arbiter", 0},
		{"cat /etc/fstab", "/dev/wd0s1", 0},
		{"cat /boot/grub/grub.cfg", "rumpdisk.static", 0},
		{"ps -ef", "/hurd/rumpdisk.static", 0},
		{"ps ax", "bash", 0},
		{"w", "LOGIN@", 0},
		{"vmstat", "memobj hit ratio", 0},
		{"mount", "/dev/wd0s1 on / type ext2fs", 0},
		{"ping -c 1 127.0.0.1", "data bytes", 0},
		{"last", "reboot", 0},
		{"cat /var/spool/cron/crontabs/gnu", "src/hurd", 0},
		{"devprobe hd0 eth0", "eth0", 0},
		{"devprobe hd0", "", 1},
		{"service --status-all", "ssh", 0},
		{"dmesg", "GNU Mach 1.8", 0},
		{"ps aux", "/hurd/pfinet", 0},
		{"cat /proc/version", "Linux version 2.6.1 (GNU 0.9 GNU-Mach 1.8", 0},
		{"which dash", "/usr/bin/dash", 0},
		{"ls -l /lib/ld.so", "ld.so.1", 0},
	}
	for _, tc := range checks {
		out.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(t.Context(), tc.cmd)
		if rc != tc.wantRC {
			t.Errorf("%q: rc=%d want %d (out=%q err=%q)", tc.cmd, rc, tc.wantRC, out.String(), errBuf.String())
		}
		if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
			t.Errorf("%q: out=%q, want substring %q", tc.cmd, out.String(), tc.wantOut)
		}
	}
}

// buildELF32 crafts a minimal valid 32-bit little-endian EM_386 ELF with
// optional OSABI, PT_INTERP, GNU ABI note OS ID, and extra trailing payload.
func buildELF32(osabi elf.OSABI, interp string, gnuOS int, extra []byte) []byte {
	const (
		ehdrSize = 52
		phdrSize = 32
	)
	type seg struct {
		typ  elf.ProgType
		data []byte
	}
	var segs []seg
	if interp != "" {
		segs = append(segs, seg{elf.PT_INTERP, append([]byte(interp), 0)})
	}
	if gnuOS >= 0 {
		note := make([]byte, 32)
		binary.LittleEndian.PutUint32(note[0:4], 4)               // namesz
		binary.LittleEndian.PutUint32(note[4:8], 16)              // descsz
		binary.LittleEndian.PutUint32(note[8:12], 1)              // NT_GNU_ABI_TAG
		copy(note[12:16], "GNU\x00")                              // name
		binary.LittleEndian.PutUint32(note[16:20], uint32(gnuOS)) // OS descriptor
		segs = append(segs, seg{elf.PT_NOTE, note})
	}

	phoff := uint32(ehdrSize)
	dataOff := phoff + uint32(len(segs)*phdrSize)
	var body bytes.Buffer
	phdrs := make([]byte, len(segs)*phdrSize)
	for i, s := range segs {
		off := dataOff + uint32(body.Len())
		body.Write(s.data)
		p := phdrs[i*phdrSize : (i+1)*phdrSize]
		binary.LittleEndian.PutUint32(p[0:4], uint32(s.typ))
		binary.LittleEndian.PutUint32(p[4:8], off)
		binary.LittleEndian.PutUint32(p[16:20], uint32(len(s.data)))
		binary.LittleEndian.PutUint32(p[20:24], uint32(len(s.data)))
		binary.LittleEndian.PutUint32(p[28:32], 4)
	}
	body.Write(extra)

	ehdr := make([]byte, ehdrSize)
	copy(ehdr[0:4], "\x7fELF")
	ehdr[4] = byte(elf.ELFCLASS32)
	ehdr[5] = byte(elf.ELFDATA2LSB)
	ehdr[6] = byte(elf.EV_CURRENT)
	ehdr[7] = byte(osabi)
	binary.LittleEndian.PutUint16(ehdr[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(ehdr[18:20], uint16(elf.EM_386))
	binary.LittleEndian.PutUint32(ehdr[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint32(ehdr[28:32], phoff)
	binary.LittleEndian.PutUint16(ehdr[40:42], ehdrSize)
	binary.LittleEndian.PutUint16(ehdr[42:44], phdrSize)
	binary.LittleEndian.PutUint16(ehdr[44:46], uint16(len(segs)))

	out := make([]byte, 0, len(ehdr)+len(phdrs)+body.Len())
	out = append(out, ehdr...)
	out = append(out, phdrs...)
	out = append(out, body.Bytes()...)
	return out
}

func TestHurdCheckELFForeignBinaries(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "native dynamic Hurd i386",
			data: buildELF32(elf.ELFOSABI_LINUX, "/lib/ld.so", 1, nil),
			want: "",
		},
		{
			name: "native static Hurd i386",
			data: buildELF32(elf.ELFOSABI_NONE, "", 1, nil),
			want: "",
		},
		{
			name: "Linux dynamic i386",
			data: buildELF32(elf.ELFOSABI_NONE, "/lib/ld-linux.so.2", 0, nil),
			want: "required file not found",
		},
		{
			name: "Linux static glibc ABI note",
			data: buildELF32(elf.ELFOSABI_LINUX, "", 0, nil),
			want: "Exec format error",
		},
		{
			name: "Linux static Go i386 bot",
			data: buildELF32(elf.ELFOSABI_NONE, "", -1, []byte("\xff Go buildinf:go1.22")),
			want: "Exec format error",
		},
		{
			name: "Linux static UPX i386 bot",
			data: buildELF32(elf.ELFOSABI_NONE, "", -1, []byte("UPX!payload")),
			want: "Exec format error",
		},
		{
			name: "Linux static uClibc i386 bot",
			data: buildELF32(elf.ELFOSABI_NONE, "", -1, []byte("npxXoudi")),
			want: "Exec format error",
		},
		{
			name: "FreeBSD OSABI i386",
			data: buildELF32(elf.ELFOSABI_FREEBSD, "", -1, nil),
			want: "Exec format error",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := e.CheckELF(tc.data, "/var/tmp/.k")
			if tc.want == "" && got != "" {
				t.Errorf("CheckELF = %q, want empty", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("CheckELF = %q, want substring %q", got, tc.want)
			}
		})
	}
}
