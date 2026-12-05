package solaris11

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func makeTestELF(class elf.Class, data elf.Data, eType elf.Type, machine elf.Machine) []byte {
	b := make([]byte, 24)
	copy(b, "\x7fELF")
	b[4] = byte(class)
	b[5] = byte(data)
	b[6] = byte(elf.EV_CURRENT)
	if data == elf.ELFDATA2LSB {
		binary.LittleEndian.PutUint16(b[16:18], uint16(eType))
		binary.LittleEndian.PutUint16(b[18:20], uint16(machine))
	} else {
		binary.BigEndian.PutUint16(b[16:18], uint16(eType))
		binary.BigEndian.PutUint16(b[18:20], uint16(machine))
	}
	return b
}

func makeStaticELF64(machine elf.Machine) []byte {
	// Minimal valid ELF64 with 1 PT_LOAD program header (no PT_INTERP/PT_DYNAMIC -> statically linked).
	const ehdrSize = 64
	const phdrSize = 56
	b := make([]byte, ehdrSize+phdrSize)
	copy(b[0:4], "\x7fELF")
	b[4] = byte(elf.ELFCLASS64)
	b[5] = byte(elf.ELFDATA2LSB)
	b[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(b[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(b[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(b[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(b[32:40], ehdrSize) // e_phoff
	binary.LittleEndian.PutUint16(b[52:54], ehdrSize) // e_ehsize
	binary.LittleEndian.PutUint16(b[54:56], phdrSize) // e_phentsize
	binary.LittleEndian.PutUint16(b[56:58], 1)        // e_phnum
	binary.LittleEndian.PutUint32(b[ehdrSize:ehdrSize+4], uint32(elf.PT_LOAD))
	return b
}

func TestDescribeELFArchitectures(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		wantSub []string
		forbid  string
	}{
		{
			name:    "x86_64",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_X86_64),
			wantSub: []string{"ELF 64-bit LSB executable", "AMD64"},
		},
		{
			name:    "i386",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_386),
			wantSub: []string{"ELF 32-bit LSB executable", "80386"},
		},
		{
			name:    "mipsel",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_MIPS),
			wantSub: []string{"ELF 32-bit LSB executable", "MIPS"},
			forbid:  "SPARC",
		},
		{
			name:    "mips_be",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_MIPS),
			wantSub: []string{"ELF 32-bit MSB executable", "MIPS"},
			forbid:  "SPARC",
		},
		{
			name:    "mips64",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_MIPS),
			wantSub: []string{"ELF 64-bit MSB executable", "MIPS64"},
			forbid:  "SPARC",
		},
		{
			name:    "arm32",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_ARM),
			wantSub: []string{"ELF 32-bit LSB executable", "ARM"},
		},
		{
			name:    "aarch64",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_AARCH64),
			wantSub: []string{"ELF 64-bit LSB dynamic lib", "AArch64"},
		},
		{
			name:    "riscv64",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_RISCV),
			wantSub: []string{"ELF 64-bit LSB dynamic lib", "UCB RISC-V"},
		},
		{
			name:    "sparc32",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_SPARC),
			wantSub: []string{"ELF 32-bit MSB executable", "SPARC Version"},
		},
		{
			name:    "sparc32plus",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_SPARC32PLUS),
			wantSub: []string{"ELF 32-bit MSB executable", "SPARC32PLUS"},
		},
		{
			name:    "sparcv9",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_SPARCV9),
			wantSub: []string{"ELF 64-bit MSB executable", "SPARCV9"},
		},
		{
			name:    "vax",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_VAX),
			wantSub: []string{"ELF 32-bit LSB executable", "Digital VAX"},
			forbid:  "SPARC",
		},
		{
			name:    "powerpc",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_PPC),
			wantSub: []string{"ELF 32-bit MSB executable", "PowerPC"},
			forbid:  "SPARC",
		},
		{
			name:    "powerpc64",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_PPC64),
			wantSub: []string{"ELF 64-bit LSB executable", "64-bit PowerPC"},
			forbid:  "SPARC",
		},
		{
			name:    "sh4",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_SH),
			wantSub: []string{"ELF 32-bit LSB executable", "Renesas SH"},
			forbid:  "SPARC",
		},
		{
			name:    "s390x",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_S390),
			wantSub: []string{"ELF 64-bit MSB executable", "IBM S/390"},
			forbid:  "SPARC",
		},
		{
			name:    "m68k",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_68K),
			wantSub: []string{"ELF 32-bit MSB executable", "Motorola m68k"},
			forbid:  "SPARC",
		},
		{
			name:    "arc",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_ARC_COMPACT),
			wantSub: []string{"ELF 32-bit LSB executable", "ARC Cores"},
			forbid:  "SPARC",
		},
		{
			name:    "loongarch",
			data:    makeTestELF(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_LOONGARCH),
			wantSub: []string{"ELF 64-bit LSB executable", "LoongArch"},
			forbid:  "SPARC",
		},
		{
			name:    "unknown_arch_never_sparc",
			data:    makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.Machine(0x1234)),
			wantSub: []string{"unknown arch 0x1234"},
			forbid:  "SPARC",
		},
		{
			name:    "static_elf",
			data:    makeStaticELF64(elf.EM_X86_64),
			wantSub: []string{"ELF 64-bit LSB executable", "AMD64", "statically linked"},
		},
	}

	for _, tc := range cases {
		got := describeELF(tc.data)
		for _, sub := range tc.wantSub {
			if !strings.Contains(got, sub) {
				t.Errorf("%s: describeELF = %q, want substring %q", tc.name, got, sub)
			}
		}
		if tc.forbid != "" && strings.Contains(got, tc.forbid) {
			t.Errorf("%s: describeELF = %q, must NOT contain %q", tc.name, got, tc.forbid)
		}
	}
}

func TestCmdFileDereferenceAndBrief(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/bin":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/bin/real":  {Mode: 0o755, Owner: "root", Group: "root", Size: 24, Source: bytes.NewReader(makeTestELF(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_MIPS))},
		"/bin/alias": {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "/bin/real"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 100, "/", nil)

	run := func(args ...string) string {
		var out bytes.Buffer
		p := &shell.Proc{Sh: sh, Args: args, Stdout: &out, Stderr: &out}
		cmdFile(t.Context(), p)
		return out.String()
	}

	if got := run("file", "/bin/alias"); !strings.Contains(got, "symbolic link to /bin/real") {
		t.Errorf("file /bin/alias = %q, want symlink", got)
	}
	if got := run("file", "-L", "/bin/alias"); !strings.Contains(got, "MIPS") || strings.Contains(got, "SPARC") {
		t.Errorf("file -L /bin/alias = %q, want MIPS", got)
	}
	if got := run("file", "-bL", "/bin/alias"); strings.Contains(got, "/bin/alias:") || !strings.Contains(got, "MIPS") {
		t.Errorf("file -bL /bin/alias = %q, want brief MIPS", got)
	}
}
