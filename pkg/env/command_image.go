package env

import (
	"crypto/sha1" //nolint:gosec // Conventional ELF build ID.
	"debug/elf"
	"encoding/binary"
	"hash/fnv"
	"io"
	"io/fs"
	"math"
	"path"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// CommandImage describes a family of synthetic command files. Only the ELF
// metadata is materialized. No machine code or entry point is supplied.
type CommandImage struct {
	Header       []byte
	Loader       string
	LinuxVersion [3]uint32
	NoteOS       string
	OSVersion    uint32
	Group        string
	Mode         fs.FileMode
}

// Node returns a new simulated command. The caller chooses when a real file
// from the base image takes precedence.
func (c CommandImage) Node(p string, mtime time.Time) *vfs.Node {
	size := c.commandSize(p)
	hdr := c.metadata(p, size)
	mode := c.Mode
	// Record the installed permission bits only. Execution still uses the
	// persona's command handler and the simulated user's identity.
	switch p {
	case "/usr/local/bin/doas", "/usr/local/bin/sudo", "/usr/bin/doas", "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su", "/bin/su":
		mode |= fs.ModeSetuid
	}
	return &vfs.Node{Mode: mode, Owner: "root", Group: c.Group, MTime: mtime,
		Source: &PaddedReader{Header: hdr, Size: int64(size)}, Size: int64(size)}
}

// Sized is Node for a command whose size is known. It returns nil if that is
// too small for an executable, and so a script's.
func (c CommandImage) Sized(p string, size int64, mtime time.Time) *vfs.Node {
	if len(c.Header) == 0 || size < 4096 || size > math.MaxUint32 {
		return nil
	}
	hdr := c.metadata(p, uint32(size))
	return &vfs.Node{MTime: mtime, Source: &PaddedReader{Header: hdr, Size: size}, Size: size}
}

// Approximate installed sizes in KiB for stripped tools, with stable variation
// by ABI and command. These are estimates for missing files, not package data.
var commandKiB = map[string]uint32{
	"true": 14, "false": 14, "echo": 24, "cat": 34, "ls": 116, "cp": 104,
	"sh": 142, "ksh": 310, "bash": 1240, "csh": 410, "tcsh": 410,
	"doas": 42, "sudo": 243, "su": 48, "curl": 272, "wget": 511, "tmux": 963,
	"sshd": 920, "ssh": 1080, "openssl": 854, "tar": 385, "busybox": 748,
	"vi": 485, "vim": 3240, "python3": 6100, "perl": 3540, "git": 3690,
	"awk": 283, "grep": 176, "sed": 108, "systemctl": 1250, "ip": 662,
}

func (c CommandImage) commandSize(p string) uint32 {
	h := fnv.New32a()
	h.Write(c.Header)
	h.Write([]byte(c.Loader))
	h.Write([]byte(p))
	hash := h.Sum32()
	kb := commandKiB[path.Base(p)]
	if kb == 0 {
		kb = 24 + hash%125
	}
	// Align the file end to a word, with about 10% variation either way.
	return (kb*920 + (hash>>8)%(kb*208)) &^ 7
}

// metadata builds a read-only load segment and the interpreter, dynamic
// flags and notes consumed by file(1). Both ELF classes use the guest's
// byte order. The remaining bytes of the load segment are sparse.
func (c CommandImage) metadata(p string, size uint32) []byte {
	var bo interface {
		binary.ByteOrder
		binary.AppendByteOrder
	} = binary.LittleEndian
	if c.Header[5] == byte(elf.ELFDATA2MSB) {
		bo = binary.BigEndian
	}
	wide := c.Header[4] == byte(elf.ELFCLASS64)
	eh, ph, sh := 52, 32, 40
	if wide {
		eh, ph, sh = 64, 56, 64
	}
	const phnum, shnum = 4, 6
	shoff := eh + phnum*ph
	data := make([]byte, shoff+shnum*sh, 1024)
	copy(data, c.Header[:eh])
	if wide {
		bo.PutUint64(data[32:], uint64(eh))
		bo.PutUint64(data[40:], uint64(shoff))
	} else {
		bo.PutUint32(data[28:], uint32(eh))
		bo.PutUint32(data[32:], uint32(shoff))
	}
	bo.PutUint16(data[eh-8:], phnum)
	bo.PutUint16(data[eh-4:], shnum)
	bo.PutUint16(data[eh-2:], shnum-1)

	prog := func(i int, typ elf.ProgType, off, n, align uint32) {
		dst := data[eh+i*ph:][:ph]
		if wide {
			_, _ = binary.Encode(dst, bo, elf.Prog64{Type: uint32(typ), Flags: uint32(elf.PF_R),
				Off: uint64(off), Vaddr: uint64(off), Filesz: uint64(n), Memsz: uint64(n), Align: uint64(align)})
		} else {
			_, _ = binary.Encode(dst, bo, elf.Prog32{Type: uint32(typ), Flags: uint32(elf.PF_R),
				Off: off, Vaddr: off, Filesz: n, Memsz: n, Align: align})
		}
	}
	names := []byte{0}
	section := func(i int, name string, typ elf.SectionType, off, align, entsize uint32) {
		dst := data[shoff+i*sh:][:sh]
		nameOff, n := uint32(len(names)), uint32(len(data))-off
		names = append(append(names, name...), 0)
		var link uint32
		if typ == elf.SHT_DYNAMIC {
			link = 4 // .dynstr
		}
		if wide {
			_, _ = binary.Encode(dst, bo, elf.Section64{Link: link, Name: nameOff, Type: uint32(typ), Off: uint64(off), Size: uint64(n),
				Addralign: uint64(align), Entsize: uint64(entsize)})
		} else {
			_, _ = binary.Encode(dst, bo, elf.Section32{Link: link, Name: nameOff, Type: uint32(typ), Off: off, Size: n,
				Addralign: align, Entsize: entsize})
		}
	}
	off := uint32(len(data))
	if c.Loader != "" && p != c.Loader {
		data = append(append(data, c.Loader...), 0)
		prog(0, elf.PT_INTERP, off, uint32(len(data))-off, 1)
		section(1, ".interp", elf.SHT_PROGBITS, off, 1, 0)
	}
	prog(1, elf.PT_LOAD, 0, size, 4096)
	for len(data)%8 != 0 {
		data = append(data, 0)
	}
	off = uint32(len(data))
	var flags uint32
	if bo.Uint16(data[16:]) == uint16(elf.ET_DYN) {
		flags = uint32(elf.DF_1_PIE)
	}
	word := uint32(4)
	if wide {
		word = 8
	}
	for _, v := range []uint32{uint32(elf.DT_FLAGS_1), flags, 0, 0} {
		if wide {
			data = bo.AppendUint64(data, uint64(v))
		} else {
			data = bo.AppendUint32(data, v)
		}
	}
	prog(2, elf.PT_DYNAMIC, off, 4*word, word)
	section(2, ".dynamic", elf.SHT_DYNAMIC, off, word, 2*word)

	off = uint32(len(data))
	note := func(name string, typ uint32, desc []byte) {
		data = bo.AppendUint32(data, uint32(len(name)+1))
		data = bo.AppendUint32(data, uint32(len(desc)))
		data = bo.AppendUint32(data, typ)
		data = append(append(data, name...), 0)
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
		data = append(data, desc...)
	}
	if c.NoteOS != "" {
		note(c.NoteOS, 1, bo.AppendUint32(nil, c.OSVersion))
	}
	// Include the guest ABI so two builds of the same command have distinct IDs.
	id := sha1.Sum([]byte(string(c.Header) + c.Loader + "\x00" + p)) //nolint:gosec // ELF build ID.
	note("GNU", 3, id[:])
	if v := c.LinuxVersion; v != [3]uint32{} {
		var abi []byte
		for _, n := range []uint32{0, v[0], v[1], v[2]} {
			abi = bo.AppendUint32(abi, n)
		}
		note("GNU", 1, abi)
	}
	prog(3, elf.PT_NOTE, off, uint32(len(data))-off, 4)
	section(3, ".note", elf.SHT_NOTE, off, 4, 0)
	off = uint32(len(data))
	data = append(data, 0)
	data = append(data, path.Base(p)...)
	data = append(data, 0)
	section(4, ".dynstr", elf.SHT_STRTAB, off, 1, 0)
	off = uint32(len(data))
	data = append(data, names...)
	data = append(data, ".shstrtab\x00"...)
	section(shnum-1, ".shstrtab", elf.SHT_STRTAB, off, 1, 0)
	return data
}

// ELFHeader builds a 64-byte synthetic ELF header matching class, endian,
// object type (ET_EXEC or ET_DYN), and machine architecture, with valid
// e_version, architecture e_flags, and header/section entry sizes so probes
// such as `cat /proc/self/exe` or `dd bs=52 count=1 if=/bin/echo` parse it as
// an authentic binary.
func ELFHeader(class elf.Class, endian elf.Data, typ elf.Type, machine elf.Machine) []byte {
	hdr := make([]byte, 64)
	copy(hdr, "\x7fELF")
	hdr[4] = byte(class)
	hdr[5] = byte(endian)
	hdr[6] = byte(elf.EV_CURRENT)

	var bo binary.ByteOrder = binary.LittleEndian
	if endian == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	bo.PutUint16(hdr[16:18], uint16(typ))
	bo.PutUint16(hdr[18:20], uint16(machine))
	bo.PutUint32(hdr[20:24], uint32(elf.EV_CURRENT))

	var flags uint32
	switch machine {
	case elf.EM_ARM:
		flags = 0x05000000 // EF_ARM_EABI_VER5
	case elf.EM_MIPS:
		flags = 0x70001001 // EF_MIPS_ARCH_32R2 | EF_MIPS_CPIC | EF_MIPS_NOREORDER
	case elf.EM_RISCV:
		flags = 0x00000005 // EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE
	case elf.EM_LOONGARCH:
		flags = 0x00000043 // EF_LOONGARCH_ABI_DOUBLE_FLOAT | EF_LOONGARCH_OBJABI_V1
	default:
	}
	if class == elf.ELFCLASS64 {
		bo.PutUint32(hdr[48:52], flags)
		bo.PutUint16(hdr[52:54], 64) // e_ehsize
		bo.PutUint16(hdr[54:56], 56) // e_phentsize
		bo.PutUint16(hdr[58:60], 64) // e_shentsize
	} else {
		bo.PutUint32(hdr[36:40], flags)
		bo.PutUint16(hdr[40:42], 52) // e_ehsize
		bo.PutUint16(hdr[42:44], 32) // e_phentsize
		bo.PutUint16(hdr[46:48], 40) // e_shentsize
	}
	return hdr
}

// PaddedReader implements io.ReaderAt with an ELF header prefix followed by
// zero bytes up to Size, avoiding RAM allocation for synthetic binaries.
type PaddedReader struct {
	Header []byte
	Size   int64
}

// ReadAt implements io.ReaderAt.
func (r *PaddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if off >= r.Size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.Size-off))
	copied := 0
	if off < int64(len(r.Header)) {
		copied = copy(p[:n], r.Header[off:])
	}
	clear(p[copied:n])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
