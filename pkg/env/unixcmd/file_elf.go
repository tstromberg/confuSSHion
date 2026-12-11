package unixcmd

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // an ELF build ID is a SHA-1 by convention, not for security
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
)

// The ELF description is two halves, as in libmagic: the magic/Magdir/elf
// rules name the class, type, and machine; readelf.c then walks the program
// and section headers for linkage, notes, and symbols. Both are ported
// faithfully, release by release, so that an uploaded binary is described
// as the persona's own file(1) would describe it.

// elfMagic is the magic/Magdir/elf verdict. exec is the file's execute
// bits as readelf left them, which ${x?pie executable:shared object} tests.
func (c FileConfig) elfMagic(h []byte, exec bool) string {
	if c.Release < 532 {
		return elfMagic503(h)
	}
	var d fileDesc
	d.add("ELF")
	switch h[4] {
	case 0:
		d.add("invalid class")
	case 1:
		d.add("32-bit")
	case 2:
		d.add("64-bit")
	default:
	}
	switch h[5] {
	case 0:
		d.add("invalid byte order")
	case 1:
		d.add("LSB")
		c.elfLE(&d, h, binary.LittleEndian, exec)
	case 2:
		d.add("MSB")
		c.elfLE(&d, h, binary.BigEndian, exec)
	default:
	}
	d.add(elfOSABI(c.Release, h[7]))
	return d.String()
}

// elfLE is the elf-le subroutine, which big-endian objects use byte-swapped.
func (c FileConfig) elfLE(desc *fileDesc, h []byte, bo binary.ByteOrder, exec bool) {
	rel := c.Release
	typ := bo.Uint16(h[16:])
	switch typ {
	case 0:
		desc.add("no file type,")
	case 1:
		desc.add("relocatable,")
	case 2:
		desc.add("executable,")
	case 3:
		if rel >= 535 && exec {
			desc.add("pie executable,")
		} else {
			desc.add("shared object,")
		}
	case 4:
		if rel >= 535 {
			desc.add("core file,")
		} else {
			desc.add("core file")
		}
	default:
	}
	mach := bo.Uint16(h[18:])
	if rel >= 535 && h[7] == 202 && typ == 0xfe01 {
		desc.add("executable,")
	}
	if typ&0xff00 != 0 {
		switch {
		case rel < 545 || mach != 8:
			desc.add("processor-specific,")
		case typ == 0xff80:
			desc.add("PlayStation 2 IOP module,")
		default:
			desc.add("processor-specific,")
		}
	}

	flagsAt := 36
	if h[4] == 2 {
		flagsAt = 48
	}
	flags := bo.Uint32(h[flagsAt:])
	flags36 := bo.Uint32(h[36:])
	switch mach {
	case 8, 10:
		desc.add("MIPS,")
		if h[4] == 1 && flags36&0x20 != 0 {
			desc.add("N32")
		}
		if mach == 10 {
			desc.add("MIPS (deprecated),")
		} else if h[4] == 1 || h[4] == 2 {
			desc.add(elfMIPSArch(flags))
		}
	default:
		name, ok := elfMachines[mach]
		for _, older := range elfMachinesBefore {
			if rel <= older.rel {
				if n, changed := older.names[mach]; changed {
					name, ok = n, n != ""
				}
			}
		}
		if !ok {
			desc.add(fmt.Sprintf("*unknown arch 0x%x*", mach))
			break
		}
		desc.add(name)
		c.elfMachineDetail(desc, h, bo, mach, flags)
	}

	switch bo.Uint32(h[20:]) {
	case 0:
		desc.add("invalid version")
	case 1:
		desc.add("version 1")
	default:
	}
}

// elfMachineDetail is the flag decoding magic does under some machines.
func (c FileConfig) elfMachineDetail(d *fileDesc, h []byte, bo binary.ByteOrder, mach uint16, flags uint32) {
	flags36 := bo.Uint32(h[36:])
	switch mach {
	case 4: // m68k
		if h[4] == 1 {
			if flags36&0x01000000 != 0 {
				d.add("68000,")
			}
			if flags36&0x00810000 != 0 {
				d.add("CPU32,")
			}
			if flags36 == 0 {
				d.add("68020,")
			}
		}
	case 15: // PA-RISC
		if h[4] == 1 || h[4] == 2 {
			c.elfPARISC(d, h, bo)
		}
	case 18, 43: // SPARC32PLUS, SPARC V9
		if (mach == 18 && h[4] == 1) || (mach == 43 && h[4] == 2) {
			elfSPARC(d, flags)
		}
	case 21: // PowerPC64
		if c.Release >= 545 {
			switch bo.Uint32(h[48:]) {
			case 0:
				d.add("Unspecified or Power ELF V1 ABI,")
			case 1:
				d.add("Power ELF V1 ABI,")
			case 2:
				d.add("OpenPOWER ELF V2 ABI,")
			default:
			}
		}
	case 40: // ARM
		if h[4] == 1 {
			switch flags36 & 0xff000000 {
			case 0x04000000:
				d.add("EABI4")
			case 0x05000000:
				d.add("EABI5")
			default:
			}
			if flags36&0x00800000 != 0 {
				d.add("BE8")
			}
			if flags36&0x00400000 != 0 {
				d.add("LE8")
			}
		}
	case 243: // RISC-V
		if c.Release >= 545 && (h[4] == 1 || h[4] == 2) {
			if flags&1 != 0 {
				d.add("RVC,")
			}
			if flags&8 != 0 {
				d.add("RVE,")
			}
			d.add([4]string{"soft-float ABI,", "single-float ABI,", "double-float ABI,", "quad-float ABI,"}[flags>>1&3])
		}
	default:
	}
}

// elfPARISC is the PA-RISC version and LP64 flag.
func (c FileConfig) elfPARISC(d *fileDesc, h []byte, bo binary.ByteOrder) {
	off := 36
	if h[4] == 2 {
		off = 48
	}
	switch v := bo.Uint16(h[off+2:]); {
	case v == 0x020b && c.Release >= 535:
		d.add("1.0")
	case v == 0x0210 && c.Release >= 535:
		d.add("1.1")
	case v == 0x0214:
		d.add("2.0")
	default:
	}
	if bo.Uint16(h[off:])&0x0008 != 0 {
		d.add("(LP64)")
	}
}

// elfSPARC is the SPARC extensions a V8+ or V9 object requires, and its
// memory model.
func elfSPARC(d *fileDesc, flags uint32) {
	switch flags & 0x00ffff00 {
	case 0x100:
		d.add("V8+ Required,")
	case 0x200:
		d.add("Sun UltraSPARC1 Extensions Required,")
	case 0x400:
		d.add("HaL R1 Extensions Required,")
	case 0x800:
		d.add("Sun UltraSPARC3 Extensions Required,")
	default:
	}
	switch flags & 3 {
	case 0:
		d.add("total store ordering,")
	case 1:
		d.add("partial store ordering,")
	case 2:
		d.add("relaxed memory ordering,")
	default:
	}
}

func elfMIPSArch(flags uint32) string {
	arches := []string{
		"MIPS-I", "MIPS-II", "MIPS-III", "MIPS-IV", "MIPS-V", "MIPS32", "MIPS64",
		"MIPS32 rel2", "MIPS64 rel2", "MIPS32 rel6", "MIPS64 rel6",
	}
	if i := int(flags >> 28); i < len(arches) {
		return arches[i]
	}
	return ""
}

func elfOSABI(rel int, abi byte) string {
	names := map[byte]string{
		0: "(SYSV)", 1: "(HP-UX)", 2: "(NetBSD)", 3: "(GNU/Linux)", 4: "(GNU/Hurd)", 5: "(86Open)",
		6: "(Solaris)", 7: "(Monterey)", 8: "(IRIX)", 9: "(FreeBSD)", 10: "(Tru64)",
		11: "(Novell Modesto)", 12: "(OpenBSD)", 97: "(ARM)", 255: "(embedded)",
	}
	if rel >= 532 {
		names[13], names[14], names[15] = "(OpenVMS)", "(HP NonStop Kernel)", "(AROS Research Operating System)"
		names[16], names[17] = "(FenixOS)", "(Nuxi CloudABI)"
	}
	if rel >= 535 {
		names[202] = "(Cafe OS)"
	}
	if rel >= 546 {
		names[102] = "(Cell LV2)"
	}
	return names[abi]
}

// elfMagic503 is file 5.03's ELF magic, which kept separate little- and
// big-endian rules.
func elfMagic503(hdr []byte) string {
	var desc fileDesc
	desc.add("ELF")
	switch hdr[4] {
	case 0:
		desc.add("invalid class")
	case 1:
		desc.add("32-bit")
	case 2:
		desc.add("64-bit")
	default:
	}
	var bo binary.ByteOrder = binary.LittleEndian
	names := elfMachines503LSB
	core := "core file"
	switch hdr[5] {
	case 0:
		desc.add("invalid byte order")
	case 1:
		desc.add("LSB")
	case 2:
		desc.add("MSB")
		bo, names, core = binary.BigEndian, elfMachines503MSB, "core file,"
	default:
	}
	if hdr[5] == 1 || hdr[5] == 2 {
		typ := bo.Uint16(hdr[16:])
		if typ < 5 {
			desc.add([]string{"no file type,", "relocatable,", "executable,", "shared object,", core}[typ])
		}
		if typ&0xff00 != 0 {
			desc.add("processor-specific,")
		}
		mach := bo.Uint16(hdr[18:])
		flags36 := bo.Uint32(hdr[36:])
		desc.add(names[mach])
		switch mach {
		case 4:
			suffix := ","
			if hdr[5] == 1 {
				suffix = " - invalid byte order,"
			}
			if flags36&0x01000000 != 0 {
				desc.add("68000" + suffix)
			}
			if flags36&0x00810000 != 0 {
				desc.add("CPU32" + suffix)
			}
			if flags36 == 0 {
				desc.add("68020" + suffix)
			}
		case 8, 10:
			if flags36&0x20 != 0 {
				desc.add("N32")
			}
			if mach == 8 && (hdr[4] == 1 || hdr[4] == 2) {
				off := 36
				if hdr[4] == 2 {
					off = 48
				}
				if arch := elfMIPSArch(bo.Uint32(hdr[off:])); !strings.Contains(arch, "rel6") {
					desc.add(arch)
				}
			}
		default:
		}
		switch bo.Uint32(hdr[20:]) {
		case 0:
			desc.add("invalid version")
		case 1:
			desc.add("version 1")
		default:
		}
		if flags36 == 1 {
			desc.add("MathCoPro/FPU/MAU Required")
		}
	}
	if hdr[4] < 0x80 && hdr[8] != 0 {
		end := bytes.IndexByte(hdr[8:16], 0)
		if end < 0 {
			end = 8
		}
		desc.add("(" + string(hdr[8:8+end]) + ")")
	} else if hdr[8] == 0 {
		desc.add(elfOSABI(503, hdr[7]))
	}
	return desc.String()
}

// elfReader is file_tryelf: what readelf.c adds after the magic, and the
// execute bits it leaves for the magic to test.
type elfReader struct {
	bo        binary.ByteOrder
	interp    string
	out       fileDesc
	in        fileInput
	rel       int
	notes     int // donote calls left: elf_notes_max
	needCount int
	machine   uint16
	exec      bool
	didOS     bool
	didBuild  bool
	failed    bool // a read error: before 5.45, file_badread drops readelf's text
	class64   bool
	dynamic   bool
	pie       bool
}

const (
	elfPTDynamic = 2
	elfPTInterp  = 3
	elfPTNote    = 4
)

// readELF runs file_tryelf over in. hdr is a copy of the ELF header for the
// magic to read, which a stub rewrites to match what it stands for. It
// returns readelf's text and the
// execute bits for ${x?...}.
func (c FileConfig) readELF(in fileInput, hdr []byte) (string, bool) {
	h := in.data
	exec := in.mode&0o111 != 0
	if h[4] != 1 && h[4] != 2 {
		return fmt.Sprintf(", unknown class %d", h[4]), exec
	}
	r := &elfReader{in: in, rel: c.Release, notes: 256, exec: exec, class64: h[4] == 2, bo: binary.BigEndian}
	if h[5] == 1 {
		r.bo = binary.LittleEndian
	}
	ehsize := 52
	if r.class64 {
		ehsize = 64
	}
	if in.base && len(h) >= ehsize && r.stub(h, ehsize) {
		if s, ok := c.stubELF(r, hdr); ok {
			return s, r.exec
		}
	}
	if len(h) <= ehsize {
		return "", exec
	}
	r.machine = r.bo.Uint16(h[18:])
	var phoff, shoff uint64
	if r.class64 {
		phoff, shoff = r.bo.Uint64(h[32:]), r.bo.Uint64(h[40:])
	} else {
		phoff, shoff = uint64(r.bo.Uint32(h[28:])), uint64(r.bo.Uint32(h[32:]))
	}
	at := ehsize - 10 // e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
	phentsize, phnum := r.bo.Uint16(h[at:]), r.bo.Uint16(h[at+2:])
	shentsize, shnum, shstrndx := r.bo.Uint16(h[at+4:]), r.bo.Uint16(h[at+6:]), r.bo.Uint16(h[at+8:])

	switch r.bo.Uint16(h[16:]) {
	case uint16(elf.ET_EXEC), uint16(elf.ET_DYN):
		if phnum > 2048 {
			return fmt.Sprintf(", too many program (%d)", phnum), exec
		}
		if shnum > 32768 {
			return fmt.Sprintf(", too many section (%d)", shnum), exec
		}
		//nolint:gosec // as libmagic's off_t cast; readAt refuses a negative offset
		r.programHeaders(int64(phoff), int(phnum), int(phentsize), int(shnum))
		if r.failed {
			return "", r.exec
		}
		fallthrough
	case uint16(elf.ET_REL):
		if shnum > 32768 {
			return fmt.Sprintf(", too many section (%d)", shnum), exec
		}
		//nolint:gosec // as libmagic's off_t cast; readAt refuses a negative offset
		r.sectionHeaders(int64(shoff), int(shnum), int(shentsize), int(shstrndx))
	default:
	}
	if r.failed {
		return "", r.exec
	}
	return r.out.String(), r.exec
}

func (r *elfReader) printf(format string, a ...any) {
	r.out.b = fmt.Appendf(r.out.b, format, a...)
}

// readFail reports a short read, as 5.45 and later do, or as file_badread
// did before them by discarding readelf's text. It reports whether to stop.
func (r *elfReader) readFail(format string, off int64) {
	if r.rel < 545 {
		r.failed = true
		return
	}
	r.printf(format, off)
}

func (r *elfReader) word(b []byte, at int) uint64 {
	if r.class64 {
		return r.bo.Uint64(b[at:])
	}
	return uint64(r.bo.Uint32(b[at:]))
}

// programHeaders is dophn_exec.
func (r *elfReader) programHeaders(off int64, num, size, shnum int) {
	if num == 0 {
		if r.rel >= 535 {
			r.printf(", no program header")
			return
		}
	}
	phsize := 32
	if r.class64 {
		phsize = 56
	}
	if size != phsize {
		r.printf(", corrupted program header size")
		return
	}
	for ; num > 0; num-- {
		ph := r.in.readAt(off, phsize)
		if len(ph) < phsize {
			r.readFail(", can't read elf program headers at %d", off)
			return
		}
		off += int64(size)
		typ := r.bo.Uint32(ph)
		var offset, filesz, align uint64
		if r.class64 {
			offset, filesz, align = r.bo.Uint64(ph[8:]), r.bo.Uint64(ph[32:]), r.bo.Uint64(ph[48:])
		} else {
			offset, filesz, align = uint64(r.bo.Uint32(ph[4:])), uint64(r.bo.Uint32(ph[16:])), uint64(r.bo.Uint32(ph[28:]))
		}
		noteAlign := uint64(4)
		switch typ {
		case elfPTDynamic, elfPTInterp:
		case elfPTNote:
			if shnum != 0 {
				continue
			}
			if align&0x80000000 != 0 || align < 4 {
				r.printf(", invalid note alignment %#x", align)
			} else {
				noteAlign = align
			}
		default:
			continue
		}
		buf := r.in.readAt(int64(offset), int(min(filesz, 8192))) //nolint:gosec // offsets beyond the file read nothing
		switch typ {
		case elfPTDynamic:
			r.dynamic = true
			if r.rel >= 539 {
				r.exec = false
			}
			if r.rel >= 535 {
				r.dynamicSection(buf)
			}
		case elfPTInterp:
			r.needCount++
			if len(buf) > 0 && buf[0] != 0 {
				s := buf[:len(buf)-1]
				if i := bytes.IndexByte(s, 0); i >= 0 {
					s = s[:i]
				}
				r.interp = fileCopyStr(s, 127)
			} else {
				r.interp = "*empty*"
			}
		case elfPTNote:
			r.noteSection(buf, int(noteAlign))
		default:
		}
	}
	style := "statically"
	switch {
	case r.dynamic && r.rel >= 545 && r.pie && r.needCount == 0:
		style = "static-pie"
	case r.dynamic:
		style = "dynamically"
	default:
	}
	if r.rel < 532 {
		uses := ""
		if r.interp != "" {
			uses = " (uses shared libs)"
		}
		r.printf(", %s linked%s", style, uses)
		return
	}
	r.printf(", %s linked", style)
	if r.interp != "" {
		r.printf(", interpreter %s", r.interp)
	}
}

// dynamicSection is dodynamic: DT_FLAGS_1 says whether a dynamic object
// is a PIE, and DT_NEEDED entries tell static-pie from dynamic.
func (r *elfReader) dynamicSection(buf []byte) {
	const (
		dtNeeded = 1
		dtFlags1 = 0x6ffffffb
		df1PIE   = 0x08000000
	)
	entsize := 8
	if r.class64 {
		entsize = 16
	}
	for off := 0; off+entsize <= len(buf); off += entsize {
		tag, val := r.word(buf, off), r.word(buf, off+entsize/2)
		switch tag {
		case dtFlags1:
			if r.rel < 539 {
				r.exec = val == df1PIE
				continue
			}
			r.exec = val&df1PIE != 0
			r.pie = r.exec
		case dtNeeded:
			r.needCount++
		default:
		}
	}
}

// sectionHeaders is doshn.
func (r *elfReader) sectionHeaders(off int64, num, size, strtab int) {
	if num == 0 && r.rel >= 535 {
		r.printf(", no section header")
		return
	}
	shsize := 40
	if r.class64 {
		shsize = 64
	}
	if size != shsize {
		r.printf(", corrupted section header size")
		return
	}
	offs := off + int64(size)*int64(strtab)
	sh := r.in.readAt(offs, shsize)
	switch {
	case len(sh) == shsize:
	case r.rel >= 545:
		r.printf(", missing section headers at %d", offs)
		return
	case r.rel >= 532:
		r.printf(", missing section headers")
		return
	default:
		sh = make([]byte, shsize) // 5.03 reads no string table
	}
	shOffset := func(sh []byte) uint64 {
		if r.class64 {
			return r.bo.Uint64(sh[24:])
		}
		return uint64(r.bo.Uint32(sh[16:]))
	}
	shSize := func(sh []byte) uint64 {
		if r.class64 {
			return r.bo.Uint64(sh[32:])
		}
		return uint64(r.bo.Uint32(sh[20:]))
	}
	nameOff := shOffset(sh)
	if r.rel >= 539 && uint64(r.in.size) < nameOff { //nolint:gosec // sizes are not negative
		r.printf(", too large section header offset %d", nameOff)
		return
	}
	stripped, debugInfo := true, false
	for ; num > 0; num-- {
		// readelf reads each name with the header before it, starting
		// from the string table's own: a quirk kept for fidelity.
		if r.rel >= 532 {
			name := r.in.readAt(int64(nameOff)+int64(r.bo.Uint32(sh)), 49) //nolint:gosec // offsets beyond the file read nothing
			if i := bytes.IndexByte(name, 0); i >= 0 {
				name = name[:i]
			}
			if string(name) == ".debug_info" {
				debugInfo, stripped = true, false
			}
		}
		sh = r.in.readAt(off, shsize)
		if len(sh) < shsize {
			r.readFail(", can't read elf section at %d", off)
			return
		}
		off += int64(size)
		typ := r.bo.Uint32(sh[4:])
		offset, sz := shOffset(sh), shSize(sh)
		switch typ {
		case uint32(elf.SHT_SYMTAB):
			stripped = false
			continue
		case uint32(elf.SHT_NOTE):
		default:
			continue
		}
		if offset > uint64(r.in.size) { //nolint:gosec // sizes are not negative
			continue
		}
		if r.rel >= 532 && offset+sz > uint64(r.in.size) { //nolint:gosec // sizes are not negative
			r.printf(", note offset/size %#x+%#x exceeds file size %#x", offset, sz, r.in.size)
			return
		}
		buf := r.in.readAt(int64(offset), int(min(sz, 1<<20))) //nolint:gosec // bounded above
		if uint64(len(buf)) < sz {
			r.readFail(", can't read elf note at %d", int64(offset)) //nolint:gosec // bounded above
			return
		}
		r.noteSection(buf, 4)
	}
	if debugInfo {
		r.printf(", with debug_info")
	}
	if stripped {
		r.printf(", stripped")
	} else {
		r.printf(", not stripped")
	}
}

// noteSection walks the notes in buf, as the loops around donote do.
func (r *elfReader) noteSection(buf []byte, align int) {
	for off := 0; off < len(buf); {
		next := r.note(buf, off, align)
		if next == 0 {
			return
		}
		off = next
	}
}

// note is donote: the OS, build ID, and Go notes a Linux user meets.
func (r *elfReader) note(buf []byte, off, align int) int {
	if r.notes == 0 {
		return 0
	}
	r.notes--
	if off+12 > len(buf) {
		return off + 12
	}
	namesz, descsz, typ := r.bo.Uint32(buf[off:]), r.bo.Uint32(buf[off+4:]), r.bo.Uint32(buf[off+8:])
	off += 12
	if namesz == 0 && descsz == 0 {
		return max(off, len(buf))
	}
	if namesz&0x80000000 != 0 {
		r.printf(", bad note name size %#x", namesz)
		return 0
	}
	if descsz&0x80000000 != 0 {
		r.printf(", bad note description size %#x", descsz)
		return 0
	}
	alignUp := func(v int) int { return (v + align - 1) / align * align }
	noff := off
	doff := alignUp(off + int(namesz))
	if off+int(namesz) > len(buf) {
		return doff
	}
	next := alignUp(doff + int(descsz))
	if doff+int(descsz) > len(buf) {
		return max(next, len(buf))
	}
	name := buf[noff : noff+int(namesz)]
	desc := buf[doff : doff+int(descsz)]
	is := func(want string) bool { return string(name) == want+"\x00" }

	if !r.didOS {
		if s := r.osNote(is, typ, desc); s != "" {
			r.didOS = true
			r.printf("%s", s)
			return next
		}
	}
	if !r.didBuild && r.rel >= 532 && is("GNU") && typ == 3 && descsz >= 4 && descsz <= 20 {
		r.didBuild = true
		kind := map[uint32]string{8: "xxHash", 16: "md5/uuid", 20: "sha1"}[descsz]
		if kind == "" {
			kind = "unknown"
		}
		r.printf(", BuildID[%s]=%s", kind, hex.EncodeToString(desc))
		return next
	}
	if !r.didBuild && r.rel >= 535 && namesz == 4 && bytes.HasPrefix(name, []byte("Go\x00")) && typ == 4 && descsz < 128 {
		r.printf(", Go BuildID=%s", fileCopyStr(desc, 255))
		return next
	}
	return next
}

// osNote is do_os_note.
func (r *elfReader) osNote(is func(string) bool, typ uint32, desc []byte) string {
	u32 := func(i int) uint32 { return r.bo.Uint32(desc[4*i:]) }
	switch {
	case r.rel >= 532 && is("SuSE") && typ == 1 && len(desc) == 2:
		return fmt.Sprintf(", for SuSE %d.%d", desc[0], desc[1])
	case is("GNU") && typ == 1 && len(desc) == 16:
		osName := map[uint32]string{0: "Linux", 1: "Hurd", 2: "Solaris", 3: "kFreeBSD", 4: "kNetBSD"}[u32(0)]
		if osName == "" {
			osName = "<unknown>"
		}
		return fmt.Sprintf(", for GNU/%s %d.%d.%d", osName, int32(u32(1)), int32(u32(2)), int32(u32(3))) //nolint:gosec // printed with %d, as C does
	case is("NetBSD") && typ == 1 && len(desc) == 4:
		return netbsdVersion(u32(0))
	case is("FreeBSD") && typ == 1 && len(desc) == 4:
		return freebsdVersion(u32(0))
	case is("OpenBSD") && typ == 1 && len(desc) == 4:
		return ", for OpenBSD"
	case is("DragonFly") && typ == 1 && len(desc) == 4:
		v := u32(0)
		return fmt.Sprintf(", for DragonFly %d.%d.%d", v/100000, v/10000%10, v%10000)
	default:
		return ""
	}
}

func netbsdVersion(v uint32) string {
	s := ", for NetBSD"
	if v <= 100000000 {
		return s
	}
	patch, rel, minor, major := v/100%100, v/10000%100, v/1000000%100, v/100000000
	s += fmt.Sprintf(" %d.%d", major, minor)
	if major >= 9 {
		patch += 100 * rel
		rel = 0
	}
	switch {
	case rel == 0 && patch != 0:
		s += fmt.Sprintf(".%d", patch)
	case rel != 0:
		z := (rel - 1) / 26 // releases past Z count on as ZA, ZB, ...
		s += strings.Repeat("Z", int(z))
		rel -= 26 * z
		s += string(rune('A' + rel - 1))
	default:
	}
	return s
}

func freebsdVersion(v uint32) string {
	s := ", for FreeBSD"
	switch {
	case v == 460002:
		return s + " 4.6.2"
	case v < 460100:
		s += fmt.Sprintf(" %d.%d", v/100000, v/10000%10)
		if v/1000%10 > 0 {
			s += fmt.Sprintf(".%d", v/1000%10)
		}
		if v%1000 > 0 || v%100000 == 0 {
			s += fmt.Sprintf(" (%d)", v)
		}
	case v < 500000:
		s += fmt.Sprintf(" %d.%d", v/100000, v/10000%10+v/1000%10)
		if v/100%10 > 0 {
			s += fmt.Sprintf(" (%d)", v)
		} else if v/10%10 > 0 {
			s += fmt.Sprintf(".%d", v/10%10)
		}
	default:
		s += fmt.Sprintf(" %d.%d", v/100000, v/1000%100)
		if v/100%10 > 0 || v%100000/100 == 0 {
			s += fmt.Sprintf(" (%d)", v)
		} else if v/10%10 > 0 {
			s += fmt.Sprintf(".%d", v/10%10)
		}
	}
	return s
}

// fileCopyStr is file_copystr then file_printable: at most n bytes, up to
// a NUL, with unprintable bytes as octal escapes.
func fileCopyStr(b []byte, n int) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	if len(b) > n {
		b = b[:n]
	}
	var s strings.Builder
	for _, c := range b {
		if c < ' ' || c >= 0x7f {
			fmt.Fprintf(&s, "\\%03o", c)
			continue
		}
		s.WriteByte(c)
	}
	return s.String()
}

// stub reports whether h is one of the personas' synthesized binaries: an
// executable's ELF header with neither program nor section headers behind
// it, which stands in for a real distribution binary.
func (r *elfReader) stub(h []byte, ehsize int) bool {
	typ := r.bo.Uint16(h[16:])
	if typ != uint16(elf.ET_EXEC) && typ != uint16(elf.ET_DYN) {
		return false
	}
	phoff, shoff := 28, 32
	if r.class64 {
		phoff, shoff = 32, 40
	}
	return r.word(h, phoff) == 0 && r.word(h, shoff) == 0 &&
		r.bo.Uint16(h[ehsize-8:]) == 0 && r.bo.Uint16(h[ehsize-4:]) == 0
}

// elfDistro is how a distribution's glibc binaries for one architecture
// read: the dynamic loader they name and the kernel their ABI note asks for.
type elfDistro struct {
	loader   string
	gnuLinux string
}

var elfDistros = map[uint16]elfDistro{
	uint16(elf.EM_X86_64):    {"/lib64/ld-linux-x86-64.so.2", "3.2.0"},
	uint16(elf.EM_AARCH64):   {"/lib/ld-linux-aarch64.so.1", "3.7.0"},
	uint16(elf.EM_RISCV):     {"/lib/ld-linux-riscv64-lp64d.so.1", "4.15.0"},
	uint16(elf.EM_LOONGARCH): {"/lib64/ld-linux-loongarch-lp64d.so.1", "5.19.0"},
	uint16(elf.EM_ARM):       {"/lib/ld-linux-armhf.so.3", "3.2.0"},
	uint16(elf.EM_386):       {"/lib/ld-linux.so.2", "2.6.18"},
}

// stubELF describes a synthesized binary as the real one it stands for: a
// stripped, dynamically linked glibc PIE (or, for ET_EXEC, a fixed-address
// executable) with a build ID derived from its path, or a shared library.
// It rewrites h, the header the magic reads, to match: libraries are
// ET_DYN, and glibc's libc, which uses GNU extensions, has the GNU/Linux
// OSABI, an interpreter, and an ABI note.
func (c FileConfig) stubELF(r *elfReader, h []byte) (string, bool) {
	mach := r.bo.Uint16(h[18:])
	d, ok := elfDistros[mach]
	if !ok {
		return "", false
	}
	if c.Loader != "" {
		d.loader = c.Loader
	}
	if c.GNULinux != "" {
		d.gnuLinux = c.GNULinux
	}
	where := r.in.origin
	if where == "" {
		where = r.in.path
	}
	base := path.Base(where)
	library := (strings.HasPrefix(base, "lib") || strings.HasPrefix(base, "ld-")) && strings.Contains(base, ".so")
	libc := base == "libc.so.6" || strings.HasPrefix(base, "libc-2.") && strings.HasSuffix(base, ".so")
	if library {
		r.bo.PutUint16(h[16:], uint16(elf.ET_DYN))
	}
	if libc {
		h[7] = byte(elf.ELFOSABI_LINUX)
	}
	r.exec = r.bo.Uint16(h[16:]) == uint16(elf.ET_DYN) && !library
	sum := sha1.Sum([]byte(where)) //nolint:gosec // see the import
	buildID := ", BuildID[sha1]=" + hex.EncodeToString(sum[:])
	abi := ", for GNU/Linux " + d.gnuLinux

	switch {
	case c.Release < 532:
		if library && !libc {
			return ", dynamically linked, stripped", true
		}
		return ", dynamically linked (uses shared libs)" + abi + ", stripped", true
	case library && !libc:
		return ", dynamically linked" + buildID + ", stripped", true
	case c.Release < 539:
		// Toolchains of this age placed .note.ABI-tag before the build ID.
		return ", dynamically linked, interpreter " + d.loader + abi + buildID + ", stripped", true
	default:
		return ", dynamically linked, interpreter " + d.loader + buildID + abi + ", stripped", true
	}
}
