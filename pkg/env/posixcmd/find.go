package posixcmd

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type findOpts struct {
	nameRe      *regexp.Regexp
	mountPoints map[string]bool
	fileType    byte
	maxDepth    int
	minDepth    int
	permMode    fs.FileMode
	permAny     bool
	permSet     bool
	empty       bool
	print0      bool
	xdev        bool
}

func cmdFind(_ context.Context, p *shell.Proc) int {
	opts := findOpts{maxDepth: -1}
	var roots []string
	i := 1
	for i < len(p.Args) && !strings.HasPrefix(p.Args[i], "-") && p.Args[i] != "!" && p.Args[i] != "(" {
		roots = append(roots, p.Args[i])
		i++
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	for ; i < len(p.Args); i++ {
		switch p.Args[i] {
		case "-name", "-iname":
			if i+1 >= len(p.Args) {
				p.Errorf("find: missing argument to %s", p.Args[i])
				return 1
			}
			ci := p.Args[i] == "-iname"
			i++
			opts.nameRe = globToRegex(p.Args[i], ci)
		case "-type":
			if i+1 >= len(p.Args) {
				p.Errorf("find: missing argument to -type")
				return 1
			}
			i++
			if p.Args[i] != "" {
				opts.fileType = p.Args[i][0]
			}
		case "-maxdepth":
			if i+1 < len(p.Args) {
				i++
				if n, err := strconv.Atoi(p.Args[i]); err == nil {
					opts.maxDepth = n
				}
			}
		case "-mindepth":
			if i+1 < len(p.Args) {
				i++
				if n, err := strconv.Atoi(p.Args[i]); err == nil {
					opts.minDepth = n
				}
			}
		case "-perm":
			if i+1 < len(p.Args) {
				i++
				raw := p.Args[i]
				if strings.HasPrefix(raw, "-") {
					opts.permAny = true
					raw = raw[1:]
				}
				if m, err := applyModeSpec(0, raw); err == nil {
					opts.permMode = m
					opts.permSet = true
				}
			}
		case "-empty":
			opts.empty = true
		case "-print0":
			opts.print0 = true
		case "-xdev", "-mount":
			opts.xdev = true
		default: // -print and unsupported predicates
		}
	}
	if opts.xdev {
		opts.mountPoints = readFindMountPoints(p.Sh.FS)
	}

	status := 0
	for _, root := range roots {
		abs := p.Abs(root)
		if _, err := p.Sh.FS.Lstat(abs); err != nil {
			p.Errorf("find: stat() error %s: %s", root, vfsErrMsg(err))
			status = 1
			continue
		}
		walkFind(p, root, abs, 0, &opts)
	}
	return status
}

func readFindMountPoints(fsys *vfs.FS) map[string]bool {
	mounts := make(map[string]bool)
	if raw, err := fsys.ReadFile("/proc/mounts"); err == nil {
		for line := range strings.Lines(string(raw)) {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "/") {
				mounts[path.Clean(fields[1])] = true
			}
		}
	}
	if len(mounts) == 0 {
		for _, m := range []string{"/proc", "/sys", "/dev", "/run"} {
			mounts[m] = true
		}
	}
	return mounts
}

func walkFind(p *shell.Proc, display, abs string, depth int, opts *findOpts) {
	node, err := p.Sh.FS.Lstat(abs)
	if err != nil {
		return
	}
	if depth >= opts.minDepth && matchFindNode(p.Sh.FS, abs, path.Base(display), node, opts) {
		if opts.print0 {
			p.Printf("%s\x00", display)
		} else {
			p.Printf("%s\n", display)
		}
	}
	if !node.Mode.IsDir() || (opts.maxDepth >= 0 && depth >= opts.maxDepth) {
		return
	}
	// GNU find -xdev outputs the mountpoint directory itself (if matching),
	// then does not descend into a different filesystem.
	if opts.xdev && depth > 0 && opts.mountPoints[abs] {
		return
	}
	names, err := p.Sh.FS.ReadDir(abs)
	if err != nil {
		return
	}
	for _, name := range names {
		childDisp := display + "/" + name
		if display == "/" {
			childDisp = "/" + name
		}
		walkFind(p, childDisp, path.Join(abs, name), depth+1, opts)
	}
}

func matchFindNode(fsys *vfs.FS, abs, base string, node vfs.Node, opts *findOpts) bool {
	if opts.nameRe != nil && !opts.nameRe.MatchString(base) {
		return false
	}
	if opts.fileType != 0 {
		switch opts.fileType {
		case 'f':
			if !node.Mode.IsRegular() {
				return false
			}
		case 'd':
			if !node.Mode.IsDir() {
				return false
			}
		case 'l':
			if node.Mode&fs.ModeSymlink == 0 {
				return false
			}
		case 'c':
			if node.Mode&fs.ModeCharDevice == 0 {
				return false
			}
		case 'b':
			if node.Mode&fs.ModeDevice == 0 || node.Mode&fs.ModeCharDevice != 0 {
				return false
			}
		default:
			return false
		}
	}
	if opts.permSet {
		const permBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
		have := node.Mode & permBits
		if opts.permAny {
			if have&opts.permMode != opts.permMode {
				return false
			}
		} else if have != opts.permMode {
			return false
		}
	}
	if opts.empty {
		if node.Mode.IsDir() {
			names, err := fsys.ReadDir(abs)
			return err == nil && len(names) == 0
		}
		return node.Mode.IsRegular() && node.Size == 0
	}
	return true
}

func globToRegex(pat string, caseInsensitive bool) *regexp.Regexp {
	var b strings.Builder
	if caseInsensitive {
		b.WriteString("(?i)")
	}
	b.WriteString("^")
	for i := range len(pat) {
		switch pat[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

func cmdFile(_ context.Context, p *shell.Proc) int {
	deref := false
	brief := false
	var files []string
	for _, arg := range p.Args[1:] {
		if arg == "--dereference" {
			deref = true
			continue
		}
		if arg == "--brief" {
			brief = true
			continue
		}
		if len(arg) > 1 && arg[0] == '-' && !strings.HasPrefix(arg, "--") {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'L':
					deref = true
				case 'b':
					brief = true
				default:
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		p.Errorf("usage: file [-bdhL] file ...")
		return 1
	}
	for _, name := range files {
		abs := p.Abs(name)
		var node vfs.Node
		var err error
		if deref {
			node, err = p.Sh.FS.Stat(abs)
		} else {
			node, err = p.Sh.FS.Lstat(abs)
		}
		if err != nil {
			if brief {
				p.Printf("cannot open: %s\n", vfsErrMsg(err))
			} else {
				p.Printf("%s:\tcannot open: %s\n", name, vfsErrMsg(err))
			}
			continue
		}
		desc := describeNode(p.Sh.FS, abs, node)
		if brief {
			p.Printf("%s\n", desc)
		} else {
			p.Printf("%s:\t%s\n", name, desc)
		}
	}
	return 0
}

func describeNode(fsys *vfs.FS, abs string, node vfs.Node) string {
	switch {
	case node.Mode.IsDir():
		return "directory"
	case node.Mode&fs.ModeSymlink != 0:
		return "symbolic link to " + node.Target
	case node.Mode&fs.ModeCharDevice != 0:
		return fmt.Sprintf("character special (%d/%d)", node.Major, node.Minor)
	case node.Mode&fs.ModeDevice != 0:
		return fmt.Sprintf("block special (%d/%d)", node.Major, node.Minor)
	case node.Size == 0:
		return "empty file"
	default:
	}
	// A file held in memory is read in place; one read from its Source, such
	// as a 291 MB synthesized jar, only as far as an ELF's headers need.
	limit := int64(0)
	if node.Data == nil && node.Source != nil {
		limit = maxDescribeBytes
	}
	data, err := fsys.ReadFileLimit(abs, limit)
	if err != nil {
		return "data"
	}
	return describeBytes(data)
}

// maxDescribeBytes bounds what file reads of a file not held in memory.
const maxDescribeBytes = 8 << 20

func describeBytes(data []byte) string {
	switch {
	case len(data) >= 20 && bytes.HasPrefix(data, []byte("\x7fELF")):
		return describeELF(data)
	case bytes.HasPrefix(data, []byte("\x00\x01\x00\x00")) || bytes.HasPrefix(data, []byte("true\x00")):
		return "TrueType font data"
	case bytes.HasPrefix(data, []byte("OTTO")):
		return "OpenType font data"
	case bytes.HasPrefix(data, []byte("wOFF")):
		return "Web Open Font Format (Version 1)"
	case bytes.HasPrefix(data, []byte("wOF2")):
		return "Web Open Font Format (Version 2)"
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return "PNG image data"
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return "JPEG image data"
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		return "GIF image data"
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return "PDF document"
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return "ZIP archive"
	case bytes.HasPrefix(data, []byte("\x1f\x8b")):
		return "gzip compressed data"
	case bytes.HasPrefix(data, []byte("BZh")):
		return "bzip2 compressed data"
	case bytes.HasPrefix(data, []byte("\xfd7zXZ\x00")):
		return "XZ compressed data"
	case bytes.HasPrefix(data, []byte("SQLite format 3\x00")):
		return "SQLite 3.x database"
	case len(data) > 265 && string(data[257:262]) == "ustar":
		return "USTAR tar archive"
	case bytes.HasPrefix(data, []byte("#!")):
		line, _, _ := strings.Cut(string(data[:min(len(data), 128)]), "\n")
		interp := strings.TrimSpace(strings.TrimPrefix(line, "#!"))
		return "executable " + interp + " script"
	default:
		return classifyTextOrData(data)
	}
}

func classifyTextOrData(data []byte) string {
	sample := data[:min(len(data), 8192)]
	hasHigh := false
	for _, b := range sample {
		if b == 0 {
			return "data"
		}
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != '\b' && b != 0x1b {
			return "data"
		}
		if b == 0x7f {
			return "data"
		}
		if b >= 0x80 {
			hasHigh = true
		}
	}
	if hasHigh {
		if utf8.Valid(sample) {
			return "UTF-8 Unicode text"
		}
		return "data"
	}
	trimmed := strings.TrimSpace(strings.ToLower(string(sample[:min(len(sample), 256)])))
	switch {
	case strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html"):
		return "HTML document text"
	case strings.HasPrefix(trimmed, "<?xml"):
		return "XML document text"
	default:
		return "ascii text"
	}
}

func describeELF(data []byte) string {
	var bits string
	switch data[4] {
	case byte(elf.ELFCLASS32):
		bits = "32-bit"
	case byte(elf.ELFCLASS64):
		bits = "64-bit"
	default:
		return "ELF (invalid class)"
	}

	var endian string
	var order binary.ByteOrder
	switch data[5] {
	case byte(elf.ELFDATA2LSB):
		endian = "LSB"
		order = binary.LittleEndian
	case byte(elf.ELFDATA2MSB):
		endian = "MSB"
		order = binary.BigEndian
	default:
		return fmt.Sprintf("ELF %s (invalid byte order)", bits)
	}

	eType := elf.Type(order.Uint16(data[16:18]))
	kind := "executable"
	switch eType {
	case elf.ET_REL:
		kind = "relocatable"
	case elf.ET_DYN:
		kind = "dynamic lib"
	case elf.ET_CORE:
		kind = "core file"
	default:
	}

	machine := elf.Machine(order.Uint16(data[18:20]))
	arch := describeELFMachine(machine, data[4])

	linkage := "dynamically linked"
	if ef, err := elf.NewFile(bytes.NewReader(data)); err == nil {
		if len(ef.Progs) > 0 {
			hasDyn := false
			for _, prog := range ef.Progs {
				if prog.Type == elf.PT_INTERP && eType == elf.ET_DYN {
					kind = "pie executable"
				}
				if prog.Type == elf.PT_INTERP || prog.Type == elf.PT_DYNAMIC {
					hasDyn = true
				}
			}
			if !hasDyn {
				linkage = "statically linked"
			}
		}
		_ = ef.Close() //nolint:errcheck // read-only in-memory reader
	}

	return fmt.Sprintf("ELF %s %s %s %s Version 1, %s", bits, endian, kind, arch, linkage)
}

func describeELFMachine(machine elf.Machine, class byte) string {
	switch machine {
	case elf.EM_SPARC:
		return "SPARC"
	case elf.EM_SPARC32PLUS:
		return "SPARC32PLUS"
	case elf.EM_SPARCV9:
		return "SPARCV9"
	case elf.EM_386:
		return "80386"
	case elf.EM_68K:
		return "Motorola m68k"
	case elf.EM_MIPS:
		if class == byte(elf.ELFCLASS64) {
			return "MIPS64"
		}
		return "MIPS"
	case elf.EM_PARISC:
		return "PA-RISC"
	case elf.EM_PPC:
		return "PowerPC"
	case elf.EM_PPC64:
		return "64-bit PowerPC"
	case elf.EM_S390:
		return "IBM S/390"
	case elf.EM_ARM:
		return "ARM"
	case elf.EM_SH:
		return "Renesas SH"
	case elf.EM_IA_64:
		return "IA-64"
	case elf.EM_X86_64:
		return "AMD64"
	case elf.EM_VAX:
		return "Digital VAX"
	case elf.EM_ARC_COMPACT, elf.EM_ARC_COMPACT2:
		return "ARC Cores"
	case elf.EM_XTENSA:
		return "Tensilica Xtensa"
	case elf.EM_AARCH64:
		return "AArch64"
	case elf.EM_RISCV:
		return "UCB RISC-V"
	case elf.EM_LOONGARCH:
		return "LoongArch"
	case elf.EM_ALPHA:
		return "Alpha"
	default:
		return fmt.Sprintf("unknown arch 0x%x", uint16(machine))
	}
}

func cmdStrings(_ context.Context, p *shell.Proc) int {
	minLen := 4
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-n" && i+1 < len(p.Args):
			i++
			if n, err := strconv.Atoi(p.Args[i]); err == nil && n > 0 {
				minLen = n
			}
		case len(arg) > 1 && arg[0] == '-' && arg[1] >= '1' && arg[1] <= '9':
			if n, err := strconv.Atoi(arg[1:]); err == nil && n > 0 {
				minLen = n
			}
		case strings.HasPrefix(arg, "-"):
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, name := range files {
		var data []byte
		var err error
		if name == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(name))
		}
		if err != nil {
			p.Errorf("strings: %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		var run []byte
		for _, ch := range data {
			if (ch >= 0x20 && ch <= 0x7e) || ch == '\t' {
				run = append(run, ch)
				continue
			}
			if len(run) >= minLen {
				p.Printf("%s\n", string(run))
			}
			run = run[:0]
		}
		if len(run) >= minLen {
			p.Printf("%s\n", string(run))
		}
	}
	return status
}
