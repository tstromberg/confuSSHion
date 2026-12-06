package busybox

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// SeedDevices populates standard character devices (/dev/null, /dev/zero,
// /dev/random, /dev/urandom, /dev/tty, /dev/console) plus mtdCount SPI/NAND
// flash devices (/dev/mtd0..N-1 and /dev/mtdblock0..N-1).
func SeedDevices(nodes map[string]*vfs.Node, now time.Time, mtdCount int) {
	for _, dev := range []struct {
		path         string
		mode         fs.FileMode
		major, minor int
	}{
		{"/dev/null", fs.ModeCharDevice | 0o666, 1, 3},
		{"/dev/zero", fs.ModeCharDevice | 0o666, 1, 5},
		{"/dev/random", fs.ModeCharDevice | 0o666, 1, 8},
		{"/dev/urandom", fs.ModeCharDevice | 0o666, 1, 9},
		{"/dev/tty", fs.ModeCharDevice | 0o666, 5, 0},
		{"/dev/console", fs.ModeCharDevice | 0o600, 5, 1},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | dev.mode, Owner: "root", Group: "root",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}
	for i := range mtdCount {
		nodes[fmt.Sprintf("/dev/mtd%d", i)] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | 0o600, Owner: "root", Group: "root",
			MTime: now, Major: 90, Minor: i * 2,
		}
		nodes[fmt.Sprintf("/dev/mtdblock%d", i)] = &vfs.Node{
			Mode: fs.ModeDevice | 0o600, Owner: "root", Group: "root",
			MTime: now, Major: 31, Minor: i,
		}
	}
}

// SeedSymlinks populates /bin/<applet> -> busybox and /sbin/<applet> -> ../bin/busybox
// symlinks without overwriting existing files.
func SeedSymlinks(nodes map[string]*vfs.Node, now time.Time, binApplets, sbinApplets []string) {
	for _, name := range binApplets {
		p := "/bin/" + name
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{
				Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root",
				MTime: now, Target: "busybox", Size: 7,
			}
		}
	}
	for _, name := range sbinApplets {
		p := "/sbin/" + name
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{
				Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root",
				MTime: now, Target: "../bin/busybox", Size: 14,
			}
		}
	}
}

// ELFHeader returns a 64-byte synthetic ELF header matching class, endian, and
// machine, with valid e_version, architecture e_flags, and e_ehsize so probes
// such as `dd bs=52 count=1 if=/bin/echo` parse it as an authentic ELF binary.
func ELFHeader(class elf.Class, endian elf.Data, machine elf.Machine) []byte {
	hdr := make([]byte, 64)
	copy(hdr, "\x7fELF")
	hdr[4] = byte(class)
	hdr[5] = byte(endian)
	hdr[6] = byte(elf.EV_CURRENT)

	var bo binary.ByteOrder = binary.LittleEndian
	if endian == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	bo.PutUint16(hdr[16:18], uint16(elf.ET_EXEC))
	bo.PutUint16(hdr[18:20], uint16(machine))
	bo.PutUint32(hdr[20:24], uint32(elf.EV_CURRENT))

	var flags uint32
	switch machine {
	case elf.EM_ARM:
		flags = 0x05000000 // EF_ARM_EABI_VER5
	case elf.EM_MIPS:
		flags = 0x70001001 // EF_MIPS_ARCH_32R2 | EF_MIPS_CPIC | EF_MIPS_NOREORDER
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
	if off >= r.Size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.Size-off))
	for i := range n {
		pos := off + int64(i)
		if pos < int64(len(r.Header)) {
			p[i] = r.Header[pos]
		} else {
			p[i] = 0
		}
	}
	if off+int64(n) >= r.Size {
		return n, io.EOF
	}
	return n, nil
}

// CheckELF validates an ELF executable against expected class, endianness, and
// machine architecture, returning an authentic BusyBox exec format error string
// when mismatched.
func CheckELF(data []byte, arg0 string, class elf.Class, endian elf.Data, machine elf.Machine, shellName string) string {
	if len(data) < 20 || string(data[:4]) != "\x7fELF" {
		return ""
	}
	if data[4] == byte(class) && data[5] == byte(endian) {
		var got elf.Machine
		if endian == elf.ELFDATA2MSB {
			got = elf.Machine(binary.BigEndian.Uint16(data[18:20]))
		} else {
			got = elf.Machine(binary.LittleEndian.Uint16(data[18:20]))
		}
		if got == machine {
			return ""
		}
	}
	if shellName == "" {
		shellName = "sh"
	}
	return fmt.Sprintf("%s: %s: Exec format error", shellName, arg0)
}

// ParseUsers parses local accounts from /etc/passwd in nodes.
func ParseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil {
		return nil
	}
	var out []env.User
	for raw := range strings.SplitSeq(string(n.Data), "\n") {
		f := strings.Split(strings.TrimSpace(raw), ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, env.User{
			Name:  f[0],
			Group: "root",
			GECOS: f[4],
			Home:  f[5],
			Shell: f[6],
			UID:   uid,
			GID:   gid,
		})
	}
	return out
}
