package busybox

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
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
		{"/dev/full", fs.ModeCharDevice | 0o666, 1, 7},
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

// ELFHeader returns the native executable header for this appliance.
func ELFHeader(class elf.Class, endian elf.Data, machine elf.Machine) []byte {
	return env.ELFHeader(class, endian, elf.ET_EXEC, machine)
}

// PaddedReader is a fixed-length sparse file with a materialized prefix.
type PaddedReader = env.PaddedReader

// CheckELF validates an ELF executable against expected class, endianness, and
// machine architecture, returning, when mismatched, the exec format error BusyBox ash reports
// after its prefix.
func CheckELF(data []byte, arg0 string, class elf.Class, endian elf.Data, machine elf.Machine) string {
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
	return fmt.Sprintf("%s: Exec format error", arg0)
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
