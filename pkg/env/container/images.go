package container

import (
	"archive/zip"
	"bytes"
	"cmp"
	"debug/elf"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// images.zip holds the file trees of a few official images, and what their
// package managers do; hacks/imagetrees makes it.
//
//go:embed images.zip
var imagesZip []byte

var archive = sync.OnceValues(func() (*zip.Reader, error) {
	return zip.NewReader(bytes.NewReader(imagesZip), int64(len(imagesZip)))
})

// The images there is a tree of.
const (
	alpine320 = "alpine320"
	alpine325 = "alpine325"
	busyBox   = "busybox"
	ubuntu    = "ubuntu" // 24.04
	bookworm  = "debian"
	trixie    = "trixie"
	// Amazon Linux 2023, as a container and as an EKS node has it, which are
	// there for amd64 only.
	amazon     = "al2023"
	amazonNode = "al2023-node"
)

// old matches the tags of images with an older Debian than the current.
var old = regexp.MustCompile(`bookworm|bullseye|buster|stretch|oldstable`)

// imageOf returns the image whose tree stands in for ref on arch. Most
// images are built on Debian's unless their tag says otherwise.
func imageOf(ref, arch string) string {
	ref, _, _ = strings.Cut(ref, "@")
	name, tag, _ := strings.Cut(path.Base(ref), ":")
	switch {
	case strings.Contains(name, "busybox"):
		return busyBox
	case name == "alpine" || strings.Contains(name, "alpine") || strings.Contains(tag, "alpine"):
		_, version, _ := strings.Cut(name+":"+tag, "3.")
		end := strings.IndexFunc(version, func(r rune) bool { return r < '0' || r > '9' })
		if end >= 0 {
			version = version[:end]
		}
		if minor, err := strconv.Atoi(version); err == nil && name == "alpine" && minor <= 20 && arch != "loong64" {
			return alpine320
		}
		return alpine325
	case strings.Contains(name, "amazonlinux") && arch == "amd64":
		return amazon
	case arch == "loong64": // it is new to the others
		return trixie
	case name == "ubuntu", strings.Contains(tag, "ubuntu"), strings.Contains(tag, "noble"):
		return ubuntu
	case arch == "riscv64":
		return trixie
	case old.MatchString(tag), name == "debian" && tag != "" && tag[0] >= '0' && tag[0] <= '9' && !strings.HasPrefix(tag, "13"):
		return bookworm
	default:
		return trixie
	}
}

// variant is the name of what the archive has on image's packages for arch.
// That of arm64 is mostly amd64's.
func variant(image, arch string) string {
	if arch == "riscv64" || arch == "loong64" {
		return image + "-" + arch
	}
	return image
}

// machines are the architectures as uname and ELF name them.
var machines = map[string]struct {
	name string
	elf  elf.Machine
}{
	"amd64": {"x86_64", elf.EM_X86_64}, "arm64": {"aarch64", elf.EM_AARCH64},
	"loong64": {"loongarch64", elf.EM_LOONGARCH}, "riscv64": {"riscv64", elf.EM_RISCV},
}

// GoArch returns what Go and container registries call the architecture that
// uname calls machine.
func GoArch(machine string) string {
	for arch, m := range machines {
		if m.name == machine {
			return arch
		}
	}
	return machine
}

func machineOf(arch string) elf.Machine { return machines[arch].elf }

// unpack decodes the JSON file name of the archive into v.
func unpack(name string, v any) error {
	z, err := archive()
	if err != nil {
		return err
	}
	f, err := z.Open(name)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // it is read from memory
	return json.NewDecoder(f).Decode(v)
}

// once remembers the result of load for each name.
type once[T any] struct {
	load func(name string) (T, error)
	m    sync.Map // of func() (T, error), by name
}

func (o *once[T]) get(name string) (T, error) {
	f, _ := o.m.LoadOrStore(name, sync.OnceValues(func() (T, error) { return o.load(name) }))
	return f.(func() (T, error))() //nolint:forcetypeassert // nothing else is stored
}

// trees are the images' files, by architecture and image. They are shared
// and must not be changed.
var trees = once[map[string]*vfs.Node]{load: loadTree}

func loadTree(name string) (map[string]*vfs.Node, error) {
	z, err := archive()
	if err != nil {
		return nil, err
	}
	f, err := z.Open(name + ".tsv")
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // it is read from memory
	rows, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	texts := map[string]string{}
	if err := unpack(name+".json", &texts); err != nil {
		return nil, err
	}
	header := env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, machineOf(path.Dir(name)))
	nodes := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 4096}}
	for line := range strings.Lines(string(rows)) {
		col := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(col) != 7 {
			return nil, fmt.Errorf("%s.tsv: bad line %q", name, line)
		}
		mode, err1 := strconv.ParseUint(col[1], 8, 32)
		size, err2 := strconv.ParseInt(col[4], 10, 64)
		mtime, err3 := strconv.ParseInt(col[5], 10, 64)
		if err := cmp.Or(err1, err2, err3); err != nil {
			return nil, err
		}
		n := &vfs.Node{
			Mode: unixMode(uint32(mode)), Owner: col[2], Group: col[3], Size: size, MTime: time.Unix(mtime, 0).UTC(), Target: col[6],
		}
		switch text, ok := texts[col[0]]; {
		case ok:
			n.Data, n.Size = []byte(text), int64(len(text))
		case n.Mode.IsRegular() && size > 0:
			pad := &env.PaddedReader{Size: size}
			if n.Mode&0o111 != 0 || strings.Contains(col[0], ".so") {
				pad.Header = header
			}
			n.Source = pad
		default:
		}
		nodes[col[0]] = n
	}
	return nodes, nil
}

// unixMode converts a st_mode of a file, directory or symbolic link.
func unixMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	for bit, flag := range map[uint32]fs.FileMode{0o4000: fs.ModeSetuid, 0o2000: fs.ModeSetgid, 0o1000: fs.ModeSticky} {
		if m&bit != 0 {
			mode |= flag
		}
	}
	switch m & 0o170000 {
	case 0o040000:
		mode |= fs.ModeDir
	case 0o120000:
		mode |= fs.ModeSymlink
	default:
	}
	return mode
}

// A program is one a package installs.
func program(p string, size int64, mtime time.Time, arch string) *vfs.Node {
	n := linuxfs.Command(env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, machineOf(arch))).Node(p, mtime)
	if size > 0 {
		n.Size = size
		n.Source = &env.PaddedReader{Header: env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, machineOf(arch)), Size: size}
	}
	return n
}
