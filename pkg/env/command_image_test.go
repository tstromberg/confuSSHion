package env

import (
	"bytes"
	"debug/elf"
	"errors"
	"io"
	"testing"
	"time"
)

func TestCommandImage(t *testing.T) {
	for _, tc := range []struct {
		class   elf.Class
		order   elf.Data
		machine elf.Machine
	}{
		{elf.ELFCLASS32, elf.ELFDATA2MSB, elf.EM_SPARC32PLUS},
		{elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_386},
		{elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_AARCH64},
	} {
		t.Run(tc.machine.String(), func(t *testing.T) {
			c := CommandImage{Header: ELFHeader(tc.class, tc.order, elf.ET_EXEC, tc.machine), Loader: "/lib/ld.so.1", Group: "root", Mode: 0o755}
			n := c.Node("/bin/ls", time.Time{})
			f, err := elf.NewFile(n.Source)
			if err != nil {
				t.Fatal(err)
			}
			if f.Machine != tc.machine || f.Class != tc.class || f.Data != tc.order || f.Entry != 0 {
				t.Fatalf("bad header: %+v", f.FileHeader)
			}
			if _, err := f.ImportedLibraries(); err != nil {
				t.Fatal(err)
			}
			interp := f.Section(".interp")
			if interp == nil {
				t.Fatal("missing interpreter")
			}
			if got, err := interp.Data(); err != nil || string(got) != c.Loader+"\x00" {
				t.Fatalf("interpreter: %q, %v", got, err)
			}
			var loaded uint64
			for _, ph := range f.Progs {
				if ph.Type == elf.PT_LOAD {
					loaded += ph.Filesz
				}
				if ph.Flags&elf.PF_X != 0 {
					t.Errorf("executable segment: %+v", ph.ProgHeader)
				}
			}
			if loaded != uint64(n.Size) {
				t.Errorf("load segment length %d, file length %d", loaded, n.Size)
			}
			if !bytes.Equal(c.Header, ELFHeader(tc.class, tc.order, elf.ET_EXEC, tc.machine)) {
				t.Fatal("modified shared header")
			}
		})
	}
}

func TestPaddedReaderBoundaries(t *testing.T) {
	r := PaddedReader{Header: []byte("xyz"), Size: 6}
	buf := []byte("----")
	if n, err := r.ReadAt(buf, 2); err != nil || n != 4 || string(buf) != "z\x00\x00\x00" {
		t.Fatalf("crossing prefix: %d %q %v", n, buf, err)
	}
	if n, err := r.ReadAt(buf, 5); !errors.Is(err, io.EOF) || n != 1 || buf[0] != 0 {
		t.Fatalf("crossing EOF: %d %q %v", n, buf, err)
	}
	if n, err := r.ReadAt(buf, 6); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("at EOF: %d %v", n, err)
	}
}
