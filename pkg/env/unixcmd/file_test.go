package unixcmd

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// fileSamples reads testdata/file_samples.tgz into inputs keyed by name.
func fileSamples(t *testing.T) map[string]fileInput {
	t.Helper()
	f, err := os.Open("testdata/file_samples.tgz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	samples := make(map[string]fileInput)
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		name := path.Base(h.Name)
		samples[name] = fileInput{data: data, size: int64(len(data)), mode: fs.FileMode(h.Mode).Perm(), path: "/tmp/" + name}
	}
	return samples
}

// TestFileMatchesGNU checks each sample against what file-5.48 printed for
// it. Formats this port leaves to the model must be refused, not guessed.
func TestFileMatchesGNU(t *testing.T) {
	samples := fileSamples(t)
	want, err := os.Open("testdata/file_gnu.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer want.Close() //nolint:errcheck // read-only
	delegated := map[string]bool{"pad-msi": true}
	c := FileConfig{Release: 548}
	sc := bufio.NewScanner(want)
	n := 0
	for sc.Scan() {
		name, desc, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			t.Fatalf("bad line %q", sc.Text())
		}
		desc = strings.TrimLeft(desc, " ")
		in, ok := samples[name]
		if !ok {
			t.Errorf("%s: no such sample", name)
			continue
		}
		n++
		got, err := c.content(in)
		if delegated[name] {
			if err == nil {
				t.Errorf("%s: described as %q, want it left to the model", name, got)
			}
			continue
		}
		if err != nil || got != desc {
			t.Errorf("%s:\n got %q (%v)\nwant %q", name, got, err, desc)
		}
	}
	if n < 100 {
		t.Errorf("checked %d samples, want the whole set", n)
	}
}

// fileShell is a shell whose /usr/bin/file runs File(c), over the tree
// testdata/file_fsmagic.sh builds on a real system.
func fileShell(t *testing.T, c FileConfig, extra map[string]*vfs.Node) (*shell.Shell, *strings.Builder) {
	t.Helper()
	nodes := map[string]*vfs.Node{
		"/":               {Mode: fs.ModeDir | 0o755},
		"/dev":            {Mode: fs.ModeDir | 0o755},
		"/dev/null":       {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Major: 1, Minor: 3},
		"/tmp":            {Mode: fs.ModeDir | fs.ModeSticky | 0o777},
		"/tmp/fm":         {Mode: fs.ModeDir | 0o755},
		"/tmp/fm/dir":     {Mode: fs.ModeDir | fs.ModeSetgid | 0o755},
		"/tmp/fm/sticky":  {Mode: fs.ModeDir | fs.ModeSticky | 0o777},
		"/tmp/fm/a.txt":   {Mode: 0o644, Data: []byte("hello\n"), Size: 6},
		"/tmp/fm/empty":   {Mode: 0o644},
		"/tmp/fm/link":    {Mode: fs.ModeSymlink | 0o777, Target: "a.txt"},
		"/tmp/fm/broken":  {Mode: fs.ModeSymlink | 0o777, Target: "missing"},
		"/tmp/fm/up":      {Mode: fs.ModeSymlink | 0o777, Target: "../nowhere/x"},
		"/tmp/fm/suid.sh": {Mode: fs.ModeSetuid | 0o755, Data: []byte("#!/bin/sh\necho\n"), Size: 15},
		"/tmp/fm/fifo":    {Mode: fs.ModeNamedPipe | 0o644},
		"/usr":            {Mode: fs.ModeDir | 0o755},
		"/usr/bin":        {Mode: fs.ModeDir | 0o755},
		"/usr/bin/file":   {Mode: 0o755, Size: 1},
	}
	maps.Copy(nodes, extra)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 100, "/tmp/fm", map[string]string{"PATH": "/usr/bin"})
	var out strings.Builder
	sh.Stdout, sh.Stderr, sh.Stdin = &out, &out, strings.NewReader("hi there\n")
	sh.Cmds = map[string]shell.Command{"/usr/bin/file": File(c)}
	return sh, &out
}

// TestFileCommandMatchesGNU replays testdata/file_fsmagic.sh, whose output
// on nazgul (file-5.48) is testdata/file_fsmagic.txt.
func TestFileCommandMatchesGNU(t *testing.T) {
	script, err := os.ReadFile("testdata/file_fsmagic.sh")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/file_fsmagic.txt")
	if err != nil {
		t.Fatal(err)
	}
	// Replay the part after the tree is built; it is built above.
	_, body, _ := strings.Cut(string(script), "mkfifo fifo\n")
	body, _, _ = strings.Cut(body, "cd /;")
	sh, out := fileShell(t, FileConfig{Release: 548}, nil)
	sh.RunCommand(t.Context(), body)
	if got := out.String(); got != string(want) {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestFileReleases checks what older releases print differently, as their
// sources (readelf.c, encoding.c, is_json.c, and magic/Magdir at the
// FILE5_xx tags) have it.
func TestFileReleases(t *testing.T) {
	samples := fileSamples(t)
	const pieID = "BuildID[sha1]=b1b9bfbbf348846552afb5db2321ba20aef287bb"
	tests := []struct {
		sample string
		want   string
		rel    int
	}{
		{"elf-pie", "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, " + pieID + ", for GNU/Linux 3.2.0, stripped", 546},
		{"elf-pie", "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, " + pieID + ", for GNU/Linux 3.2.0, stripped", 535},
		{"elf-pie", "ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, " + pieID + ", for GNU/Linux 3.2.0, stripped", 532},
		{"elf-pie", "ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked (uses shared libs), for GNU/Linux 3.2.0, stripped", 503},
		{"elf-static-pie", "ELF 64-bit LSB pie executable, x86-64, version 1 (GNU/Linux), dynamically linked, BuildID[sha1]=f8afba721f2f39905dd0cb857ea474720e0605e9, for GNU/Linux 3.2.0, stripped", 539},
		{"elf-i386-static", "ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), statically linked, stripped", 545},
		{"elf-riscv-pie", "ELF 64-bit LSB pie executable, UCB RISC-V, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-riscv64-lp64d.so.1, BuildID[sha1]=01a940b0baaac20f1ec61a419c398b3fea377808, for GNU/Linux 4.15.0, stripped", 539},
		{"elf-go", "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, with debug_info, not stripped", 532},
		{"json.json", "JSON data", 539},
		{"json.json", "ASCII text", 532},
		{"utf8.txt", "UTF-8 Unicode text", 539},
		{"long.txt", "ASCII text, with very long lines", 539},
		{"a.zip", "Zip archive data, at least v2.0 to extract, compression method=deflate", 546},
		{"a.zip", "Zip archive data, at least v2.0 to extract", 539},
		{"hello.xz", "XZ compressed data", 539},
		{"sh.sh", "POSIX shell script text executable", 503},
		{"ascii.txt", "ASCII text", 503},
	}
	for _, tt := range tests {
		got, err := FileConfig{Release: tt.rel}.content(samples[tt.sample])
		if err != nil || got != tt.want {
			t.Errorf("%s at %d:\n got %q (%v)\nwant %q", tt.sample, tt.rel, got, err, tt.want)
		}
	}
}

// TestFileStubs checks that a persona's header-only stand-in binaries read
// as the distribution binaries they stand for, while the same bytes
// uploaded by a user read as what they are.
func TestFileStubs(t *testing.T) {
	stub := fileSamples(t)["stub-x86_64"].data
	sh, out := fileShell(t, FileConfig{Release: 546}, map[string]*vfs.Node{
		"/usr/bin/ls": {Mode: 0o755, Data: stub, Size: int64(len(stub))},
	})
	if err := sh.FS.WriteFile("/tmp/fm/uploaded", stub, 0o755, false); err != nil {
		t.Fatal(err)
	}
	if err := sh.FS.WriteFile("/tmp/fm/copy", stub, 0o755, false); err != nil {
		t.Fatal(err)
	}
	if err := sh.FS.SetOrigin("/tmp/fm/copy", "/usr/bin/ls"); err != nil {
		t.Fatal(err)
	}
	sh.RunCommand(t.Context(), "file -b /usr/bin/ls /tmp/fm/copy /tmp/fm/uploaded")
	distro := "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, " +
		"interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=f02e779d0b359052dc8827ec91eafafe2f730673, " +
		"for GNU/Linux 3.2.0, stripped\n"
	want := distro + distro + "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV)\n"
	if got := out.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestFileStubLibraries checks that stand-in libraries read as shared
// objects whatever header they carry, and that glibc's libc reads as the
// GNU/Linux object with an interpreter that it is.
func TestFileStubLibraries(t *testing.T) {
	i386 := make([]byte, 52) // RedStar's stand-ins are ET_EXEC for every file
	copy(i386, "\x7fELF\x01\x01\x01")
	binary.LittleEndian.PutUint16(i386[16:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(i386[18:], uint16(elf.EM_386))
	binary.LittleEndian.PutUint32(i386[20:], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(i386[40:], 52)
	amd64 := fileSamples(t)["stub-x86_64"].data
	tests := []struct {
		path string
		hdr  []byte
		rel  int
		want string
	}{
		{"/lib/libc-2.12.so", i386, 503, "ELF 32-bit LSB shared object, Intel 80386, version 1 (GNU/Linux), dynamically linked (uses shared libs), for GNU/Linux 2.6.18, stripped"},
		{"/lib/libm-2.12.so", i386, 503, "ELF 32-bit LSB shared object, Intel 80386, version 1 (SYSV), dynamically linked, stripped"},
		{"/lib/ld-2.12.so", i386, 503, "ELF 32-bit LSB shared object, Intel 80386, version 1 (SYSV), dynamically linked, stripped"},
		{"/bin/ls", i386, 503, "ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), dynamically linked (uses shared libs), for GNU/Linux 2.6.18, stripped"},
		{"/usr/lib/x86_64-linux-gnu/libc.so.6", amd64, 546, "ELF 64-bit LSB shared object, x86-64, version 1 (GNU/Linux), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=98e04bd03ac214a37c3916e23c98caec03adca13, for GNU/Linux 3.2.0, stripped"},
		{"/usr/lib64/libc.so.6", amd64, 535, "ELF 64-bit LSB shared object, x86-64, version 1 (GNU/Linux), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=a916673d3586836cf64d642ba99a0144e73c7a20, stripped"},
	}
	for _, tt := range tests {
		in := fileInput{data: tt.hdr, size: int64(len(tt.hdr)), mode: 0o755, path: tt.path, base: true}
		got, err := FileConfig{Release: tt.rel}.content(in)
		if err != nil || got != tt.want {
			t.Errorf("%s at %d:\n got %q (%v)\nwant %q", tt.path, tt.rel, got, err, tt.want)
		}
	}
}
