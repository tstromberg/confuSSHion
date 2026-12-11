package unixcmd

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// dumpShell returns a bash shell with od, xxd and hexdump, and its combined
// stdout and stderr.
func dumpShell(t *testing.T) (*shell.Shell, *strings.Builder) {
	t.Helper()
	nodes := map[string]*vfs.Node{
		"/":        {Mode: fs.ModeDir | 0o755},
		"/tmp":     {Mode: fs.ModeDir | 0o1777},
		"/usr":     {Mode: fs.ModeDir | 0o755},
		"/usr/bin": {Mode: fs.ModeDir | 0o755},
	}
	cmds := map[string]shell.Command{}
	for name, fn := range DumpCommands() {
		nodes["/usr/bin/"+name] = &vfs.Node{Mode: 0o755, Size: 1}
		cmds["/usr/bin/"+name] = fn
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatalf("NewBase: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 100, "/tmp", map[string]string{"PATH": "/usr/bin"})
	var out strings.Builder
	sh.Stdout, sh.Stderr, sh.Stdin = &out, &out, strings.NewReader("")
	sh.Cmds = cmds
	return sh, &out
}

// TestDumpMatchesGNU replays testdata/dump_gnu.sh, which nazgul (CachyOS, GNU
// od 9.12, util-linux hexdump 2.42.4) ran to make testdata/dump_gnu.txt.
func TestDumpMatchesGNU(t *testing.T) {
	script, err := os.ReadFile("testdata/dump_gnu.sh")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/dump_gnu.txt")
	if err != nil {
		t.Fatal(err)
	}
	sh, out := dumpShell(t)
	sh.RunCommand(t.Context(), string(script))
	got, wantLines := strings.Split(out.String(), "\n"), strings.Split(string(want), "\n")
	section := ""
	for i := range max(len(got), len(wantLines)) {
		g, w := "<missing>", "<missing>"
		if i < len(got) {
			g = got[i]
		}
		if i < len(wantLines) {
			w = wantLines[i]
		}
		if strings.HasPrefix(w, "== ") {
			section = w
		}
		if g != w {
			t.Errorf("%s: line %d\n got: %q\nwant: %q", section, i+1, g, w)
			return
		}
	}
}

// TestXxd checks xxd against vim's xxd on the same input as TestDumpMatchesGNU.
func TestXxd(t *testing.T) {
	const setup = `printf 'PK\003\004\024\000\010\000hello world, this is a test\n\377\001' > dump.bin; `
	for _, tt := range []struct{ cmd, want string }{
		{"xxd dump.bin", "" +
			"00000000: 504b 0304 1400 0800 6865 6c6c 6f20 776f  PK......hello wo\n" +
			"00000010: 726c 642c 2074 6869 7320 6973 2061 2074  rld, this is a t\n" +
			"00000020: 6573 740a ff01                           est...\n"},
		{"xxd -p dump.bin", "504b03041400080068656c6c6f20776f726c642c20746869732069732061\n20746573740aff01\n"},
		{"xxd -i dump.bin", "" +
			"unsigned char dump_bin[] = {\n" +
			"  0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x08, 0x00, 0x68, 0x65, 0x6c, 0x6c,\n" +
			"  0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x2c, 0x20, 0x74, 0x68, 0x69,\n" +
			"  0x73, 0x20, 0x69, 0x73, 0x20, 0x61, 0x20, 0x74, 0x65, 0x73, 0x74, 0x0a,\n" +
			"  0xff, 0x01\n" +
			"};\n" +
			"unsigned int dump_bin_len = 38;\n"},
		{"xxd -i -l 14 < dump.bin", "" +
			"  0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x08, 0x00, 0x68, 0x65, 0x6c, 0x6c,\n" +
			"  0x6f, 0x20\n"},
		{"xxd -i -l 1 dump.bin 1st-file.bin; xxd -i 1st-file.bin", "" +
			"unsigned char __1st_file_bin[] = {\n" +
			"  0x75, 0x6e, 0x73, 0x69, 0x67, 0x6e, 0x65, 0x64, 0x20, 0x63, 0x68, 0x61,\n" +
			"  0x72, 0x20, 0x64, 0x75, 0x6d, 0x70, 0x5f, 0x62, 0x69, 0x6e, 0x5b, 0x5d,\n" +
			"  0x20, 0x3d, 0x20, 0x7b, 0x0a, 0x20, 0x20, 0x30, 0x78, 0x35, 0x30, 0x0a,\n" +
			"  0x7d, 0x3b, 0x0a, 0x75, 0x6e, 0x73, 0x69, 0x67, 0x6e, 0x65, 0x64, 0x20,\n" +
			"  0x69, 0x6e, 0x74, 0x20, 0x64, 0x75, 0x6d, 0x70, 0x5f, 0x62, 0x69, 0x6e,\n" +
			"  0x5f, 0x6c, 0x65, 0x6e, 0x20, 0x3d, 0x20, 0x31, 0x3b, 0x0a\n" +
			"};\n" +
			"unsigned int __1st_file_bin_len = 70;\n"},
		{"xxd -g1 -c8 -l 12 dump.bin", "00000000: 50 4b 03 04 14 00 08 00  PK......\n00000008: 68 65 6c 6c              hell\n"},
		{"xxd -u -s 4 -l 8 dump.bin", "00000004: 1400 0800 6865 6C6C                      ....hell\n"},
		{"printf abc | xxd -p -c 2", "6162\n63\n"},
		{"xxd -c 4 -g 0 -l 6 dump.bin", "00000000: 504b0304  PK..\n00000004: 1400      ..\n"},
		{"xxd -b -l 3 dump.bin", "00000000: 01010000 01001011 00000011                             PK.\n"},
		{"xxd -e -l 8 dump.bin", "00000000: 04034b50 00080014                    PK......\n"},
		{"echo 504b0304 | xxd -r -p | xxd", "00000000: 504b 0304                                PK..\n"},
		{"printf '00000000: 504b 0304 1400  PK....\\n' | xxd -r | xxd", "00000000: 504b 0304 1400                           PK....\n"},
		{"echo 7f454c46 | xxd -r -p - out.bin; xxd out.bin", "00000000: 7f45 4c46                                .ELF\n"},
		{"printf '' | xxd; echo rc=$?", "rc=0\n"},
		{"xxd /nonexistent; echo rc=$?", "xxd: /nonexistent: No such file or directory\nrc=2\n"},
		{"xxd -v; echo rc=$?", "xxd 2023-10-25 by Juergen Weigert et al.\nrc=0\n"},
		{"xxd -h; echo rc=$?", xxdUsage + "\nrc=1\n"},
		{"xxd ---; echo rc=$?", xxdUsage + "\nrc=1\n"},
	} {
		sh, out := dumpShell(t)
		sh.RunCommand(t.Context(), setup+tt.cmd)
		if got := out.String(); got != tt.want {
			t.Errorf("%s\n got: %q\nwant: %q", tt.cmd, got, tt.want)
		}
	}
}
