package windows11

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestErrorMessages has COMMAND.COM and cmd.exe refuse the same commands.
func TestErrorMessages(t *testing.T) {
	t.Parallel()
	dos, err := NewWin311(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	win95, err := NewWin95(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	modern, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	const unknown = "Bad command or file name\r\n"
	for _, tc := range []struct{ cmd, dos, win95, nt string }{
		{`cd \nosuch`, "Invalid directory\r\n", "Invalid directory\r\n", "The system cannot find the path specified.\r\n"},
		{`type nosuch.txt`, "File not found - NOSUCH.TXT\r\n", "File not found - NOSUCH.TXT\r\n", "The system cannot find the file specified.\r\n"},
		{`echo x > \nosuch\a.txt`, "File creation error\r\n", "File creation error\r\n", "The system cannot find the path specified.\r\n"},
		{`del \nosuch.txt`, "File not found\r\n", "File not found\r\n", "Could Not Find C:\\nosuch.txt\r\n"},
		{
			`rd \nosuch`, "Invalid path, not directory,\r\nor directory not empty\r\n", "Invalid path, not directory,\r\nor directory not empty\r\n",
			"The system cannot find the file specified.\r\n",
		},
		{`md \windows`, "Directory already exists\r\n", "Directory already exists\r\n", "A subdirectory or file \\windows already exists.\r\n"},
		{`q:`, "Invalid drive specification\r\n", "Invalid drive specification\r\n", "The system cannot find the drive specified.\r\n"},
		{`start x.exe`, unknown, "", ""},
		{`findstr x y`, unknown, unknown, ""},
		{`ssh 192.0.2.1`, unknown, unknown, "ssh: connect to host: Network is unreachable\r\n"},
	} {
		for e, want := range map[*Env]string{dos: tc.dos, win95: tc.win95, modern: tc.nt} {
			var out bytes.Buffer
			s := e.newCmdSession(&vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}, "", nil)
			s.execLine(t.Context(), tc.cmd, strings.NewReader(""), &out, &out)
			if got := out.String(); got != want {
				t.Errorf("%s: %s prints %q, want %q", e.Info().Name, tc.cmd, got, want)
			}
		}
	}
}
