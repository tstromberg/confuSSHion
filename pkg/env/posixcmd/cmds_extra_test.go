package posixcmd

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestParseCurlArgsCombinedFlags(t *testing.T) {
	o1 := parseCurlArgs([]string{"-LO", "http://113.94.58.151:7431/i"}, "curl/8.14.1")
	if !slices.Equal(o1.outputs, []curlOutput{{remote: true}}) || len(o1.urls) != 1 || o1.urls[0] != "http://113.94.58.151:7431/i" {
		t.Errorf("parseCurlArgs(-LO) = %+v", o1)
	}
	o2 := parseCurlArgs([]string{"-sLo", "/tmp/drop", "http://example.com/a"}, "curl/8.14.1")
	if !o2.silent || !slices.Equal(o2.outputs, []curlOutput{{name: "/tmp/drop"}}) || len(o2.urls) != 1 {
		t.Errorf("parseCurlArgs(-sLo) = %+v", o2)
	}
	o3 := parseCurlArgs([]string{"-sLo/tmp/drop2", "http://example.com/b"}, "curl/8.14.1")
	if !o3.silent || !slices.Equal(o3.outputs, []curlOutput{{name: "/tmp/drop2"}}) || len(o3.urls) != 1 {
		t.Errorf("parseCurlArgs(-sLo/tmp/drop2) = %+v", o3)
	}
	o4 := parseCurlArgs([]string{"--remote-name", "--silent", "http://example.com/c"}, "curl/8.14.1")
	if !slices.Equal(o4.outputs, []curlOutput{{remote: true}}) || !o4.silent || len(o4.urls) != 1 {
		t.Errorf("parseCurlArgs(--remote-name) = %+v", o4)
	}
	o5 := parseCurlArgs([]string{"--output=/tmp/x", "http://example.com/d"}, "curl/8.14.1")
	if !slices.Equal(o5.outputs, []curlOutput{{name: "/tmp/x"}}) || len(o5.urls) != 1 {
		t.Errorf("parseCurlArgs(--output=...) = %+v", o5)
	}
}

func TestNvidiaSMIQueryGPUNameHead(t *testing.T) {
	const gpuName = "NVIDIA RTX PRO 6000 Blackwell Workstation Edition"
	nodes := map[string]*vfs.Node{
		"/":                   {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/dev":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/dev/null":           {Mode: fs.ModeCharDevice | 0o666, Owner: "root", Group: "root"},
		"/usr":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":            {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/nvidia-smi": {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/head":       {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/grep":       {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/awk":        {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatalf("vfs.NewBase: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 1200, "/", map[string]string{"PATH": "/usr/bin"})
	var out, errs strings.Builder
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errs
	sh.Cmds = map[string]shell.Command{
		"/usr/bin/nvidia-smi": NewNvidiaSMICommand(GPUConfig{Name: gpuName}),
		"/usr/bin/head":       cmdHead,
		"/usr/bin/grep":       cmdGrep,
		"/usr/bin/awk":        cmdAwk,
	}
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q %v", p.Path, p.Args)
		return 127
	}

	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{
			cmd:  `nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1`,
			want: gpuName + "\n",
		},
		{
			cmd:  `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`,
			want: gpuName + " \n",
		},
	} {
		out.Reset()
		errs.Reset()
		code := sh.RunCommand(t.Context(), tc.cmd)
		if code != 0 || out.String() != tc.want || errs.Len() != 0 {
			t.Errorf("%q => exit=%d stdout=%q stderr=%q, want exit=0 stdout=%q stderr=\"\"",
				tc.cmd, code, out.String(), errs.String(), tc.want)
		}
	}
}

func TestTrOctalEscapesPreserveZeros(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/tr": {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
	})
	if err != nil {
		t.Fatalf("vfs.NewBase: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 1200, "/", map[string]string{"PATH": "/usr/bin"})
	var out, errs strings.Builder
	in := "6.6.0-28.0.0.34.oe2403\x00loong-srv-01\x0015.235.234.220\n"
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(in), &out, &errs
	sh.Cmds = map[string]shell.Command{"/usr/bin/tr": cmdTr}
	code := sh.RunCommand(t.Context(), `tr -d '\000'`)
	want := "6.6.0-28.0.0.34.oe2403loong-srv-0115.235.234.220\n"
	if code != 0 || out.String() != want || errs.Len() != 0 {
		t.Errorf("tr -d '\\000' => exit=%d stdout=%q stderr=%q, want exit=0 stdout=%q", code, out.String(), errs.String(), want)
	}
}

func TestPkillOpenSSH98SplitSession(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/pkill":   {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/killall": {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
	})
	if err != nil {
		t.Fatalf("vfs.NewBase: %v", err)
	}
	procs := func(p *shell.Proc) []unixcmd.Proc {
		return []unixcmd.Proc{
			{PID: 1, PPID: 0, User: "root", Cmd: "systemd", Args: "/sbin/init"},
			{PID: 912, PPID: 1, User: "root", Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener]"},
			{PID: 1499, PPID: 912, User: "root", Cmd: "sshd-session", Args: "sshd-session: root@pts/0"},
			{PID: 1500, PPID: 1499, User: "root", Cmd: "bash", Args: "-bash"},
			{PID: p.PID, PPID: 1500, User: "root", Cmd: "pkill", Args: "pkill"},
		}
	}
	handler := NewPgrepCommand(procs)
	cases := []struct {
		cmd        string
		wantExited bool
	}{
		{"pkill sshd", true},             // substring matches sshd-session -> drops session
		{"pkill -x sshd", false},         // exact matches listener sshd only -> session survives
		{"killall sshd", false},          // exact matches listener sshd only -> session survives
		{"killall sshd-session", true},   // exact matches sshd-session -> drops session
		{"pkill -0 sshd-session", false}, // signal 0 never kills
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			sh := shell.New(fsys, 1500, "/", map[string]string{"PATH": "/usr/bin"})
			var out, errs strings.Builder
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errs
			sh.Cmds = map[string]shell.Command{
				"/usr/bin/pkill":   handler,
				"/usr/bin/killall": handler,
			}
			code := sh.RunCommand(t.Context(), tc.cmd)
			if code != 0 || sh.Exited != tc.wantExited {
				t.Errorf("%q => rc=%d exited=%v, want rc=0 exited=%v (stderr=%q)", tc.cmd, code, sh.Exited, tc.wantExited, errs.String())
			}
		})
	}
}

func TestTransferErrorWording(t *testing.T) {
	if got := wgetErrorReason("connection timed out"); got != "Connection timed out" {
		t.Errorf("wgetErrorReason(timeout) = %q", got)
	}
	if got := wgetErrorReason("could not resolve host"); got != "Name or service not known" {
		t.Errorf("wgetErrorReason(dns) = %q", got)
	}
	if got := wgetErrorReason("connection refused"); got != "Connection refused" {
		t.Errorf("wgetErrorReason(refused) = %q", got)
	}
	if code, msg := curlConnectError("1.2.3.4", "connection timed out"); code != 28 || !strings.Contains(msg, "Connection timed out") {
		t.Errorf("curlConnectError(timeout) = (%d, %q)", code, msg)
	}
	if code, msg := curlConnectError("bad.invalid", "could not resolve host"); code != 6 || !strings.Contains(msg, "Could not resolve host") {
		t.Errorf("curlConnectError(dns) = (%d, %q)", code, msg)
	}
}

func TestParseCurlArgsValueFlags(t *testing.T) {
	opts := parseCurlArgs([]string{
		"-sfL", "-C", "-", "-Y", "1024", "-y", "30",
		"--retry", "2", "--speed-limit", "1024", "--speed-time", "30",
		"-m8", "-o", "/tmp/out.bin", "https://example.invalid/bin",
	}, "curl/8.10.1")
	if len(opts.urls) != 1 || opts.urls[0] != "https://example.invalid/bin" {
		t.Fatalf("urls = %v, want [https://example.invalid/bin]", opts.urls)
	}
	if !slices.Equal(opts.outputs, []curlOutput{{name: "/tmp/out.bin"}}) || !opts.silent || !opts.failErr {
		t.Errorf("unexpected opts: %+v", opts)
	}
}
