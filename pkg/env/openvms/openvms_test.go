package openvms

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestOpenVMSDCL(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Verify MOTD date does NOT contain literal "JAN" when current month isn't January.
	wantMonth := strings.ToUpper(time.Now().UTC().Add(-6 * time.Hour).Format("Jan"))
	if !strings.Contains(e.MOTD, "-"+wantMonth+"-") {
		t.Errorf("MOTD timestamp month mismatch: %q (want -%s-)", e.MOTD, wantMonth)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
	run := func(cmd string) (code int, stdout, stderr string) {
		var outBuf, errBuf bytes.Buffer
		code = e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/SYS$SYSROOT/SYSMGR", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}

	cases := []struct{ cmd, want string }{
		{"SHOW SYSTEM", "OpenVMS V9.2-3  on node VMSNODE"},
		{"sh users", "OpenVMS User Processes"},
		{"SHOW CPU", "HPE ProLiant DL380 Gen10"},
		{"SHOW MEMORY", "Main Memory (16.00GB)"},
		{"SHOW DEVICE", "DSA0:"},
		{"SHOW DEFAULT", "SYS$SYSROOT:[SYSMGR]"},
		{"DIR", "SYSTARTUP_VMS.COM;1"},
		{"DIR/FULL WELCOME.TXT", "File organization:  Sequential"},
		{"DIR SYS$SYSTEM:", "AUTHORIZE.EXE;1"},
		{"TYPE SYS$MANAGER:SYLOGICALS.COM", "SYS$ANNOUNCE"},
		{"SHOW LICENSE", "OPENVMS-X86-BOE"},
		{"SHOW CLUSTER", "MEMBER"},
		{"SHOW QUEUE", "SYS$BATCH"},
		{"SHOW SYMBOL *", "$STATUS"},
		{`WRITE SYS$OUTPUT F$GETSYI("VERSION")`, "V9.2-3"},
		{`WRITE SYS$OUTPUT F$USER()`, "[000001,000004]"},
		{"@SYSTARTUP_VMS.COM", "Starting TCP/IP Services"},
		{"TYPE WELCOME.TXT", "VSI OpenVMS V9.2-3"},
		{"TCPIP SHOW INTERFACE", "10.92.1.10"},
		{`WRITE SYS$OUTPUT "HELLO VMS"`, "HELLO VMS"},
		{"PIPE SHOW SYSTEM | SEARCH SYS$INPUT SSH", "VSI$SSH_SSHD"},
		{"CREATE/DIR [.SUB]", ""},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 || (tc.want != "" && !strings.Contains(stdout, tc.want)) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}

	// Linux bot commands must produce authentic OpenVMS DCL errors.
	errCases := []struct{ cmd, wantErr string }{
		{"uname -a", "%DCL-W-IVVERB"},
		{"cd ~; chattr -ia .ssh", "%DCL-W-IVVERB"},
		{"echo; echo done", "\\ECHO\\"},
		{"HISTFILE=/dev/null; set +o history", "%DCL-W-IVCHAR"},
		{"set +o history", "%DCL-W-IVKEYW"},
		{"sh -c id", "%DCL-W-IVKEYW"},
		{"SHOW S", "%DCL-W-ABKEYW"},
		{"DELETE WELCOME.TXT", "%DELETE-E-NOVER"},
		{"dir -la", "%DCL-W-PARMDEL"},
	}
	for _, tc := range errCases {
		code, _, stderr := run(tc.cmd)
		if code == 0 || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%q: code=%d stderr=%q wantErr=%q", tc.cmd, code, stderr, tc.wantErr)
		}
	}
}

func TestOpenVMSDiskDeviceAndMonitorConsistency(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Pin BootTime to a non-default hour/minute to verify dynamic SHOW SYSTEM uptime.
	e.BootTime = time.Now().UTC().Add(-(10*24*time.Hour + 5*time.Hour + 33*time.Minute + 12*time.Second))

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
	run := func(cmd string) (code int, stdout, stderr string) {
		var outBuf, errBuf bytes.Buffer
		code = e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/SYS$SYSROOT/SYSMGR", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}

	cases := []struct {
		cmd   string
		wants []string
	}{
		{"SHOW DEVICE", []string{"DSA0:", "Mounted", "VMS923SYS", "48124200", "$1$DKA0:", "ShadowSetMember", "OPA0:", "EWA0:", "TNA0:"}},
		{"SHOW DEVICE DSA0:", []string{"DSA0:", "Mounted", "VMS923SYS", "48124200"}},
		{"SHOW DEVICE DK", []string{"$1$DKA0:", "ShadowSetMember", "VMS923SYS"}},
		{"SHOW DEVICE/MOUNTED", []string{"DSA0:", "$1$DKA0:"}},
		{"SHOW DEVICE/FULL DSA0:", []string{"Total blocks            71132960", "Free blocks             48124200", "ODS-5", "Cluster size                  16", "$1$DKA0:"}},
		{"SHOW DEVICE DSA0:/FULL", []string{"71132960", "48124200", "ODS-5"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","FREEBLOCKS")`, []string{"48124200"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","MAXBLOCK")`, []string{"71132960"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","VOLNAM")`, []string{"VMS923SYS"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","MNT")`, []string{"TRUE"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","DEVNAM")`, []string{"_DSA0:"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","CLUSTER")`, []string{"16"}},
		{`WRITE SYS$OUTPUT F$GETDVI("DSA0:","EXISTS")`, []string{"TRUE"}},
		{`WRITE SYS$OUTPUT F$GETDVI("ZZZ9:","EXISTS")`, []string{"FALSE"}},
		{`WRITE SYS$OUTPUT F$TRNLNM("SYS$SYSDEVICE")`, []string{"DSA0:"}},
		{"MONITOR DISK", []string{"DISK I/O STATISTICS", "DSA0:", "$1$DKA0:", "VMS923SYS"}},
		{"MONITOR IO", []string{"I/O SYSTEM STATISTICS", "Direct I/O Rate", "Buffered I/O Rate"}},
		{"MONITOR SYSTEM", []string{"Free Memory (Pages)", "1642180"}},
		{"SHOW MEMORY", []string{"1642180"}},
		{"SHOW SYSTEM", []string{"Uptime  10 05:33:"}},
		{"SHOW LOGICAL", []string{`"SYS$SYSDEVICE" = "DSA0:"`, `"SYS$DISK"`, `"SYS$SYSROOT"`}},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 {
			t.Errorf("%q failed: code=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		for _, want := range tc.wants {
			if !strings.Contains(stdout, want) {
				t.Errorf("%q stdout missing %q:\n%s", tc.cmd, want, stdout)
			}
		}
	}

	// Verify /MOUNTED excludes non-mounted devices.
	_, mntOut, _ := run("SHOW DEVICE/MOUNTED")
	for _, unwanted := range []string{"OPA0:", "EWA0:", "TNA0:"} {
		if strings.Contains(mntOut, unwanted) {
			t.Errorf("SHOW DEVICE/MOUNTED unexpectedly included %s:\n%s", unwanted, mntOut)
		}
	}

	// Verify unknown device filter fails authentically.
	code, _, stderr := run("SHOW DEVICE ZZZ9:")
	if code == 0 || !strings.Contains(stderr, "%SYSTEM-W-NOSUCHDEV") {
		t.Errorf("SHOW DEVICE ZZZ9: code=%d stderr=%q", code, stderr)
	}
}

func TestOpenVMSDynamicUserAndLoginBanner(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Dynamic LoginBanner reflects passed timestamp (now - 6h27m14s).
	t1 := time.Date(2026, time.July, 15, 18, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, time.November, 3, 14, 15, 0, 0, time.UTC)
	b1 := e.LoginBanner(t1)
	b2 := e.LoginBanner(t2)
	if !strings.Contains(b1, "Welcome to OpenVMS (TM) x86_64 Operating System, Version V9.2-3") || !strings.Contains(b1, "15-JUL-2026 12:02:46") {
		t.Errorf("LoginBanner(t1) = %q", b1)
	}
	if !strings.Contains(b2, "3-NOV-2026 07:47:46") || b1 == b2 {
		t.Errorf("LoginBanner(t2) = %q (expected distinct dynamic timestamp)", b2)
	}

	over := vfs.NewOverlay(nil)
	rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	fsys := &vfs.FS{Base: e.Base, Over: over, User: "CLAUDE", Group: "USERS"}
	home := e.ProvisionUser(rootFS, env.User{Name: "claude"})
	if home != "/DSA0/USERS/CLAUDE" {
		t.Fatalf("ProvisionUser home = %q, want /DSA0/USERS/CLAUDE", home)
	}
	if writeErr := fsys.WriteFile(home+"/NOTES.TXT", []byte("hello\r\n"), 0o644, false); writeErr != nil {
		t.Fatalf("WriteFile: %v", writeErr)
	}

	runAs := func(fs *vfs.FS, h, cmd string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		c := e.RunExec(context.Background(), env.ExecRequest{
			FS: fs, Home: h, Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return c, outBuf.String(), errBuf.String()
	}

	// AUTHORIZE SHOW CLAUDE and AUTHORIZE SHOW * include base users + dynamic CLAUDE.
	code, out, errOut := runAs(fsys, home, "AUTHORIZE SHOW CLAUDE")
	if code != 0 || !strings.Contains(out, "CLAUDE") || !strings.Contains(out, "DSA0:[USERS.CLAUDE]") {
		t.Errorf("AUTHORIZE SHOW CLAUDE => code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runAs(fsys, home, "AUTHORIZE SHOW *")
	if code != 0 {
		t.Fatalf("AUTHORIZE SHOW * => code=%d err=%q", code, errOut)
	}
	for _, want := range []string{"SYSTEM", "OPS", "ADMIN", "TEST", "CLAUDE"} {
		if !strings.Contains(out, want) {
			t.Errorf("AUTHORIZE SHOW * missing %q:\n%s", want, out)
		}
	}

	// F$USER() returns per-user octal UIC (not hardcoded [000200,000200]).
	code, out, errOut = runAs(fsys, home, `WRITE SYS$OUTPUT F$USER()`)
	if code != 0 || !strings.Contains(out, "[000310,000372]") {
		t.Errorf("CLAUDE F$USER() => code=%d out=%q err=%q, want [000310,000372]", code, out, errOut)
	}
	opsFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "OPS", Group: "USERS"}
	code, out, errOut = runAs(opsFS, "/DSA0/USERS/OPS", `WRITE SYS$OUTPUT F$USER()`)
	if code != 0 || !strings.Contains(out, "[000310,000310]") {
		t.Errorf("OPS F$USER() => code=%d out=%q err=%q, want [000310,000310]", code, out, errOut)
	}

	// DIRECTORY/FULL prints actual file owner [CLAUDE], not hardcoded [SYSTEM].
	code, out, errOut = runAs(fsys, home, "DIR/FULL NOTES.TXT")
	if code != 0 || !strings.Contains(out, "Owner:    [CLAUDE]") {
		t.Errorf("DIR/FULL NOTES.TXT => code=%d out=%q err=%q, want Owner:    [CLAUDE]", code, out, errOut)
	}

	// Reconciled WELCOME.TXT matches both authentic banner and VSI OpenVMS V9.2-3.
	code, out, errOut = runAs(fsys, "/SYS$SYSROOT/SYSMGR", "TYPE WELCOME.TXT")
	if code != 0 || !strings.Contains(out, "Welcome to OpenVMS (TM) x86_64 Operating System, Version V9.2-3") || !strings.Contains(out, "VSI OpenVMS V9.2-3") {
		t.Errorf("TYPE WELCOME.TXT => code=%d out=%q err=%q", code, out, errOut)
	}
}
