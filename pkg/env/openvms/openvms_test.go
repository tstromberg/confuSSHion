package openvms

import (
	"bytes"
	"context"
	"io"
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

func TestOpenVMSAccuracyAuditFixes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
	run := func(cmd string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		c := e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/SYS$SYSROOT/SYSMGR", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return c, outBuf.String(), errBuf.String()
	}

	// 1. Startup/login procedures execute cleanly without DCL errors (including
	//    SYS$STARTUP:APACHE$STARTUP.COM, SET TERMINAL/INQUIRE, SET PROMPT="$ ",
	//    and DCL '-' line continuations).
	for _, proc := range []string{
		"@SYS$MANAGER:SYSTARTUP_VMS.COM",
		"@SYS$STARTUP:APACHE$STARTUP.COM",
		"@SYS$MANAGER:SYLOGIN.COM",
		"@SYS$MANAGER:SYLOGICALS.COM",
		"@SYS$MANAGER:LOGIN.COM",
	} {
		code, _, stderr := run(proc)
		if code != 0 || stderr != "" {
			t.Errorf("%s failed: code=%d stderr=%q", proc, code, stderr)
		}
	}

	// 2. VMS directory spec translation: [DIR] absolute on current device,
	//    [000000] root, [-], [-.SIBLING], concealed logicals with [...].
	sess := e.newDCLSession(fsys, "/DSA0/USERS/OPS")
	if got := vmsToVFS(sess.cwd, "[USERS.ADMIN]", sess.logicals); got != "/DSA0/USERS/ADMIN" {
		t.Errorf("absolute [USERS.ADMIN] = %q, want /DSA0/USERS/ADMIN", got)
	}
	if got := vmsToVFS(sess.cwd, "[000000]", sess.logicals); got != "/DSA0" {
		t.Errorf("[000000] = %q, want /DSA0", got)
	}
	if got := vmsToVFS(sess.cwd, "[-.TEST]", sess.logicals); got != "/DSA0/USERS/TEST" {
		t.Errorf("[-.TEST] = %q, want /DSA0/USERS/TEST", got)
	}
	if got := vmsToVFS(sess.cwd, "APACHE$COMMON:[CONF]HTTPD.CONF", sess.logicals); got != "/SYS$COMMON/APACHE/CONF/HTTPD.CONF" {
		t.Errorf("APACHE$COMMON:[CONF]HTTPD.CONF = %q", got)
	}

	// 3. F$DIRECTORY returns [DIR] without device; F$ENVIRONMENT("DEFAULT") includes device.
	code, out, stderr := run(`WRITE SYS$OUTPUT F$DIRECTORY()`)
	if code != 0 || strings.TrimSpace(out) != "[SYSMGR]" {
		t.Errorf("F$DIRECTORY() => code=%d out=%q stderr=%q, want [SYSMGR]", code, out, stderr)
	}
	code, out, _ = run(`WRITE SYS$OUTPUT F$ENVIRONMENT("DEFAULT")`)
	if code != 0 || strings.TrimSpace(out) != "SYS$SYSROOT:[SYSMGR]" {
		t.Errorf("F$ENVIRONMENT(DEFAULT) => code=%d out=%q", code, out)
	}

	// 4. Expressions, string concatenation, comma-separated WRITE, and expanded lexicals.
	exprCases := []struct{ cmd, want string }{
		{`WRITE SYS$OUTPUT "Node: " + F$GETSYI("NODENAME")`, "Node: VMSNODE"},
		{`WRITE SYS$OUTPUT "A", "-", "B"`, "A-B"},
		{`WRITE SYS$OUTPUT 2 + 3`, "5"},
		{`WRITE SYS$OUTPUT F$GETSYI("ARCH_TYPE")`, "4"},
		{`WRITE SYS$OUTPUT F$GETSYI("AVAILCPU_CNT")`, "2"},
		{`WRITE SYS$OUTPUT F$GETSYI("MEMSIZE")`, "2097152"},
		{`WRITE SYS$OUTPUT F$GETSYI("PAGE_SIZE")`, "8192"},
		{`WRITE SYS$OUTPUT F$GETJPI("","PID")`, "20200410"},
		{`WRITE SYS$OUTPUT F$PRIVILEGE("SYSPRV")`, "TRUE"},
		{`WRITE SYS$OUTPUT F$LENGTH("OpenVMS")`, "7"},
		{`WRITE SYS$OUTPUT F$EXTRACT(4,3,"OpenVMS")`, "VMS"},
		{`WRITE SYS$OUTPUT F$EDIT("  vms  ","TRIM,UPCASE")`, "VMS"},
		{`WRITE SYS$OUTPUT F$SEARCH("WELCOME.TXT")`, "SYS$SYSROOT:[SYSMGR]WELCOME.TXT;1"},
	}
	for _, tc := range exprCases {
		c, o, errO := run(tc.cmd)
		if c != 0 || strings.TrimSpace(o) != tc.want {
			t.Errorf("%s => code=%d out=%q err=%q, want %q", tc.cmd, c, o, errO, tc.want)
		}
	}

	// 5. $STATUS and $SEVERITY update after failing commands.
	var statusBuf bytes.Buffer
	s2 := e.newDCLSession(fsys, "/SYS$SYSROOT/SYSMGR")
	s2.execLine(context.Background(), "BOGUS_CMD", strings.NewReader(""), &statusBuf, &statusBuf)
	statusBuf.Reset()
	s2.execLine(context.Background(), "WRITE SYS$OUTPUT $SEVERITY", strings.NewReader(""), &statusBuf, &statusBuf)
	if strings.TrimSpace(statusBuf.String()) != "2" {
		t.Errorf("$SEVERITY after failed cmd = %q, want 2", statusBuf.String())
	}

	// 6. MONITOR PROCESSES PIDs match SHOW SYSTEM PIDs; MONITOR SYSTEM count is consistent.
	_, monOut, _ := run("MONITOR PROCESSES")
	for _, want := range []string{"20200101", "20200122", "20200410", "SWAPPER", "VSI$SSH_SSHD", "SYSTEM"} {
		if !strings.Contains(monOut, want) {
			t.Errorf("MONITOR PROCESSES missing %q:\n%s", want, monOut)
		}
	}

	// 7. SHOW DEVICE translates logical names (SYS$SYSDEVICE).
	code, out, stderr = run("SHOW DEVICE SYS$SYSDEVICE")
	if code != 0 || !strings.Contains(out, "DSA0:") {
		t.Errorf("SHOW DEVICE SYS$SYSDEVICE => code=%d out=%q err=%q", code, out, stderr)
	}

	// 8. Wildcards and post-argument qualifiers in DIRECTORY, plus RENAME/APPEND/PRODUCT/TCPIP/HELP.
	cmdCases := []struct{ cmd, want string }{
		{"DIR *.COM", "SYSTARTUP_VMS.COM;1"},
		{"DIR WELCOME.TXT/FULL", "File protection:"},
		{"DIR/SIZE WELCOME.TXT", "Total of 1 file,"},
		{"TYPE/HEAD=2 SYSTARTUP_VMS.COM", "SET NOON"},
		{"SEARCH/NUMBERS WELCOME.TXT VSI", "VSI OpenVMS"},
		{"SHOW PROCESS", "Default file spec:  SYS$SYSROOT:[SYSMGR]"},
		{"SHOW PRIVILEGES", "SYSPRV"},
		{"SHOW PROTECTION", "SYSTEM=RWED"},
		{"SHOW TERMINAL", "VT200_Series"},
		{"SHOW QUOTA", "[000001,000004]"},
		{"SHOW CLUSTER", "| VMSNODE | VMS V9.2-3 | MEMBER  |"},
		{"PRODUCT SHOW PRODUCT", "VSI X86VMS OPENVMS V9.2-3"},
		{"TCPIP SHOW VERSION", "VSI TCP/IP Services"},
		{"TCPIP SHOW ROUTE", "10.92.1.1"},
		{"TCPIP SHOW HOST", "VMSNODE"},
		{"TCPIP SHOW SERVICE", "VSI$SSH_SSHD"},
		{"HELP DIRECTORY", "Qualifiers: /FULL"},
		{"RUN SYS$SYSTEM:AUTHORIZE SHOW SYSTEM", "[000001,000004]"},
	}
	for _, tc := range cmdCases {
		c, o, errO := run(tc.cmd)
		if c != 0 || !strings.Contains(o, tc.want) {
			t.Errorf("%s => code=%d out=%q err=%q, want %q", tc.cmd, c, o, errO, tc.want)
		}
	}

	// 9. Error cases: undefined symbol, invalid TCPIP subcommand, SHOW INTRUSION.
	if c, _, errO := run("SHOW SYMBOL DOES_NOT_EXIST"); c == 0 || !strings.Contains(errO, "%DCL-W-UNDSYM") {
		t.Errorf("SHOW SYMBOL missing => code=%d err=%q", c, errO)
	}
	if c, _, errO := run("TCPIP BOGUS"); c == 0 || !strings.Contains(errO, "%TCPIP-E-INVCMD") {
		t.Errorf("TCPIP BOGUS => code=%d err=%q", c, errO)
	}
	if c, _, errO := run("SHOW INTRUSION"); c == 0 || !strings.Contains(errO, "%SHOW-F-NOINTRUDERS") {
		t.Errorf("SHOW INTRUSION => code=%d err=%q", c, errO)
	}
}

func TestSessionBanner(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	got := e.SessionBanner(&env.Login{Last: time.Date(2001, 12, 1, 10, 20, 30, 120_000_000, time.UTC)})
	if want := "Last interactive login on Saturday,  1-DEC-2001 10:20:30.12\r\n"; !strings.Contains(got, want) {
		t.Errorf("SessionBanner = %q, want %q", got, want)
	}
}

// TestParameterPrompts types what bots try at any device's shell.
func TestParameterPrompts(t *testing.T) {
	t.Parallel()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	term := struct {
		io.Reader
		io.Writer
	}{strings.NewReader("enable\r\nstart\r\n\r\nshell\r\nsh\r\nDEFAULT\r\nsystem\r\n"), &out}
	var recorded strings.Builder
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
	e.RunInteractive(t.Context(), fsys, "", term, nil, func(cmd, output string, _ int) {
		recorded.WriteString(cmd + "|" + output + "\n")
	}, nil)
	want := "$ $ _Queue: _Queue: %JBC-E-NOSUCHQUE, no such queue\r\n$ _What:   SYS$SYSROOT:[SYSMGR]\r\n" +
		"$ %DCL-W-IVVERB, unrecognized command verb - check validity and spelling\r\n \\SYSTEM\\\r\n$ "
	if got := out.String(); got != want {
		t.Errorf("printed %q, want %q", got, want)
	}
	if got := recorded.String(); !strings.Contains(got, "start|_Queue: \r\n_Queue: shell\r\n%JBC-E-NOSUCHQUE") {
		t.Errorf("recorded %q, without the replies", got)
	}
	// A command sent over SSH has no terminal to ask at.
	out.Reset()
	e.RunExec(t.Context(), env.ExecRequest{FS: fsys, Cmd: "SHOW", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out})
	if got := out.String(); got != insufficientParams {
		t.Errorf("SHOW without a terminal prints %q", got)
	}
}
