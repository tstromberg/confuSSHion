package os400

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestPASEUtilities checks the AIX utilities IBM lists for PASE, and that
// the GNU coreutils, which are not installed, do not answer.
func TestPASEUtilities(t *testing.T) {
	s := newSession(t, "dmueller")
	for _, tc := range []struct{ cmd, want string }{
		{"locale", "LC_CTYPE=\"C\""},
		{"getconf LONG_BIT", "32\n"},
		{"getconf KERNEL_BITMODE", "64\n"},
		{"getconf PAGESIZE", "4096\n"},
		{"id -a", "uid=512(dmueller) gid=401(opsgrp)"},
		{"rpm -qa", "bash-5.2-3.ibmi7.3.ppc64\n"},
		{"rpm -qa", "yum-3.4.3-23.ibmi7.3.noarch\n"},
		{"rpm -q python2", "python2-2.7.18-10.ibmi7.3.ppc64"},
		{"yum list", "ca-certificates-mozilla.noarch"},
		{"ls /QOpenSys/pkgs/bin", "bash"},
	} {
		out, errs, code := s.run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q: code=%d stdout=%.300q stderr=%q want %q", tc.cmd, code, out, errs, tc.want)
		}
	}
	for _, tc := range []struct{ cmd, absent string }{
		{"rpm -qa", "coreutils-gnu"},
		{"yum list", "Loaded plugins"},
		{"ls /QOpenSys/pkgs/bin", "sha256sum"},
	} {
		if out, _, _ := s.run(tc.cmd); strings.Contains(out, tc.absent) {
			t.Errorf("%q shows %q", tc.cmd, tc.absent)
		}
	}
	if _, errs, code := s.run("getconf NOSUCH"); code != 1 || errs != "getconf: Invalid argument\n" {
		t.Errorf("getconf NOSUCH: code=%d stderr=%q", code, errs)
	}
	if _, errs, code := s.run("ls /nosuch"); code != 2 || errs != "ls: 0653-341 The file /nosuch does not exist.\n" {
		t.Errorf("ls /nosuch: code=%d stderr=%q", code, errs)
	}
	if _, errs, code := s.run("md5sum /etc/profile"); code != 127 || !strings.Contains(errs, "command not found") {
		t.Errorf("md5sum: code=%d stderr=%q", code, errs)
	}
}

// TestSSHClient checks that ssh -V reports the 5733-SC1 build and ssh with
// no destination prints its usage instead of reaching for the network.
func TestSSHClient(t *testing.T) {
	s := newSession(t, "dmueller")
	if out, errs, code := s.run("ssh -V"); code != 0 || out != "" || errs != sshVersion+"\n" {
		t.Errorf("ssh -V: code=%d stdout=%q stderr=%q", code, out, errs)
	}
	if _, errs, code := s.run("ssh"); code != 255 || !strings.HasPrefix(errs, "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy]") {
		t.Errorf("ssh: code=%d stderr=%q", code, errs)
	}
	if _, errs, code := s.run("ssh -p 2222 backup@10.1.1.1"); code != 255 || !strings.Contains(errs, "connect to host 10.1.1.1 port 22") {
		t.Errorf("ssh -p: code=%d stderr=%q", code, errs)
	}
}

// TestHostKeys checks that the SSH host keys are real key pairs, each
// private key matching its public half, commented for QSECOFR.
func TestHostKeys(t *testing.T) {
	s := newSession(t, "qsecofr")
	dir := "/QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/"
	for name, typ := range map[string]string{"rsa": "ssh-rsa", "ecdsa": "ecdsa-sha2-nistp256", "ed25519": "ssh-ed25519"} {
		pub, _, _ := s.run("cat " + dir + "ssh_host_" + name + "_key.pub")
		key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
		if err != nil || key.Type() != typ || comment != "qsecofr@glisprd" {
			t.Errorf("%s public key: %v type=%v comment=%q", name, err, key, comment)
			continue
		}
		priv, _, _ := s.run("cat " + dir + "ssh_host_" + name + "_key")
		signer, err := ssh.ParsePrivateKey([]byte(priv))
		if err != nil || !bytes.Equal(signer.PublicKey().Marshal(), key.Marshal()) {
			t.Errorf("%s private key: %v", name, err)
		}
	}
}

// TestShopTimeZone checks that times show in US Eastern time, QTIMZON
// QN0500EST3, while the clock underneath stays UTC.
func TestShopTimeZone(t *testing.T) {
	s := newSession(t, "dmueller")
	if out, _, _ := s.run("date"); !regexp.MustCompile(` E[SD]T 20\d\d\n$`).MatchString(out) {
		t.Errorf("date = %q", out)
	}
	if out, _, _ := s.run("TZ=UTC date"); !strings.Contains(out, " UTC ") {
		t.Errorf("TZ=UTC date = %q", out)
	}
	if out, _, _ := s.run(`system "DSPSYSVAL QUTCOFFSET"`); !strings.Contains(out, "-0500") && !strings.Contains(out, "-0400") {
		t.Errorf("QUTCOFFSET: %q", out)
	}
	if s.e.TimeZone().String() != "America/Detroit" {
		t.Errorf("TimeZone = %v", s.e.TimeZone())
	}
	if h := s.e.BootTime.In(shopZone); h.Hour() != 6 || h.Minute() != 41 || h.Weekday() != 0 {
		t.Errorf("IPL at %v, want a Sunday 06:41 shop time", h)
	}
	if s.e.BootTime.Location() != time.UTC {
		t.Errorf("BootTime kept in %v, want UTC", s.e.BootTime.Location())
	}
	today := localDay(s.e.built, 0, 0, 0).In(shopZone).Format("060102")
	if _, errs, code := s.run("ls /www/ERPWEB/logs/access_log.Q1" + today + "00"); code != 0 {
		t.Errorf("today's access log: %s", errs)
	}
}

// TestJobNumbers checks that each PASE command's job numbers rise in
// order and agree across getjobid, DSPJOBLOG and WRKACTJOB.
func TestJobNumbers(t *testing.T) {
	s := newSession(t, "dmueller")
	num := regexp.MustCompile(`(?:Number[ .]+: {3}|^)(\d{6})`)
	out, _, _ := s.run("getjobid; system DSPJOBLOG | head -3")
	ids := num.FindAllStringSubmatch(out, -1)
	if len(ids) != 2 {
		t.Fatalf("job numbers in %q", out)
	}
	a, errA := strconv.Atoi(ids[0][1])
	b, errB := strconv.Atoi(ids[1][1])
	if errA != nil || errB != nil {
		t.Fatalf("job numbers %q", ids)
	}
	if b != a+1 {
		t.Errorf("getjobid %d then DSPJOBLOG %d, want consecutive", a, b)
	}
	out, _, _ = s.run(`system WRKACTJOB`)
	rows := regexp.MustCompile(`(?m)^ +\S+ +\S+ +\d{6} +[A-Z]{2,4} `).FindAllString(out, -1)
	if !strings.Contains(out, "Active jobs  . . . . . . . . . . . . . :   "+strconv.Itoa(len(rows))+"\n") {
		t.Errorf("Active jobs does not count the %d rows:\n%.900s", len(rows), out)
	}
	if !strings.Contains(out, "QP0ZSPWP     DMUELLER    411200") {
		t.Errorf("the session's own job is not 411200:\n%s", out)
	}
}

// TestServicesSQL checks the IBM i Services views and VALUES, and that
// errors print as the db2 CLI utility prints them.
func TestServicesSQL(t *testing.T) {
	s := newSession(t, "dmueller")
	db2 := func(sql string) string {
		out, _, _ := s.run(`qsh -c "db2 '` + sql + `'"`)
		return out
	}
	for sql, want := range map[string][]string{
		"select host_name, machine_type, serial_number from qsys2.system_status_info": {"GLISPRD.", "9105", serialNumber, "1 RECORD(S) SELECTED."},
		"select * from qsys2.system_status_info":                                      {"TOTAL_JOBS_IN_SYSTEM", "MAIN_STORAGE_SIZE", "ACTIVE_JOBS_IN_SYSTEM"},
		"select local_port, tcp_state from qsys2.netstat_info":                        {"LISTEN", "ESTABLISHED", "5432"},
		"values current server":                                                       {"00001", "GLISPRD"},
		"values (current user, current date)":                                         {"DMUELLER", "-"},
		"select * from qsys2.nope":                                                    {" **** CLI ERROR *****", "SQLSTATE: 42704", "NATIVE ERROR CODE: -204", "NOPE in QSYS2 type *FILE not found."},
	} {
		out := db2(sql)
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: lacks %q in\n%.600s", sql, w, out)
			}
		}
	}
}

// TestBaseCommands checks base-OS commands that print from a batch
// setting, and those only a CL program may run.
func TestBaseCommands(t *testing.T) {
	s := newSession(t, "qsecofr")
	for _, tc := range []struct{ cmd, want string }{
		{`system DSPLOG`, "CPF1164"},
		{"cat /home/QSECOFR/.bash_history", "DSPLOG"},
		{`system "DSPLOG QHST"`, "NIGHTBKUP ended"},
		{`system "DSPHDWRSC *STG"`, "Disk Unit"},
		{`system "DSPHDWRSC TYPE(*CMN)"`, "Ethernet Port"},
		{`system DSPSFWRSC`, "5770999    *BASE   5050     Licensed Internal Code"},
		{`system DSPSFWRSC`, "5770SS1    *BASE   2924     IBM i"},
		{`system DSPPTF`, "TC25162    Temporarily applied"},
		{`system "DSPPTF LICPGM(5770999)"`, "TL25162"},
		{`system DSPAUTUSR`, "QSRVBAS"},
		{`system "DSPUSRPRF DMUELLER"`, "Block password change"},
		{`system "DSPUSRPRF DMUELLER"`, "Supplemental groups"},
		{`system "DSPUSRPRF LNGUYEN"`, "Initial program  . . . . . . . . . . . . . . . . . :   ERPSTART\n" +
			"   Library  . . . . . . . . . . . . . . . . . . . . :   ERPOBJ\n"},
		{`system WRKSYSSTS`, ":       .009"},
		{`system "DSPMSG QSYSOPR"`, "NIGHTBKUP: backup complete"},
	} {
		out, errs, code := s.run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q: code=%d stdout=%.400q stderr=%q want %q", tc.cmd, code, out, errs, tc.want)
		}
	}
	if out, _, _ := s.run(`system DSPPTF`); strings.Contains(out, "SF99950") || strings.Contains(out, cumeLevel) {
		t.Errorf("DSPPTF lists a PTF group or cume ID")
	}
	for _, cmd := range []string{`system "RTVSYSVAL QSECURITY RTNVAR(&X)"`, `system "CHGVAR &X 1"`} {
		if _, errs, code := s.run(cmd); code != 255 || !strings.Contains(errs, "CPD0031") {
			t.Errorf("%q: code=%d stderr=%q", cmd, code, errs)
		}
	}
	if _, errs, code := s.run(`system DSPHDWRSC`); code != 255 || !strings.Contains(errs, "CPD0071: Parameter TYPE required.") {
		t.Errorf("DSPHDWRSC: code=%d stderr=%q", code, errs)
	}
}
