package ubuntuamd64

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// The tests here check that what one command says, another confirms: people
// told the host was a decoy by comparing them.

func TestUbuntuProcessTable(t *testing.T) {
	e, sh, out, errb := newTestShell(t)
	_, ps, _ := run(t, sh, out, errb, "ps -eo pid,ppid,user,stat,args --no-headers")
	pids := make(map[int]string)
	for line := range strings.Lines(ps) {
		f := strings.Fields(line)
		pid, err := strconv.Atoi(f[0])
		if err != nil || pids[pid] != "" {
			t.Fatalf("bad or repeated PID in %q", line)
		}
		pids[pid] = line
	}
	for line := range strings.Lines(ps) {
		if ppid, err := strconv.Atoi(strings.Fields(line)[1]); err != nil || ppid != 0 && pids[ppid] == "" {
			t.Errorf("no parent process for %q", line)
		}
	}
	for _, want := range []string{
		"[kthreadd]", "[ksoftirqd/15]", "[nv_queue]", "/usr/lib/systemd/systemd-journald", "/usr/sbin/cron -f -P", "/sbin/agetty",
		"nginx: master process", "multiprocessing.spawn",
	} {
		if !strings.Contains(ps, want) {
			t.Errorf("ps -e lacks %q", want)
		}
	}
	for pid, line := range pids {
		if strings.Contains(line, " nginx: ") || strings.Contains(line, " php-fpm: ") {
			if stat := strings.Fields(line)[3]; strings.Contains(stat, "l") {
				t.Errorf("PID %d is single-threaded but has state %s", pid, stat)
			}
		}
	}

	// Every long-lived process is in /proc, under the same name.
	for _, r := range e.daemonRows(time.Now(), nil) {
		comm, err := sh.FS.ReadFile("/proc/" + strconv.Itoa(r.PID) + "/comm")
		if err != nil || strings.TrimSpace(string(comm)) != r.Cmd {
			t.Errorf("/proc/%d/comm = %q, %v; ps says %q", r.PID, comm, err, r.Cmd)
		}
	}

	// The listeners' processes exist.
	_, ss, _ := run(t, sh, out, errb, "ss -tlnp")
	for _, m := range regexp.MustCompile(`\("([^"]+)",pid=(\d+)`).FindAllStringSubmatch(ss, -1) {
		if pid, err := strconv.Atoi(m[2]); err != nil || pids[pid] == "" {
			t.Errorf("ss names %s, PID %s, which ps lacks", m[1], m[2])
		}
	}

	// The banner counts them too.
	m := regexp.MustCompile(`Processes: +(\d+)`).FindStringSubmatch(e.LoginBanner(time.Now()))
	if m == nil {
		t.Fatal("banner has no process count")
	}
	if n, err := strconv.Atoi(m[1]); err != nil || n < len(pids)-8 || n > len(pids)+8 {
		t.Errorf("banner counts %s processes, ps %d", m[1], len(pids))
	}
}

func TestUbuntuPIDsFollowStartTimes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range e.daemonRows(time.Now(), nil) {
		if r.Start.Sub(e.BootTime) < time.Hour {
			continue
		}
		if got, want := r.PID, e.pidAt(r.Start); got < want-want/50 || got > want+want/50 {
			t.Errorf("%s started %v with PID %d; IDs were near %d then", r.Cmd, r.Start, got, want)
		}
	}
}

func TestUbuntuGPUHoldsTheModel(t *testing.T) {
	_, sh, out, errb := newTestShell(t)
	_, smi, _ := run(t, sh, out, errb, "nvidia-smi")
	for i, line := range strings.Split(strings.TrimRight(smi, "\n"), "\n") {
		if i > 0 && line != "" && len([]rune(line)) != 91 {
			t.Errorf("line %d is %d wide, want 91: %q", i, len([]rune(line)), line)
		}
	}
	m := regexp.MustCompile(`N/A {2}N/A +(\d+) +C +(\S+) +(\d+)MiB`).FindStringSubmatch(smi)
	if m == nil {
		t.Fatalf("nvidia-smi lists no process:\n%s", smi)
	}
	if _, ps, _ := run(t, sh, out, errb, "ps -o args= -p "+m[1]); !strings.HasPrefix(ps, m[2]) {
		t.Errorf("GPU process %s is %s, but ps says %q", m[1], m[2], ps)
	}
	_, q, _ := run(t, sh, out, errb, "nvidia-smi --query-gpu=memory.used,memory.free,memory.reserved --format=csv,noheader,nounits")
	_, log, _ := run(t, sh, out, errb, "docker top inference-worker")
	used, _, _ := strings.Cut(q, ",")
	total, err := strconv.Atoi(used)
	if held, herr := strconv.Atoi(m[3]); err != nil || herr != nil || total < held || total > held+64 {
		t.Errorf("GPU has %q MiB in use but its process holds %s", used, m[3])
	}
	if !strings.Contains(log, m[1]) {
		t.Errorf("docker top lacks the GPU process %s:\n%s", m[1], log)
	}
}

func TestUbuntuMemoryAgrees(t *testing.T) {
	_, sh, out, errb := newTestShell(t)
	_, free, _ := run(t, sh, out, errb, "free -k")
	_, top, _ := run(t, sh, out, errb, "top -bn1")
	_, info, _ := run(t, sh, out, errb, "cat /proc/meminfo")
	f := strings.Fields(strings.Split(free, "\n")[1])
	num := func(s string) int {
		n, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.Fatalf("bad number %q", s)
		}
		return int(n)
	}
	total, used, avail := num(f[1]), num(f[2]), num(f[6])
	if used != total-avail {
		t.Errorf("free: used %d, total - available %d", used, total-avail)
	}
	const slack = 20 << 10 // it drifts between commands
	m := regexp.MustCompile(`([\d.]+) used,`).FindStringSubmatch(top)
	if got := num(m[1]) * 1024; got < used-slack || got > used+slack {
		t.Errorf("top says %d KiB used, free %d", got, used)
	}
	m = regexp.MustCompile(`MemAvailable: +(\d+)`).FindStringSubmatch(info)
	if got := num(m[1]); got < avail-slack || got > avail+slack {
		t.Errorf("meminfo says %d KiB available, free %d", got, avail)
	}
	rss := 0
	_, ps, _ := run(t, sh, out, errb, "ps -eo rss --no-headers")
	for v := range strings.FieldsSeq(ps) {
		rss += num(v)
	}
	if rss > used*11/10 {
		t.Errorf("processes hold %d KiB, more than the %d used", rss, used)
	}
}

func TestUbuntuLoginHistory(t *testing.T) {
	e, sh, out, errb := newTestShell(t)
	recs := e.priorLogins(time.Now())
	if len(recs) == 0 {
		t.Fatal("no earlier logins")
	}
	logout := env.RecordLogin(sh.FS, env.LoginRecord{ID: "a", User: "root", From: "198.51.100.7", Start: time.Now().Add(-time.Hour)})
	logout(time.Now().Add(-50 * time.Minute))
	_, last, _ := run(t, sh, out, errb, "last")
	if !strings.Contains(last, "198.51.100.7") || !strings.Contains(last, "(00:10)") {
		t.Errorf("last lacks the client's earlier session:\n%s", last)
	}
	newest := recs[len(recs)-1]
	if want := newest.Start.UTC().Format("Mon Jan _2 15:04"); !strings.Contains(last, newest.User+" ") || !strings.Contains(last, want) {
		t.Errorf("last lacks %s at %s:\n%s", newest.User, want, last)
	}
}

func TestUbuntuSwitchUser(t *testing.T) {
	_, sh, out, errb := newTestShell(t)
	root := *sh.FS
	root.User, root.Group = "root", "root"
	sh.FS = &root
	for _, tt := range []struct {
		cmd, out, stderr string
		code             int
	}{
		{"su deploy -c id", "uid=1004(deploy)", "", 0},
		{"su - mlops -c 'pwd; whoami'", "/home/mlops\nmlops\n", "", 0},
		{"sudo su deploy -c whoami", "deploy\n", "", 0},
		{"sudo -u mlops whoami", "mlops\n", "", 0},
		{"su nobody", "This account is currently not available.\n", "", 1},
		{"su nosuchuser", "", "su: user nosuchuser does not exist or the user entry does not contain all the required fields\n", 1},
		{"su deploy -c 'sudo id'", "", "sudo: a password is required\n", 1},
		{"whoami", "root\n", "", 0}, // none of them change the caller
	} {
		code, got, stderr := run(t, sh, out, errb, tt.cmd)
		if code != tt.code || !strings.Contains(got, tt.out) || !strings.HasSuffix(stderr, tt.stderr) {
			t.Errorf("%s = %d %q %q, want %d %q %q", tt.cmd, code, got, stderr, tt.code, tt.out, tt.stderr)
		}
	}
}

func TestUbuntuConsistencyAuditFixes(t *testing.T) {
	_, sh, out, errb := newTestShell(t)

	// /etc/fstab exists and matches the UUIDs reported by blkid / lsblk and /swap.img.
	fstab, err := sh.FS.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("read /etc/fstab: %v", err)
	}
	for _, want := range []string{
		"UUID=a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
		"UUID=A1B2-C3D4",
		"UUID=88d1e420-1c7a-4b92-9f11-4c22e81b9a03",
		"/swap.img",
	} {
		if !strings.Contains(string(fstab), want) {
			t.Errorf("/etc/fstab missing %q:\n%s", want, string(fstab))
		}
	}

	// Referenced system binaries exist in VFS.
	for _, bin := range []string{"/usr/bin/umount", "/usr/sbin/nologin", "/usr/lib/openssh/sftp-server"} {
		if _, err := sh.FS.Stat(bin); err != nil {
			t.Errorf("expected VFS binary %s to exist: %v", bin, err)
		}
	}

	// dmesg BIOS version matches /sys/class/dmi/id/bios_version.
	biosVerBytes, err := sh.FS.ReadFile("/sys/class/dmi/id/bios_version")
	if err != nil {
		t.Fatalf("read bios_version: %v", err)
	}
	biosVer := strings.TrimSpace(string(biosVerBytes))
	_, dmesgOut, _ := run(t, sh, out, errb, "dmesg")
	if !strings.Contains(dmesgOut, "BIOS "+biosVer) {
		t.Errorf("dmesg BIOS version does not match /sys/class/dmi/id/bios_version (%s)", biosVer)
	}

	// Non-root read-only apt / apt-cache queries succeed and match dpkg, while mutating apt requires root.
	nonRoot := *sh.FS
	nonRoot.User, nonRoot.Group = "deploy", "deploy"
	sh.FS = &nonRoot

	code, listOut, _ := run(t, sh, out, errb, "apt list --installed")
	if code != 0 || !strings.Contains(listOut, "curl/") {
		t.Errorf("non-root apt list --installed = %d, %q", code, listOut)
	}
	code, showOut, _ := run(t, sh, out, errb, "apt show curl")
	if code != 0 || !strings.Contains(showOut, "Package: curl") {
		t.Errorf("non-root apt show curl = %d, %q", code, showOut)
	}
	code, policyOut, _ := run(t, sh, out, errb, "apt-cache policy docker-ce")
	if code != 0 || !strings.Contains(policyOut, "Installed: 5:27.3.1-1~ubuntu.24.04~noble") {
		t.Errorf("non-root apt-cache policy docker-ce = %d, %q", code, policyOut)
	}
	code, _, updateErr := run(t, sh, out, errb, "apt update")
	if code != 100 || !strings.Contains(updateErr, "Permission denied") {
		t.Errorf("non-root apt update = %d, %q; want 100 Permission denied", code, updateErr)
	}

	// umount enforces root and reports realistic mount status.
	code, _, umountErr := run(t, sh, out, errb, "umount /mnt")
	if code != 32 || !strings.Contains(umountErr, "must be superuser") {
		t.Errorf("non-root umount /mnt = %d, %q; want 32 must be superuser", code, umountErr)
	}

	root := *sh.FS
	root.User, root.Group = "root", "root"
	sh.FS = &root

	code, _, umountErr = run(t, sh, out, errb, "umount /srv/models")
	if code != 32 || !strings.Contains(umountErr, "target is busy") {
		t.Errorf("root umount /srv/models = %d, %q; want 32 target is busy", code, umountErr)
	}
	code, _, umountErr = run(t, sh, out, errb, "umount /mnt")
	if code != 32 || !strings.Contains(umountErr, "not mounted") {
		t.Errorf("root umount /mnt = %d, %q; want 32 not mounted", code, umountErr)
	}
}
