package main

import (
	"bytes"
	"context"
	"io/fs"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

var (
	upDays  = regexp.MustCompile(`up\s+(\d+)\s+day`)
	upClock = regexp.MustCompile(`up\s+(?:\d+\s+days?(?:\(s\))?,\s+)?(\d+):(\d\d)`)
	upHours = regexp.MustCompile(`(\d+)\s+(?:hrs?|hours?|hr\(s\))\b`)
	upMins  = regexp.MustCompile(`(\d+)\s+min`)
	whoBoot = regexp.MustCompile(`system boot\s+(\d{4}-\d\d-\d\d \d\d:\d\d|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d)`)
	loadRE  = regexp.MustCompile(`load averages?:\s*(\d+\.\d+)[,\s]+(\d+\.\d+)[,\s]+(\d+\.\d+)`)
)

// parseUptime returns how long uptime(1) or w(1) says the machine has been up.
func parseUptime(line string) (time.Duration, bool) {
	if !strings.Contains(line, " up ") {
		return 0, false
	}
	n := func(re *regexp.Regexp, i int) int {
		m := re.FindStringSubmatch(line)
		if m == nil {
			return 0
		}
		v, _ := strconv.Atoi(m[i]) //nolint:errcheck // the pattern matched digits
		return v
	}
	hours, mins := n(upHours, 1), n(upMins, 1)
	if upClock.MatchString(line) {
		hours, mins = n(upClock, 1), n(upClock, 2)
	}
	return time.Duration(n(upDays, 1)*24+hours)*time.Hour + time.Duration(mins)*time.Minute, true
}

// TestBootTimeConsistentAcrossCommands checks that every command revealing
// when a persona booted (/proc/uptime, uptime, w, who -b) tells the same
// story, in the persona's own time zone, and that /proc/uptime advances.
func TestBootTimeConsistentAcrossCommands(t *testing.T) {
	dists := []string{
		"ubuntu-amd64", "openwrt", "debian-riscv", "haiku", "freebsd-amd64", "openbsd-arm64", "fedora",
		"openeuler-loongarch", "opensuse-leap", "almalinux-ua", "netbsd-vax", "redstar", "macos", "rhapsody",
		"nextstep", "irix", "aix", "ultrix", "netlink-gpon", "astra-linux", "unixware", "raspios",
		"dragonflybsd", "hurd",
	}
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
	for _, dist := range dists {
		t.Run(dist, func(t *testing.T) {
			p, err := loadSyntheticPersona(dist, nil)
			if p == nil && err == nil {
				p, err = buildTreePersona(dist, root, nil)
			}
			if err != nil || p == nil {
				t.Fatalf("persona %s: %v", dist, err)
			}
			fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			var out bytes.Buffer
			sh := shell.New(fsys, 1200, "/", p.InitialEnv("root"))
			sh.Cmds = p.Commands()
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &bytes.Buffer{}
			sh.Unknown = func(context.Context, *shell.Proc) int { return 127 }
			run := func(cmd string) string {
				out.Reset()
				sh.RunCommand(t.Context(), cmd)
				return out.String()
			}

			now := time.Now()
			boots := map[string]time.Time{}
			if f := strings.Fields(run("cat /proc/uptime")); len(f) == 2 {
				if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
					boots["/proc/uptime"] = now.Add(-time.Duration(secs * float64(time.Second)))
					time.Sleep(20 * time.Millisecond)
					again, _ := strconv.ParseFloat(strings.Fields(run("cat /proc/uptime"))[0], 64) //nolint:errcheck // same format
					if again <= secs {
						t.Errorf("/proc/uptime did not advance: %.2f then %.2f", secs, again)
					}
				}
			}
			for _, cmd := range []string{"uptime", "w"} {
				if d, ok := parseUptime(strings.SplitN(run(cmd), "\n", 2)[0]); ok {
					boots[cmd] = now.Add(-d)
				}
			}
			offset := run("date +%z")
			if b, ok := parseWhoBoot(run("who -b"), offset, now); ok {
				boots["who -b"] = b
			}
			if b, ok := parseLstart(run("ps -o lstart= -p 1"), offset); ok {
				boots["ps -o lstart"] = b
			}
			if len(boots) == 0 {
				t.Fatalf("no command revealed the boot time")
			}
			ref, refName := time.Time{}, ""
			for name, b := range boots {
				if refName == "" || name == "/proc/uptime" {
					ref, refName = b, name
				}
			}
			for name, b := range boots {
				// uptime and who print whole minutes, and the utmp boot record trails the kernel by seconds.
				if diff := b.Sub(ref); math.Abs(diff.Seconds()) > 120 {
					t.Errorf("%s puts boot at %s but %s at %s (%v apart)", name, b.UTC().Format(time.DateTime),
						refName, ref.UTC().Format(time.DateTime), diff.Round(time.Second))
				}
			}
		})
	}
}

// parseWhoBoot returns the boot time `who -b` reports, read in the zone
// `date +%z` names.
func parseWhoBoot(who, offset string, now time.Time) (time.Time, bool) {
	m := whoBoot.FindStringSubmatch(who)
	off, err := strconv.Atoi(strings.TrimSpace(offset))
	if m == nil || err != nil {
		return time.Time{}, false
	}
	zone := time.FixedZone("", (off/100*60+off%100)*60)
	layout, stamp := "2006-01-02 15:04", m[1]
	if !strings.Contains(stamp, "-") { // BSD and SysV omit the year
		layout, stamp = "Jan _2 15:04 2006", stamp+" "+strconv.Itoa(now.In(zone).Year())
	}
	b, err := time.ParseInLocation(layout, stamp, zone)
	if err != nil {
		return time.Time{}, false
	}
	if b.After(now) {
		b = b.AddDate(-1, 0, 0)
	}
	return b, true
}

// parseLoadTriplet extracts a 1/5/15-minute load triplet from uptime, w,
// /proc/loadavg, or sysctl -n vm.loadavg output.
func parseLoadTriplet(s string) ([3]float64, bool) {
	if m := loadRE.FindStringSubmatch(s); m != nil {
		return parse3Floats(m[1], m[2], m[3])
	}
	f := strings.Fields(strings.Trim(strings.TrimSpace(s), "{}"))
	if len(f) >= 3 {
		return parse3Floats(f[0], f[1], f[2])
	}
	return [3]float64{}, false
}

func parse3Floats(a, b, c string) ([3]float64, bool) {
	v0, err0 := strconv.ParseFloat(a, 64)
	v1, err1 := strconv.ParseFloat(b, 64)
	v2, err2 := strconv.ParseFloat(c, 64)
	if err0 != nil || err1 != nil || err2 != nil {
		return [3]float64{}, false
	}
	return [3]float64{v0, v1, v2}, true
}

// TestLoadAverageConsistentAcrossCommands checks that every command exposing
// load averages (/proc/loadavg, uptime, w, sysctl vm.loadavg) agrees closely
// at the same instant, and that /proc/loadavg advances last_pid across reads.
func TestLoadAverageConsistentAcrossCommands(t *testing.T) {
	dists := []string{
		"ubuntu-amd64", "openwrt", "debian-riscv", "freebsd-amd64", "openbsd-arm64", "fedora",
		"openeuler-loongarch", "opensuse-leap", "almalinux-ua", "netbsd-vax", "redstar", "macos", "rhapsody",
		"nextstep", "irix", "aix", "ultrix", "netlink-gpon", "astra-linux", "unixware", "raspios",
		"dragonflybsd", "hurd", "debian-amd64", "endeavouros", "nixos", "wolfi", "hisilicon-dvr",
	}
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
	for _, dist := range dists {
		t.Run(dist, func(t *testing.T) {
			checkPersonaLoadConsistency(t, dist, root)
		})
	}
}

func checkPersonaLoadConsistency(t *testing.T, dist string, root map[string]*vfs.Node) {
	t.Helper()
	p, err := loadSyntheticPersona(dist, nil)
	if p == nil && err == nil {
		p, err = buildTreePersona(dist, root, nil)
	}
	if err != nil || p == nil {
		t.Fatalf("persona %s: %v", dist, err)
	}
	fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out bytes.Buffer
	sh := shell.New(fsys, 1200, "/", p.InitialEnv("root"))
	sh.Cmds = p.Commands()
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &bytes.Buffer{}
	sh.Unknown = func(context.Context, *shell.Proc) int { return 127 }
	run := func(cmd string) (string, int) {
		out.Reset()
		code := sh.RunCommand(t.Context(), cmd)
		return out.String(), code
	}

	loads := map[string][3]float64{}
	if s, code := run("cat /proc/loadavg"); code == 0 {
		if l, ok := parseLoadTriplet(s); ok {
			loads["/proc/loadavg"] = l
		}
		checkProcLoadavgPIDAdvances(t, s, run)
	}
	for _, cmd := range []string{"uptime", "w", "sysctl -n vm.loadavg"} {
		if s, code := run(cmd); code == 0 {
			line, _, _ := strings.Cut(s, "\n")
			if l, ok := parseLoadTriplet(line); ok {
				loads[cmd] = l
			}
		}
	}
	if len(loads) == 0 {
		t.Fatalf("no command reported load averages")
	}
	var ref [3]float64
	refName := ""
	for name, l := range loads {
		if refName == "" || name == "/proc/loadavg" {
			ref, refName = l, name
		}
	}
	// Allow a tiny delta in case a 5s kernel tick boundary falls between commands.
	maxTol := 0.05 + (ref[0]+ref[1]+ref[2])/3.0*0.03
	for name, l := range loads {
		for i := range 3 {
			if math.Abs(l[i]-ref[i]) > maxTol {
				t.Errorf("%s reported %v but %s reported %v", name, l, refName, ref)
				break
			}
		}
	}
}

func checkProcLoadavgPIDAdvances(t *testing.T, first string, run func(string) (string, int)) {
	t.Helper()
	second, _ := run("cat /proc/loadavg")
	f1, f2 := strings.Fields(first), strings.Fields(second)
	if len(f1) != 5 || len(f2) != 5 {
		t.Fatalf("/proc/loadavg malformed: %q / %q", first, second)
	}
	p1, err1 := strconv.Atoi(f1[4])
	p2, err2 := strconv.Atoi(f2[4])
	if err1 != nil || err2 != nil || p2 <= p1 {
		t.Errorf("/proc/loadavg last_pid did not advance: %q -> %q", f1[4], f2[4])
	}
}

// parseLstart reads ps's lstart, a ctime-style local time, in the zone
// whose numeric offset date +%z printed.
func parseLstart(out, offset string) (time.Time, bool) {
	z, err := time.Parse("-0700", strings.TrimSpace(offset))
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.TrimSpace(out), z.Location())
	return t, err == nil
}
