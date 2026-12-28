package freebsdamd64

import (
	"debug/elf"
	"fmt"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Identity outputs sampled from the real hosts on 2026-12-07. These fixtures
// cover stable kernel and hardware properties, not changing storage usage.
func TestReferenceHostIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, uname, release, arch, model, cores, memory string
	}{
		{"bilbo", "FreeBSD bilbo 15.1-RELEASE-p8 FreeBSD 15.1-RELEASE-p8 releng/15.1-n283714-3eb35a58c777 GENERIC amd64\n", "15.1-RELEASE-p8", "amd64", "AMD Ryzen 7 4700U with Radeon Graphics         ", "8", "68047937536"},
		{"smaug", "FreeBSD smaug 15.1-RELEASE-p7 FreeBSD 15.1-RELEASE-p7 releng/15.1-n283696-bb03631fe3b7 GENERIC arm64\n", "15.1-RELEASE-p7", "aarch64", "ARM Neoverse-N1 r3p1", "128", "274362892288"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(nil, Config{ReferenceHost: tc.name})
			if err != nil {
				t.Fatal(err)
			}
			for cmd, want := range map[string]string{
				"uname -a":                              tc.uname,
				"uname -p":                              tc.arch + "\n",
				"hostname":                              tc.name + "\n",
				"sysctl -n kern.hostname":               tc.name + "\n",
				"freebsd-version -kru":                  strings.Repeat(tc.release+"\n", 3),
				"sysctl -n hw.model hw.ncpu hw.physmem": tc.model + "\n" + tc.cores + "\n" + tc.memory + "\n",
			} {
				out, stderr, code := runShell(t, e, "root", cmd)
				if out != want || stderr != "" || code != 0 {
					t.Errorf("%s: got %q %q (%d), want %q", cmd, out, stderr, code, want)
				}
			}
			if e.host().Now().Location().String() != "America/New_York" {
				t.Error("reference timezone is not America/New_York")
			}
			zone, _, code := runShell(t, e, "root", "date +%Z")
			if code != 0 || strings.TrimSpace(zone) != e.host().Now().Format("MST") {
				t.Errorf("date timezone = %q", zone)
			}
		})
	}
}

func TestFreeBSDVersionInvalidOptions(t *testing.T) {
	e := newTestEnv(t)
	for _, cmd := range []string{"freebsd-version -x", "freebsd-version -j", "freebsd-version foo"} {
		out, stderr, code := runShell(t, e, "root", cmd)
		if code != 1 || out != "" || !strings.Contains(stderr, "usage: freebsd-version [-kru] [-j jail]") {
			t.Errorf("%s = %q %q (%d)", cmd, out, stderr, code)
		}
	}
}

func TestReferenceHostCapturedCommands(t *testing.T) {
	commands := map[string]string{
		"zpool status": "zpool-status", "zpool list": "zpool-list", "zfs list": "zfs-list",
		"gpart show": "gpart-show", "df -h": "df-h", "df -h /": "df-root", "mount": "mount", "jls": "jls",
		"service -e": "service-e", "pkg info": "pkg-info", "ifconfig": "ifconfig", "dmesg": "dmesg", "pciconf -lv": "pciconf-lv",
	}
	for _, host := range []string{"bilbo", "smaug"} {
		t.Run(host, func(t *testing.T) {
			e, err := New(nil, Config{ReferenceHost: host})
			if err != nil {
				t.Fatal(err)
			}
			if len(e.WebSites()) == 0 || e.PostgreSQL() == nil {
				t.Fatal("reference host missing simulated web or PostgreSQL services")
			}
			for cmd, file := range commands {
				want, err := referenceOutput.ReadFile("reference/" + host + "/" + file + ".txt")
				if err != nil {
					t.Fatal(err)
				}
				out, stderr, code := runShell(t, e, "root", cmd)
				if file == "service-e" {
					want = append(want, []byte("/usr/local/etc/rc.d/postgresql\n/usr/local/etc/rc.d/apache24\n/usr/local/etc/rc.d/metabase\n/usr/local/etc/rc.d/"+e.next.Name+"\n/usr/local/etc/rc.d/kestra\n")...)
				}
				if out != string(want) || stderr != "" || code != 0 {
					t.Errorf("%s: output differs from reference (stdout %d bytes, stderr %q, code %d)", cmd, len(out), stderr, code)
				}
			}
		})
	}
}

func TestReferenceArmELF(t *testing.T) {
	e, err := New(nil, Config{ReferenceHost: "smaug"})
	if err != nil {
		t.Fatal(err)
	}
	elf := make([]byte, 32)
	copy(elf, "\x7fELF\x02\x01\x01")
	elf[18] = 183
	if msg := e.CheckELF(elf, "test"); msg != "" {
		t.Fatalf("arm64 ELF rejected: %s", msg)
	}
	elf[18] = 62
	if msg := e.CheckELF(elf, "test"); msg == "" {
		t.Fatal("amd64 ELF accepted on arm64")
	}
}

func TestReferenceFileShell(t *testing.T) {
	for _, tc := range []struct{ host, machine string }{{"bilbo", "x86-64"}, {"smaug", "ARM aarch64"}} {
		e, err := New(nil, Config{ReferenceHost: tc.host})
		if err != nil {
			t.Fatal(err)
		}
		out, stderr, code := runShell(t, e, "root", "file /bin/sh")
		if code != 0 || stderr != "" || !strings.Contains(out, "pie executable, "+tc.machine+", version 1 (FreeBSD)") {
			t.Errorf("%s file /bin/sh = %q %q (%d)", tc.host, out, stderr, code)
		}
	}
}

func TestReferenceHostsIncludeSimulatedServices(t *testing.T) {
	for _, host := range []string{"bilbo", "smaug"} {
		e, err := New(nil, Config{ReferenceHost: host})
		if err != nil {
			t.Fatal(err)
		}
		for cmd, terms := range map[string][]string{
			"ps aux":       {"postgres", "java", "node", "httpd"},
			"sockstat -4l": {":5432", ":80", ":3000", ":8080"},
			"service -e":   {"postgresql", "apache24", "metabase", "kestra"},
		} {
			out, stderr, code := runShell(t, e, "root", cmd)
			if code != 0 {
				t.Fatalf("%s %s: %s", host, cmd, stderr)
			}
			for _, term := range terms {
				if !strings.Contains(out, term) {
					t.Errorf("%s %s missing %q", host, cmd, term)
				}
			}
		}
	}
}

func TestReferenceInterfacesAndDisks(t *testing.T) {
	for _, tc := range []struct{ host, interfaces, active, disk string }{
		{"bilbo", "re0 lo0 bastille0 re0bridge e0a_bots e0a_build e0a_gauntlet e0a_prism e0a_scan\n", "re0 lo0 re0bridge e0a_bots e0a_build e0a_gauntlet e0a_prism e0a_scan\n", "nda0"},
		{"smaug", "igb0 igb1 ix0 lo0\n", "ix0 lo0\n", "nda3"},
	} {
		e, err := New(nil, Config{ReferenceHost: tc.host})
		if err != nil {
			t.Fatal(err)
		}
		for cmd, want := range map[string]string{"ifconfig -l": tc.interfaces, "ifconfig -l -u": tc.active} {
			out, stderr, code := runShell(t, e, "root", cmd)
			if out != want || stderr != "" || code != 0 {
				t.Errorf("%s %s = %q %q %d", tc.host, cmd, out, stderr, code)
			}
		}
		out, _, code := runShell(t, e, "root", "ls /dev/"+tc.disk)
		if code != 0 || !strings.Contains(out, tc.disk) {
			t.Errorf("%s missing disk %s: %q", tc.host, tc.disk, out)
		}
	}
}

func TestSmaugLocalCommands(t *testing.T) {
	e, err := New(nil, Config{ReferenceHost: "smaug"})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "custportal"}
	sizes := map[int64]string{}
	for _, name := range []string{"doas", "curl", "tmux", "wget"} {
		p := "/usr/local/bin/" + name
		n, err := fsys.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if prev := sizes[n.Size]; prev != "" || n.Size < 4096 {
			t.Errorf("unexpected size for %s: %d (also %s)", p, n.Size, prev)
		}
		sizes[n.Size] = name
		f, err := elf.NewFile(n.Source)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if f.Machine != elf.EM_AARCH64 || f.OSABI != elf.ELFOSABI_FREEBSD || f.Type != elf.ET_DYN {
			t.Fatalf("%s: %+v", p, f.FileHeader)
		}
		out, stderr, code := runShell(t, e, "custportal", "file -b "+p)
		if code != 0 || stderr != "" || !strings.Contains(out, "pie executable, ARM aarch64") || !strings.Contains(out, "interpreter /libexec/ld-elf.so.1") || !strings.Contains(out, "for FreeBSD 15.1") {
			t.Errorf("file %s: %q %q (%d)", p, out, stderr, code)
		}
		if name == "doas" {
			out, stderr, code = runShell(t, e, "custportal", "ls -l "+p)
			fields := strings.Fields(out)
			if code != 0 || stderr != "" || len(fields) < 5 || fields[0] != "-rwsr-xr-x" || fields[4] != fmt.Sprint(n.Size) {
				t.Errorf("ls %s: %q %q (%d)", p, out, stderr, code)
			}
			out, stderr, code = runShell(t, e, "custportal", "stat -f '%Lp %Sp %Su %Sg %z' "+p)
			if want := fmt.Sprintf("4755 -rwsr-xr-x root wheel %d\n", n.Size); code != 0 || stderr != "" || out != want {
				t.Errorf("stat %s: %q %q (%d), want %q", p, out, stderr, code, want)
			}
			out, stderr, code = runShell(t, e, "custportal", "cat "+p)
			if code != 0 || stderr != "" || int64(len(out)) != n.Size {
				t.Errorf("cat %s: %d bytes %q (%d), want %d", p, len(out), stderr, code, n.Size)
			}
		}
	}
}
