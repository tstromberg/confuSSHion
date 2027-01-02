package holodeck

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPublicKeyLoginSeedsAuthorizedKeysWithoutSamples(t *testing.T) {
	const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForSessionAuthenticity1234567890 y@laptop"
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}

	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name     string
		p        env.Persona
		user     string
		wantFile string
		wantText string
	}{
		{"opensuse-dynamic", must(opensuse.New(nil, opensuse.Config{})), "y", "/home/y/.ssh/authorized_keys", testKey},
		{"ubuntu-dynamic", must(ubuntuamd64.New(nil, ubuntuamd64.Config{})), "y", "/home/y/.ssh/authorized_keys", testKey},
		{"freebsd-dynamic", must(freebsdamd64.New(nil, freebsdamd64.Config{})), "y", "/home/y/.ssh/authorized_keys", testKey},
		{"aix-dynamic", must(aix73.New(nil, aix73.Config{})), "y", "/home/y/.ssh/authorized_keys", testKey},
		{"openwrt-root", must(openwrt.New(root, openwrt.Config{})), "root", "/etc/dropbear/authorized_keys", testKey},
		{"windows-dynamic", must(windows11.New(root, windows11.Config{})), "y", "/C/Users/y/.ssh/authorized_keys", testKey},
		{"windows-admin", must(windows11.New(root, windows11.Config{})), "Administrator", "/C/ProgramData/ssh/administrators_authorized_keys", testKey},
		{"openvms-dynamic", must(openvms.New(root, openvms.Config{})), "y", "/DSA0/USERS/Y/SSH2/PUBLIC_KEY.PUB", testKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ov := vfs.NewOverlay(nil)
			usr, known := tc.p.LookupPersonaUser(tc.user)
			usr, home := ensureSessionAccount(tc.p.Info().Base, ov, tc.p, usr, known)
			ensureSessionSSHAuth(tc.p.Info().Base, ov, tc.p, usr, home, "publickey", testKey)

			checkFS := &vfs.FS{Base: tc.p.Info().Base, Over: ov, User: usr.Name, Group: usr.Group}
			data, err := checkFS.ReadFile(tc.wantFile)
			if err != nil {
				t.Fatalf("ReadFile(%s) as %s: %v", tc.wantFile, usr.Name, err)
			}
			if !strings.Contains(string(data), tc.wantText) {
				t.Errorf("%s = %q, want %q", tc.wantFile, string(data), tc.wantText)
			}
		})
	}
}

func TestRenderLoginBannerJittersWholeHourLastLogin(t *testing.T) {
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	personas := []env.Persona{
		must(opensuse.New(nil, opensuse.Config{})),
		must(ubuntuamd64.New(nil, ubuntuamd64.Config{})),
		must(fedora.New(nil, fedora.Config{})),
		must(freebsdamd64.New(nil, freebsdamd64.Config{})),
		must(openbsdarm64.New(nil, openbsdarm64.Config{})),
		must(dragonflybsd.New(nil, dragonflybsd.Config{})),
		must(aix73.New(nil, aix73.Config{})),
	}
	for _, p := range personas {
		t.Run(p.Info().Name, func(t *testing.T) {
			fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "y", Group: "users"}
			before := time.Now().UTC()
			banner := renderLoginBanner(p, fsys, "/home/y", true, false, "198.51.100.5")
			after := time.Now().UTC()

			loc := time.UTC
			if tz, ok := p.(env.TimeZoneProvider); ok && tz.TimeZone() != nil {
				loc = tz.TimeZone()
			}
			var lastLine string
			for line := range strings.Lines(banner) {
				if strings.HasPrefix(line, "Last login: ") {
					lastLine = strings.TrimSpace(line)
					break
				}
			}
			if lastLine == "" {
				t.Fatalf("missing Last login line in banner:\n%s", banner)
			}
			rest := strings.TrimPrefix(lastLine, "Last login: ")
			tsStr, _, ok := strings.Cut(rest, " from ")
			if !ok {
				t.Fatalf("unexpected Last login format: %q", lastLine)
			}
			parsed, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", tsStr, loc)
			if err != nil {
				t.Fatalf("parse %q: %v", tsStr, err)
			}
			bLoc, aLoc := before.In(loc), after.In(loc)
			if (parsed.Minute() == bLoc.Minute() && parsed.Second() == bLoc.Second()) ||
				(parsed.Minute() == aLoc.Minute() && parsed.Second() == aLoc.Second()) {
				t.Errorf("Last login %q shares exact :MM:SS with login time %s", lastLine, bLoc.Format("15:04:05"))
			}
		})
	}
}

func TestSessionPIDFor(t *testing.T) {
	suse, err := opensuse.New(nil, opensuse.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if pid := sessionPIDFor(suse, "11d4a2090a12"); pid < 12000 || pid > 32000 {
		t.Errorf("opensuse sessionPIDFor = %d, want in [12000, 32000]", pid)
	}
	aix, err := aix73.New(nil, aix73.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if pid := sessionPIDFor(aix, "11d4a2090a12"); pid < 4_500_000 {
		t.Errorf("aix sessionPIDFor = %d, want 7-digit PID above boot daemons", pid)
	}
}

func TestNextSessionPIDMonotonic(t *testing.T) {
	suse, err := opensuse.New(nil, opensuse.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: suse.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	prev := 0
	for _, sid := range []string{"4922891002e5", "4922891002e5-2", "4922891002e5-8", "4922891002e5-10", "4922891002e5-15"} {
		pid := nextSessionPID(suse, fsys, sid)
		if prev > 0 && pid <= prev {
			t.Errorf("sid %q pid = %d, want > prev %d (monotonic across logins)", sid, pid, prev)
		}
		if prev > 0 && pid-prev > 30 {
			t.Errorf("sid %q pid jump = %d (%d -> %d), want modest increment", sid, pid-prev, prev, pid)
		}
		prev = pid
	}
}

func TestWriteLoginBannerCRLF(t *testing.T) {
	motd := "Last login: Tue Dec 15 08:50:44 2026 from 10.74.6.2\nWelcome!\n"
	var ptyBuf strings.Builder
	writeLoginBanner(&ptyBuf, motd, true)
	wantPTY := "Last login: Tue Dec 15 08:50:44 2026 from 10.74.6.2\r\nWelcome!\r\n"
	if ptyBuf.String() != wantPTY {
		t.Errorf("PTY banner = %q, want %q", ptyBuf.String(), wantPTY)
	}

	// Already-CRLF banners must not be doubled to \r\r\n.
	var crlfBuf strings.Builder
	writeLoginBanner(&crlfBuf, wantPTY, true)
	if crlfBuf.String() != wantPTY {
		t.Errorf("CRLF PTY banner = %q, want %q", crlfBuf.String(), wantPTY)
	}

	var rawBuf strings.Builder
	writeLoginBanner(&rawBuf, motd, false)
	if rawBuf.String() != motd {
		t.Errorf("non-PTY banner = %q, want %q", rawBuf.String(), motd)
	}
}

// TestPreviousLoginHoldsStill checks that the first greeting's previous login
// does not follow the clock, and that the next names the visitor's own.
func TestPreviousLoginHoldsStill(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	first := dailyLogin(now, "host:root")
	if age := now.Sub(first); age <= 0 || age > 24*time.Hour {
		t.Errorf("dailyLogin(%v) = %v, want within the day before", now, first)
	}
	if next := first.Add(24 * time.Hour); dailyLogin(next.Add(-time.Minute), "host:root") != first || dailyLogin(next, "host:root") != next {
		t.Errorf("dailyLogin does not hold at %v for a day", first)
	}
	p, err := openeuler.New(nil, openeuler.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	if b := renderLoginBanner(p, fsys, "/root", true, false, "198.51.100.5"); strings.Contains(b, "198.51.100.5") {
		t.Errorf("first banner names the visitor: %q", b)
	}
	if b := renderLoginBanner(p, fsys, "/root", true, false, "198.51.100.6"); !strings.Contains(b, " from 198.51.100.5\n") {
		t.Errorf("second banner = %q, want the first login", b)
	}
}

// TestLoopbackRefused checks that a connection to the machine itself is
// refused, even with outbound connections off.
func TestLoopbackRefused(t *testing.T) {
	p, err := openeuler.New(nil, openeuler.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	h := &Holodeck{}
	for host, want := range map[string]error{
		"127.0.0.1": errConnRefused, "localhost": errConnRefused, "0.0.0.0": errConnRefused, "::1": errConnRefused,
		"198.51.100.7": errConnTimedOut,
	} {
		if _, err := h.openTCP(t.Context(), "s", fsys, "bash", host, "1"); !errors.Is(err, want) {
			t.Errorf("openTCP(%s) = %v, want %v", host, err, want)
		}
	}
}
