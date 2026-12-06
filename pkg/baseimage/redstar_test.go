package baseimage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/mount"
)

func TestForDistRedStar(t *testing.T) {
	for _, alias := range []string{"redstar", "redstar3", "redstar-os", "dprk", "nk", "kaesong", "pyongyang"} {
		if got := ForDist(alias); got != RedStar {
			t.Errorf("ForDist(%q) = %v, want RedStar", alias, got)
		}
	}
	if !skipRedStarRPM("MySQL-server-5.5.18-2.RSS3.i686.rpm") {
		t.Errorf("expected MySQL-server to be excluded")
	}
	if !skipRedStarRPM("xorg-x11-server-Xorg-1.13.0-11.RSS3.i686.rpm") {
		t.Errorf("expected xorg-x11-server to be excluded")
	}
	if skipRedStarRPM("redstar-release-server-1.0.0-0.RSS3.noarch.rpm") {
		t.Errorf("redstar-release-server must not be excluded")
	}
	if skipRedStarRPM("intcheck-server-1.0-12.RSS3.i686.rpm") {
		t.Errorf("intcheck-server must not be excluded")
	}
	if !skipRedStarPath("/tmp/ko_KP/LC_MESSAGES/bash.mo") {
		t.Errorf("/tmp/ staging files must be skipped")
	}
	if !skipRedStarPath("/usr/share/locale/fr/LC_MESSAGES/bash.mo") {
		t.Errorf("non-Korean/English locales must be skipped")
	}
	if skipRedStarPath("/usr/share/locale/ko_KP/LC_MESSAGES/bash.mo") {
		t.Errorf("ko_KP locale must be kept")
	}
	if skipRedStarPath("/usr/share/doc/kdnkit-1.0/README") {
		t.Errorf("kdnkit doc must be kept")
	}
}

func TestConvertRealRedStarISO(t *testing.T) {
	isoPath := os.Getenv("CONFUSSHION_TEST_REDSTAR_ISO")
	if isoPath == "" {
		t.Skip("set CONFUSSHION_TEST_REDSTAR_ISO to test conversion on a real Red Star OS 3.0 Server ISO")
	}
	outDir := filepath.Join(t.TempDir(), "redstar")
	mountsPath, err := Ensure(t.Context(), RedStar, Options{
		ISOPath:        isoPath,
		ExpectedSHA256: RedStar.SHA256,
		OutDir:         outDir,
		Logf:           t.Logf,
	})
	if err != nil {
		t.Fatalf("Ensure(RedStar): %v", err)
	}
	tree, err := mount.Load(mountsPath)
	if err != nil {
		t.Fatalf("mount.Load(%s): %v", mountsPath, err)
	}
	defer tree.Close() //nolint:errcheck // test cleanup

	for _, want := range []string{
		"/etc/redstar-release",
		"/etc/system-release",
		"/bin/ls",
		"/bin/bash",
		"/usr/sbin/sshd",
		"/usr/sbin/httpd",
		"/usr/sbin/intcheck",
		"/usr/sbin/icmgr",
		"/usr/sbin/sadm",
		"/usr/libexec/rssmon/portscan/index.cgi",
		"/boot/vmlinuz-2.6.32-201305.RSS3.i686",
		"/lib/libc.so.6",
	} {
		if tree.Nodes[want] == nil {
			t.Errorf("converted tree missing %q", want)
		}
	}
}
