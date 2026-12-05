package canary

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestWordCanaryPlacements(t *testing.T) {
	paths := map[string]string{
		"solaris11":     "/export/home/jwalsh/Documents/SPARC-DR-Handover.docx",
		"debian-riscv":  "/home/ops/Documents/Build-Infrastructure-Handover.docx",
		"ubuntu-amd64":  "/home/mlops/Documents/Model-Platform-Access.docx",
		"fedora":        "/home/ops/Documents/Production-Access-Handover.docx",
		"openwrt":       "/root/branch-router-handover.docx",
		"freebsd-amd64": "/home/ops/Documents/ZFS-Recovery-Runbook.docx",
		"openbsd-arm64": "/home/ops/Documents/Firewall-Access-Handover.docx",
		"netbsd-vax":    "/root/vax-migration-notes.docx",
		"haiku":         "/boot/home/Documents/Workstation-Access-Notes.docx",
		"plan9":         "/usr/glenda/doc/fileserver-migration.docx",
		"windows11":     "/C/Users/ops/Documents/Infrastructure-Access-Handover.docx",
		"aix":           "/home/ops/Documents/LPAR-Recovery-Handover.docx",
		"openvms":       "/SYS$SYSROOT/SYSMGR/VMS_MIGRATION_HANDOVER.docx",
		"ultrix":        "/usr/adm/ultrix-migration-notes.docx",
	}
	for persona, path := range paths {
		t.Run(persona, func(t *testing.T) {
			base := minimalBase(t)
			seeded := SeedBase(env.Info{Base: base, Name: persona})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, wordCanary) {
				t.Fatal("DOCX bytes changed")
			}
			if _, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
				t.Fatalf("invalid DOCX: %v", err)
			}
			orig := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			if _, err := orig.Stat(path); err == nil {
				t.Fatal("original base was modified")
			}
		})
	}
	if len(wordTargets) != len(paths) {
		t.Fatalf("got %d targets, want %d", len(wordTargets), len(paths))
	}
}

func TestWordCanaryOriginalBytes(t *testing.T) {
	const want = "2cdaf00f0ad9c2dab5dd77b6ff3777881909ca50a4018a02827f859e26e755ed"
	if got := fmt.Sprintf("%x", sha256.Sum256(wordCanary)); got != want {
		t.Fatalf("DOCX checksum = %s, want %s", got, want)
	}
}
