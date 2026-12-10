package canary

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func makeSyntheticDOCX(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`<w:document><w:body><w:p><w:r><w:t>Handover</w:t></w:r></w:p></w:body></w:document>`)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWordCanaryPlacements(t *testing.T) {
	dir := t.TempDir()
	docxBytes := makeSyntheticDOCX(t)
	if err := os.WriteFile(filepath.Join(dir, wordCanaryFilename), docxBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	SetAssetDir(dir)
	t.Cleanup(func() { SetAssetDir("") })

	paths := map[string]string{
		"solaris11":           "/export/home/jwalsh/Documents/SPARC-DR-Handover.docx",
		"debian-riscv":        "/home/ops/Documents/Build-Infrastructure-Handover.docx",
		"ubuntu-amd64":        "/home/mlops/Documents/Model-Platform-Access.docx",
		"fedora":              "/home/ops/Documents/Production-Access-Handover.docx",
		"openeuler-loongarch": "/home/ops/Documents/2026年Q4核心系统运维交接文档.docx", //nolint:gosmopolitan // authentic Chinese decoy filename
		"opensuse-leap":       "/home/ops/Documents/Betriebshandbuch-2026-Q4.docx",
		"almalinux-ua":        "/home/ops/Documents/Регламент-доступу-2026-Q4.docx",
		"astra-linux":         "/home/ops/Documents/Передача-доступов-2026-Q4.docx",
		"redstar":             "/home/ops/Documents/봉사기-인계문서-주체115.docx",
		"openwrt":             "/root/branch-router-handover.docx",
		"freebsd-amd64":       "/home/ops/Documents/ZFS-Recovery-Runbook.docx",
		"openbsd-arm64":       "/home/ops/Documents/Firewall-Access-Handover.docx",
		"netbsd-vax":          "/root/vax-migration-notes.docx",
		"haiku":               "/boot/home/Documents/Workstation-Access-Notes.docx",
		"plan9":               "/usr/glenda/doc/fileserver-migration.docx",
		"inferno":             "/usr/inferno/doc/grid-node-handover.docx",
		"windows11":           "/C/Users/ops/Documents/Infrastructure-Access-Handover.docx",
		"windows-xp":          "/C/Documents and Settings/ops/My Documents/Intranet-Access-Handover.docx",
		"windows-server-2022": "/C/Users/ops/Documents/IIS-Server-Handover.docx",
		"windows-server-2025": "/C/Users/ops/Documents/Datacenter-Access-Handover.docx",
		"aix":                 "/home/ops/Documents/LPAR-Recovery-Handover.docx",
		"openvms":             "/SYS$SYSROOT/SYSMGR/VMS_MIGRATION_HANDOVER.docx",
		"ultrix":              "/usr/adm/ultrix-migration-notes.docx",
		"unixware":            "/home/ops/Documents/UnixWare-ERP-Migration-Notes.docx",
		"raspios":             "/home/pi/Documents/HomeLab-Network-Handover.docx",
		"dragonflybsd":        "/home/ops/Documents/HAMMER2-Recovery-Runbook.docx",
		"hurd":                "/home/gnu/Documents/Hurd-Buildd-Access-Notes.docx",
		"arcaos":              "/home/operator/Documents/HOSTLINK-Gateway-Handover.docx",
		"unicos":              "/home/dkowalsk/notes/J90-Decommission-Plan.docx",
		"zos":                 "/u/kmorgan/notes/SYSA-DR-Failover-Runbook.docx",
		"os400":               "/home/DMUELLER/notes/ERP-Cutover-Plan.docx",
	}
	for persona, targetPath := range paths {
		t.Run(persona, func(t *testing.T) {
			base := minimalBase(t)
			seeded := SeedBase(env.Info{Base: base, Name: persona})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(targetPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, docxBytes) {
				t.Fatal("DOCX bytes changed")
			}
			if _, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
				t.Fatalf("invalid DOCX: %v", err)
			}
			orig := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			if _, err := orig.Stat(targetPath); err == nil {
				t.Fatal("original base was modified")
			}
		})
	}
	if len(wordTargets) != len(paths) {
		t.Fatalf("got %d targets, want %d", len(wordTargets), len(paths))
	}
}

func TestWordCanarySkippedWhenMissing(t *testing.T) {
	SetAssetDir(t.TempDir())
	t.Cleanup(func() { SetAssetDir("") })

	base := minimalBase(t)
	seeded := SeedBase(env.Info{Base: base, Name: "ubuntu-amd64"})
	fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	if _, err := fsys.Stat("/home/mlops/Documents/Model-Platform-Access.docx"); err == nil {
		t.Fatal("expected missing handover.docx asset to be skipped cleanly")
	}
}
