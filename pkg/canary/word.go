package canary

import (
	_ "embed"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// The original DOCX must be kept byte-for-byte, including its external image.
//
//go:embed assets/handover.docx
var wordCanary []byte

type wordTarget struct {
	path, owner, group string
}

var wordTargets = map[string]wordTarget{
	"solaris11":     {"/export/home/jwalsh/Documents/SPARC-DR-Handover.docx", "jwalsh", "staff"},
	"debian-riscv":  {"/home/ops/Documents/Build-Infrastructure-Handover.docx", "ops", "ops"},
	"ubuntu-amd64":  {"/home/mlops/Documents/Model-Platform-Access.docx", "mlops", "mlops"},
	"fedora":        {"/home/ops/Documents/Production-Access-Handover.docx", "ops", "ops"},
	"openwrt":       {"/root/branch-router-handover.docx", "root", "root"},
	"freebsd-amd64": {"/home/ops/Documents/ZFS-Recovery-Runbook.docx", "ops", "ops"},
	"openbsd-arm64": {"/home/ops/Documents/Firewall-Access-Handover.docx", "ops", "ops"},
	"netbsd-vax":    {"/root/vax-migration-notes.docx", "root", "wheel"},
	"haiku":         {"/boot/home/Documents/Workstation-Access-Notes.docx", "user", "root"},
	"plan9":         {"/usr/glenda/doc/fileserver-migration.docx", "glenda", "glenda"},
	"windows11":     {"/C/Users/ops/Documents/Infrastructure-Access-Handover.docx", "ops", "Administrators"},
	"aix":           {"/home/ops/Documents/LPAR-Recovery-Handover.docx", "ops", "staff"},
	"openvms":       {"/SYS$SYSROOT/SYSMGR/VMS_MIGRATION_HANDOVER.docx", "SYSTEM", "SYSTEM"},
	"ultrix":        {"/usr/adm/ultrix-migration-notes.docx", "root", "system"},
}

func addWordCanary(dst map[string]*vfs.Node, info env.Info) {
	target, ok := wordTargets[info.Name]
	if !ok {
		return
	}
	dst[target.path] = &vfs.Node{
		Mode: 0o644, Owner: target.owner, Group: target.group,
		MTime: time.Date(2026, 11, 18, 16, 42, 0, 0, time.UTC),
		Data:  wordCanary, Size: int64(len(wordCanary)),
	}
}
