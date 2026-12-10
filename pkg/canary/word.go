package canary

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const wordCanaryFilename = "handover.docx"

type wordTarget struct {
	path, owner, group string
}

var wordTargets = map[string]wordTarget{
	"solaris11":           {"/export/home/jwalsh/Documents/SPARC-DR-Handover.docx", "jwalsh", "staff"},
	"debian-riscv":        {"/home/ops/Documents/Build-Infrastructure-Handover.docx", "ops", "ops"},
	"ubuntu-amd64":        {"/home/mlops/Documents/Model-Platform-Access.docx", "mlops", "mlops"},
	"fedora":              {"/home/ops/Documents/Production-Access-Handover.docx", "ops", "ops"},
	"openeuler-loongarch": {"/home/ops/Documents/2026年Q4核心系统运维交接文档.docx", "ops", "ops"}, //nolint:gosmopolitan // authentic Chinese decoy filename
	"opensuse-leap":       {"/home/ops/Documents/Betriebshandbuch-2026-Q4.docx", "ops", "ops"},
	"almalinux-ua":        {"/home/ops/Documents/Регламент-доступу-2026-Q4.docx", "ops", "ops"},
	"astra-linux":         {"/home/ops/Documents/Передача-доступов-2026-Q4.docx", "ops", "ops"},
	"redstar":             {"/home/ops/Documents/봉사기-인계문서-주체115.docx", "ops", "ops"},
	"openwrt":             {"/root/branch-router-handover.docx", "root", "root"},
	"freebsd-amd64":       {"/home/ops/Documents/ZFS-Recovery-Runbook.docx", "ops", "ops"},
	"openbsd-arm64":       {"/home/ops/Documents/Firewall-Access-Handover.docx", "ops", "ops"},
	"netbsd-vax":          {"/root/vax-migration-notes.docx", "root", "wheel"},
	"haiku":               {"/boot/home/Documents/Workstation-Access-Notes.docx", "user", "root"},
	"plan9":               {"/usr/glenda/doc/fileserver-migration.docx", "glenda", "glenda"},
	"inferno":             {"/usr/inferno/doc/grid-node-handover.docx", "inferno", "inferno"},
	"windows11":           {"/C/Users/ops/Documents/Infrastructure-Access-Handover.docx", "ops", "Administrators"},
	"windows-xp":          {"/C/Documents and Settings/ops/My Documents/Intranet-Access-Handover.docx", "ops", "Administrators"},
	"windows-server-2022": {"/C/Users/ops/Documents/IIS-Server-Handover.docx", "ops", "Administrators"},
	"windows-server-2025": {"/C/Users/ops/Documents/Datacenter-Access-Handover.docx", "ops", "Administrators"},
	"aix":                 {"/home/ops/Documents/LPAR-Recovery-Handover.docx", "ops", "staff"},
	"openvms":             {"/SYS$SYSROOT/SYSMGR/VMS_MIGRATION_HANDOVER.docx", "SYSTEM", "SYSTEM"},
	"ultrix":              {"/usr/adm/ultrix-migration-notes.docx", "root", "system"},
	"unixware":            {"/home/ops/Documents/UnixWare-ERP-Migration-Notes.docx", "ops", "other"},
	"raspios":             {"/home/pi/Documents/HomeLab-Network-Handover.docx", "pi", "pi"},
	"dragonflybsd":        {"/home/ops/Documents/HAMMER2-Recovery-Runbook.docx", "ops", "ops"},
	"hurd":                {"/home/gnu/Documents/Hurd-Buildd-Access-Notes.docx", "gnu", "gnu"},
	"arcaos":              {"/home/operator/Documents/HOSTLINK-Gateway-Handover.docx", "operator", "users"},
	"unicos":              {"/home/dkowalsk/notes/J90-Decommission-Plan.docx", "dkowalsk", "sysprog"},
	"zos":                 {"/u/kmorgan/notes/SYSA-DR-Failover-Runbook.docx", "KMORGAN", "SYSPROG"},
	"os400":               {"/home/DMUELLER/notes/ERP-Cutover-Plan.docx", "dmueller", "opsgrp"},
}

func addWordCanary(dst map[string]*vfs.Node, info env.Info) {
	target, ok := wordTargets[info.Name]
	if !ok {
		return
	}
	data := loadAsset(wordCanaryFilename)
	if len(data) == 0 {
		return
	}
	dst[target.path] = &vfs.Node{
		Mode: 0o644, Owner: target.owner, Group: target.group,
		MTime: time.Date(2026, 11, 18, 16, 42, 0, 0, time.UTC),
		Data:  data, Size: int64(len(data)),
	}
}
