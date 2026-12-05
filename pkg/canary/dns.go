package canary

import (
	"fmt"
	"io/fs"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// DNSTokenDomain is the Canarytokens DNS domain. Any arbitrary subdomain
// prepended to this domain (e.g. "<role>.<persona>."+DNSTokenDomain) triggers
// the alert and identifies which persona and decoy file was pivoted from.
const DNSTokenDomain = "rom4i9sc6lgm7to0yrsojs6fx.canarytokens.com" //nolint:gosec // intentional honeypot DNS canary domain

var dnsDecoyMTime = time.Date(2026, 11, 22, 9, 15, 0, 0, time.UTC)

func dnsHost(role, personaTag string) string {
	return role + "." + personaTag + "." + DNSTokenDomain
}

func putText(dst map[string]*vfs.Node, p, owner, group string, mode fs.FileMode, content string) {
	b := []byte(content)
	dst[p] = &vfs.Node{
		Mode:  mode,
		Owner: owner,
		Group: group,
		MTime: dnsDecoyMTime,
		Data:  b,
		Size:  int64(len(b)),
	}
}

func renderSSHConfig(alias, role, personaTag, user string, port int) string {
	return fmt.Sprintf(`# Managed by ops — internal jump hosts
Host %s
    HostName %s
    User %s
    Port %d
    ServerAliveInterval 60
    IdentityFile ~/.ssh/id_ed25519
`, alias, dnsHost(role, personaTag), user, port)
}

func addDNSDecoys(dst map[string]*vfs.Node, info env.Info) {
	switch info.Name {
	case "ubuntu-amd64":
		cfg := renderSSHConfig("ml-bastion", "bastion", "ubuntu", "mlops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/mlops/.ssh/config", "mlops", "mlops", 0o600, cfg)
		putText(dst, "/srv/models/.env", "mlops", "mlops", 0o600, fmt.Sprintf(
			"# MLflow & artifact storage credentials (prod)\n"+
				"MLFLOW_TRACKING_URI=https://%s:8443\n"+
				"DATABASE_URL=postgres://svc_mlops:M1Ops_Tr3asury_2026!@%s:5432/mlflow?sslmode=require\n"+
				"MODEL_REGISTRY_HOST=%s\n",
			dnsHost("mlflow", "ubuntu"),
			dnsHost("pg-mlops", "ubuntu"),
			dnsHost("registry", "ubuntu"),
		))

	case "fedora":
		cfg := renderSSHConfig("prod-bastion", "bastion", "fedora", "ops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# Production database & Vault endpoints\n"+
				"DATABASE_URL=postgres://svc_ledger:L3dger_Pr0d_2026!@%s:5432/ledger?sslmode=require\n"+
				"VAULT_ADDR=https://%s:8200\n",
			dnsHost("pg-prod", "fedora"),
			dnsHost("vault", "fedora"),
		))

	case "debian-riscv":
		cfg := renderSSHConfig("ci-jump", "ci-jump", "debian", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# RISC-V build runner & staging DB\n"+
				"DATABASE_URL=postgres://ci_runner:Rv64_Bu1ld_2026!@%s:5432/builds?sslmode=require\n"+
				"ARTIFACT_UPLOAD_HOST=%s\n",
			dnsHost("pg-stage", "debian"),
			dnsHost("artifacts", "debian"),
		))

	case "freebsd-amd64":
		cfg := renderSSHConfig("dr-bastion", "bastion", "freebsd", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "wheel", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/zfs-replicate.sh", "ops", "ops", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Nightly ZFS offsite snapshot replication\n"+
				"set -eu\n"+
				"TARGET=\"zfsbackup@%s\"\n"+
				"SNAP=\"zroot/data@$(date -u +%%Y%%m%%d)\"\n"+
				"zfs snapshot \"$SNAP\"\n"+
				"zfs send -c \"$SNAP\" | ssh \"$TARGET\" zfs recv -F backup/beastie-01\n",
			dnsHost("zfs-dr", "freebsd"),
		))

	case "openbsd-arm64":
		cfg := renderSSHConfig("fw-mgmt", "fw-jump", "openbsd", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "wheel", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/pf-backup.sh", "ops", "ops", 0o755, fmt.Sprintf(
			"#!/bin/ksh\n"+
				"# Archive pf.conf and WireGuard configs to secondary firewall\n"+
				"set -e\n"+
				"scp /etc/pf.conf /etc/hostname.* ops@%s:/var/backups/puffy-arm64/\n",
			dnsHost("fw-backup", "openbsd"),
		))

	case "solaris11":
		cfg := renderSSHConfig("sparc-jump", "sparc-jump", "solaris", "jwalsh", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/export/home/jwalsh/.ssh/config", "jwalsh", "staff", 0o600, cfg)
		putText(dst, "/export/home/jwalsh/scripts/zfs-offsite.sh", "jwalsh", "staff", 0o755, fmt.Sprintf(
			"#!/usr/bin/bash\n"+
				"# Replicate rpool/export snapshots to DR SPARC chassis\n"+
				"set -eu\n"+
				"DR_HOST=%s\n"+
				"SNAP=\"rpool/export/home@$(date +%%Y%%m%%d)\"\n"+
				"zfs snapshot \"$SNAP\"\n"+
				"zfs send \"$SNAP\" | ssh \"jwalsh@${DR_HOST}\" /usr/sbin/zfs recv -F drpool/sparky-t4\n",
			dnsHost("zfs-dr", "solaris"),
		))

	case "aix":
		cfg := renderSSHConfig("nim-master", "nim-master", "aix", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "system", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "staff", 0o600, cfg)
		putText(dst, "/home/ops/mksysb-offsite.sh", "ops", "staff", 0o755, fmt.Sprintf(
			"#!/usr/bin/ksh\n"+
				"# Weekly mksysb image push to off-site NIM server\n"+
				"NIM_HOST=%s\n"+
				"/usr/bin/mksysb -i /tmp/p9-lpar01.mksysb\n"+
				"/usr/bin/scp /tmp/p9-lpar01.mksysb \"nimadm@${NIM_HOST}:/export/mksysb/\"\n",
			dnsHost("nim-dr", "aix"),
		))

	case "windows11":
		cfg := renderSSHConfig("corp-bastion", "win-jump", "windows11", "Administrator", 22)
		putText(dst, "/C/Users/Administrator/.ssh/config", "Administrator", "Administrators", 0o600, cfg)
		putText(dst, "/C/Users/ops/Documents/db-sync.ps1", "ops", "Administrators", 0o644, fmt.Sprintf(
			"# Nightly SQL Server ledger export\r\n"+
				"$SqlHost = \"%s\"\r\n"+
				"$BackupShare = \"\\\\%s\\ledger-exports\"\r\n"+
				"Invoke-Sqlcmd -ServerInstance $SqlHost -Database Treasury "+
				"-Query \"EXEC dbo.sp_ExportDaily\" | "+
				"Export-Csv \"$BackupShare\\daily.csv\" -NoTypeInformation\r\n",
			dnsHost("sql-prod", "windows11"),
			dnsHost("smb-dr", "windows11"),
		))

	case "haiku":
		cfg := renderSSHConfig("haiku-git", "git-mirror", "haiku", "user", 22)
		putText(dst, "/boot/home/config/settings/ssh/config", "user", "root", 0o600, cfg)
		putText(dst, "/boot/home/.ssh/config", "user", "root", 0o600, cfg)

	case "openwrt":
		cfg := renderSSHConfig("gw-mgmt", "gw-mgmt", "openwrt", "root", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/root/backup-upload.sh", "root", "root", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Weekly OpenWrt router configuration archive\n"+
				"sysupgrade -b /tmp/openwrt-backup.tar.gz\n"+
				"scp /tmp/openwrt-backup.tar.gz backup@%s:/backups/openwrt/\n",
			dnsHost("cfg-backup", "openwrt"),
		))

	case "netbsd-vax":
		cfg := renderSSHConfig("vax-jump", "vax-jump", "netbsd", "root", 22)
		putText(dst, "/root/.ssh/config", "root", "wheel", 0o600, cfg)
		putText(dst, "/root/archive-sync.sh", "root", "wheel", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Offsite archive of /etc and /var/backups\n"+
				"tar czf - /etc /var/backups | ssh archive@%s 'cat > /srv/vax/vaxstation-01.tgz'\n",
			dnsHost("archive", "netbsd"),
		))

	case "plan9":
		putText(dst, "/usr/glenda/lib/ndb", "glenda", "glenda", 0o644, fmt.Sprintf(
			"# Local Plan 9 network database overrides\n"+
				"auth=%s authdom=corp.internal\n"+
				"sys=fs-replica dom=%s\n",
			dnsHost("auth", "plan9"),
			dnsHost("fs-replica", "plan9"),
		))
		putText(dst, "/usr/glenda/bin/rc/sync-fossil", "glenda", "glenda", 0o755, fmt.Sprintf(
			"#!/bin/rc\n"+
				"# Sync Fossil/Venti score index to offsite replica\n"+
				"hget http://%s/fossil/last-score\n",
			dnsHost("venti", "plan9"),
		))

	case "openvms":
		putText(dst, "/SYS$SYSROOT/SYSMGR/BACKUP_OFFSITE.COM", "SYSTEM", "SYSTEM", 0o644, fmt.Sprintf(
			"$! Nightly OpenVMS system disk backup to offsite vault\r\n"+
				"$ SET NOON\r\n"+
				"$ DEFINE/USER VAULT_HOST \"%s\"\r\n"+
				"$ BACKUP/IMAGE/IGNORE=INTERLOCK DKA0: SYS$SCRATCH:SYS_BACKUP.BCK/SAVE_SET\r\n"+
				"$ SFTP \"backup@%s\" /BATCHFILE=SYS$MANAGER:PUT_BACKUP.SFTP\r\n"+
				"$ EXIT\r\n",
			dnsHost("vms-vault", "openvms"),
			dnsHost("vms-vault", "openvms"),
		))

	case "ultrix":
		putText(dst, "/usr/adm/backup-offsite.sh", "root", "system", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Weekly level-0 dump to remote tape server\n"+
				"TAPE_HOST=%s\n"+
				"/etc/dump 0uf \"${TAPE_HOST}:/dev/nrmt0h\" /dev/rrz0a\n",
			dnsHost("tape-srv", "ultrix"),
		))

	default:
	}
}
