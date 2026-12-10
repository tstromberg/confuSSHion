package canary

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const dnsAssetFilename = "dns.domain"

var dnsDecoyMTime = time.Date(2026, 11, 22, 9, 15, 0, 0, time.UTC)

func dnsHost(domain, role, personaTag string) string {
	return role + "." + personaTag + "." + domain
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

func appendOrPutText(
	dst map[string]*vfs.Node,
	base *vfs.Base,
	p, owner, group string,
	mode fs.FileMode,
	addition string,
) {
	var existing []byte
	if cur, ok := dst[p]; ok && cur != nil {
		existing = cur.Data
	} else if base != nil {
		fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if st, err := fsys.Stat(p); err == nil && !st.Mode.IsDir() {
			if raw, readErr := fsys.ReadFile(p); readErr == nil {
				existing = raw
				owner = st.Owner
				group = st.Group
				mode = st.Mode.Perm()
			}
		}
	}
	if len(existing) == 0 {
		putText(dst, p, owner, group, mode, addition)
		return
	}
	if strings.Contains(string(existing), strings.TrimSpace(addition)) {
		return
	}
	var sb strings.Builder
	sb.Write(existing)
	if existing[len(existing)-1] != '\n' {
		sb.WriteByte('\n')
	}
	sb.WriteString(addition)
	putText(dst, p, owner, group, mode, sb.String())
}

// renderAuthorizedKey formats an authentic OpenSSH (or Dropbear) public key
// entry embedding the DNS canary hostname in both the OpenSSH from="..."
// restriction (when supported) and the key comment.
func renderAuthorizedKey(domain, role, personaTag, user string, withFrom, crlf bool) string {
	host := dnsHost(domain, role, personaTag)
	// Build a valid-structure wire-encoded ssh-ed25519 blob:
	// uint32(11) + "ssh-ed25519" + uint32(32) + deterministic 32-byte key.
	pub := sha256.Sum256([]byte("canary-authkey:" + personaTag + ":" + user + ":" + role))
	wire := make([]byte, 0, 4+11+4+32)
	wire = append(wire, 0, 0, 0, 11)
	wire = append(wire, "ssh-ed25519"...)
	wire = append(wire, 0, 0, 0, 32)
	wire = append(wire, pub[:]...)
	b64 := base64.StdEncoding.EncodeToString(wire)

	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	if withFrom {
		return fmt.Sprintf("from=%q ssh-ed25519 %s %s@%s%s", host, b64, user, host, nl)
	}
	return fmt.Sprintf("ssh-ed25519 %s %s@%s%s", b64, user, host, nl)
}

func renderDNSNetrc(domain, role, personaTag, login, password string, crlf bool) string {
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	return fmt.Sprintf("machine %s%s  login %s%s  password %s%s",
		dnsHost(domain, role, personaTag), nl, login, nl, password, nl)
}

func renderSSHConfig(domain, alias, role, personaTag, user string, port int) string {
	return fmt.Sprintf(`# Managed by ops — internal jump hosts
Host %s
    HostName %s
    User %s
    Port %d
    ServerAliveInterval 60
    IdentityFile ~/.ssh/id_ed25519
`, alias, dnsHost(domain, role, personaTag), user, port)
}

func addDNSDecoys(dst map[string]*vfs.Node, info env.Info) {
	domain := strings.Trim(loadTextLine(dnsAssetFilename), ".")
	if domain == "" {
		return
	}
	switch info.Name {
	case "ubuntu-amd64":
		cfg := renderSSHConfig(domain, "ml-bastion", "bastion", "ubuntu", "mlops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/mlops/.ssh/config", "mlops", "mlops", 0o600, cfg)
		putText(dst, "/srv/models/.env", "mlops", "mlops", 0o600, fmt.Sprintf(
			"# MLflow & artifact storage credentials (prod)\n"+
				"MLFLOW_TRACKING_URI=https://%s:8443\n"+
				"DATABASE_URL=postgres://svc_mlops:M1Ops_Tr3asury_2026!@%s:5432/mlflow?sslmode=require\n"+
				"MODEL_REGISTRY_HOST=%s\n",
			dnsHost(domain, "mlflow", "ubuntu"),
			dnsHost(domain, "pg-mlops", "ubuntu"),
			dnsHost(domain, "registry", "ubuntu"),
		))

	case "fedora":
		cfg := renderSSHConfig(domain, "prod-bastion", "bastion", "fedora", "ops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# Production database & Vault endpoints\n"+
				"DATABASE_URL=postgres://svc_ledger:L3dger_Pr0d_2026!@%s:5432/ledger?sslmode=require\n"+
				"VAULT_ADDR=https://%s:8200\n",
			dnsHost(domain, "pg-prod", "fedora"),
			dnsHost(domain, "vault", "fedora"),
		))

	case "openeuler-loongarch":
		cfg := renderSSHConfig(domain, "loong-bastion", "bastion", "openeuler", "ops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# openEuler LoongArch cluster & Vault endpoints\n"+
				"DATABASE_URL=postgres://svc_euler:Eu1er_Pr0d_2026!@%s:5432/eulerdb?sslmode=require\n"+
				"VAULT_ADDR=https://%s:8200\n",
			dnsHost(domain, "pg-euler", "openeuler"),
			dnsHost(domain, "vault", "openeuler"),
		))
		//nolint:gosmopolitan // authentic Simplified Chinese comment in WeCom/DingTalk webhook config
		putText(dst, "/home/ops/scripts/alert.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# 企业微信与钉钉运维告警机器人配置（勿泄露）\n"+
				"WECOM_WEBHOOK_URL=https://%s/cgi-bin/webhook/send?key=8e4b91c2-4a7d-4e11-9b30-7c2f5a1e6d04\n"+
				"DINGTALK_WEBHOOK_URL=https://%s/robot/send?access_token=6a9f3e2c8b1d4a70e5f2c9b8a1d3e6f4\n"+
				"DINGTALK_SECRET=SEC9a4c7e1b2d8f0a3c5e7b9d1f3a5c7e9b\n",
			dnsHost(domain, "wecom-gw", "openeuler"),
			dnsHost(domain, "dingtalk-gw", "openeuler"),
		))

	case "opensuse-leap", "almalinux-ua", "astra-linux", "redstar":
		addRegionalLinuxDNSDecoys(dst, info.Name, domain)

	case "debian-riscv":
		cfg := renderSSHConfig(domain, "ci-jump", "ci-jump", "debian", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# RISC-V build runner & staging DB\n"+
				"DATABASE_URL=postgres://ci_runner:Rv64_Bu1ld_2026!@%s:5432/builds?sslmode=require\n"+
				"ARTIFACT_UPLOAD_HOST=%s\n",
			dnsHost(domain, "pg-stage", "debian"),
			dnsHost(domain, "artifacts", "debian"),
		))

	case "raspios", "dragonflybsd", "unixware", "hurd":
		addExtraUnixDNSDecoys(dst, info.Name, domain)

	case "freebsd-amd64":
		cfg := renderSSHConfig(domain, "dr-bastion", "bastion", "freebsd", "ops", 22)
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
			dnsHost(domain, "zfs-dr", "freebsd"),
		))

	case "openbsd-arm64":
		cfg := renderSSHConfig(domain, "fw-mgmt", "fw-jump", "openbsd", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "wheel", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/pf-backup.sh", "ops", "ops", 0o755, fmt.Sprintf(
			"#!/bin/ksh\n"+
				"# Archive pf.conf and WireGuard configs to secondary firewall\n"+
				"set -e\n"+
				"scp /etc/pf.conf /etc/hostname.* ops@%s:/var/backups/puffy-arm64/\n",
			dnsHost(domain, "fw-backup", "openbsd"),
		))

	case "solaris11":
		cfg := renderSSHConfig(domain, "sparc-jump", "sparc-jump", "solaris", "jwalsh", 22)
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
			dnsHost(domain, "zfs-dr", "solaris"),
		))

	case "aix":
		cfg := renderSSHConfig(domain, "nim-master", "nim-master", "aix", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "system", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "staff", 0o600, cfg)
		putText(dst, "/home/ops/mksysb-offsite.sh", "ops", "staff", 0o755, fmt.Sprintf(
			"#!/usr/bin/ksh\n"+
				"# Weekly mksysb image push to off-site NIM server\n"+
				"NIM_HOST=%s\n"+
				"/usr/bin/mksysb -i /tmp/p9-lpar01.mksysb\n"+
				"/usr/bin/scp /tmp/p9-lpar01.mksysb \"nimadm@${NIM_HOST}:/export/mksysb/\"\n",
			dnsHost(domain, "nim-dr", "aix"),
		))

	case "windows11", "windows-server-2022", "windows-server-2025":
		tag := info.Name
		cfg := renderSSHConfig(domain, "corp-bastion", "win-jump", tag, "Administrator", 22)
		putText(dst, "/C/Users/Administrator/.ssh/config", "Administrator", "Administrators", 0o600, cfg)
		putText(dst, "/C/Users/ops/Documents/db-sync.ps1", "ops", "Administrators", 0o644, fmt.Sprintf(
			"# Nightly SQL Server ledger export\r\n"+
				"$SqlHost = \"%s\"\r\n"+
				"$BackupShare = \"\\\\%s\\ledger-exports\"\r\n"+
				"Invoke-Sqlcmd -ServerInstance $SqlHost -Database Treasury "+
				"-Query \"EXEC dbo.sp_ExportDaily\" | "+
				"Export-Csv \"$BackupShare\\daily.csv\" -NoTypeInformation\r\n",
			dnsHost(domain, "sql-prod", tag),
			dnsHost(domain, "smb-dr", tag),
		))

	case "windows-xp":
		cfg := renderSSHConfig(domain, "corp-bastion", "win-jump", "windows-xp", "Administrator", 22)
		putText(dst, "/C/Documents and Settings/Administrator/.ssh/config", "Administrator", "Administrators", 0o600, cfg)
		putText(dst, "/C/Documents and Settings/ops/My Documents/backup-htdocs.bat", "ops", "Administrators", 0o644, fmt.Sprintf(
			"@echo off\r\n"+
				"REM Nightly intranet backup\r\n"+
				"net use X: \\\\%s\\backups\r\n"+
				"xcopy /E /Y \"C:\\Program Files\\Apache Software Foundation\\Apache2.2\\htdocs\" X:\\office-xp01\\\r\n",
			dnsHost(domain, "smb-dr", "windows-xp"),
		))

	case "windows-311":
		putText(dst, "/C/DOCS/BACKUP.BAT", "user", "WORKGROUP", 0o644, fmt.Sprintf(
			"@ECHO OFF\r\nREM Workgroup backup script\r\nNET USE X: \\\\%s\\BACKUPS\r\nXCOPY C:\\HTTPD\\HTDOCS\\*.* X:\\WIN311\\ /S /Y\r\n",
			dnsHost(domain, "smb-dr", "windows-311"),
		))

	case "windows-95":
		putText(dst, "/C/My Documents/backup.bat", "user", "WORKGROUP", 0o644, fmt.Sprintf(
			"@ECHO OFF\r\nREM Nightly PWS backup\r\nNET USE X: \\\\%s\\BACKUPS\r\nXCOPY C:\\Inetpub\\wwwroot\\*.* X:\\WIN95\\ /E /Y\r\n",
			dnsHost(domain, "smb-dr", "windows-95"),
		))

	case "windows-nt-351":
		putText(dst, "/C/users/ops/backup.bat", "ops", "Administrators", 0o644, fmt.Sprintf(
			"@echo off\r\nREM NT 3.51 IIS backup\r\nnet use X: \\\\%s\\backups\r\nxcopy /E /Y C:\\InetPub\\wwwroot X:\\nt351\\\r\n",
			dnsHost(domain, "smb-dr", "windows-nt-351"),
		))

	case "windows-nt-40":
		putText(dst, "/C/WINNT/Profiles/ops/Personal/backup.bat", "ops", "Administrators", 0o644, fmt.Sprintf(
			"@echo off\r\nREM NT 4.0 IIS backup\r\nnet use X: \\\\%s\\backups\r\nxcopy /E /Y C:\\Inetpub\\wwwroot X:\\nt40\\\r\n",
			dnsHost(domain, "smb-dr", "windows-nt-40"),
		))

	case "haiku":
		cfg := renderSSHConfig(domain, "haiku-git", "git-mirror", "haiku", "user", 22)
		putText(dst, "/boot/home/config/settings/ssh/config", "user", "root", 0o600, cfg)
		putText(dst, "/boot/home/.ssh/config", "user", "root", 0o600, cfg)

	case "openwrt":
		cfg := renderSSHConfig(domain, "gw-mgmt", "gw-mgmt", "openwrt", "root", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/root/backup-upload.sh", "root", "root", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Weekly OpenWrt router configuration archive\n"+
				"sysupgrade -b /tmp/openwrt-backup.tar.gz\n"+
				"scp /tmp/openwrt-backup.tar.gz backup@%s:/backups/openwrt/\n",
			dnsHost(domain, "cfg-backup", "openwrt"),
		))

	case "netbsd-vax":
		cfg := renderSSHConfig(domain, "vax-jump", "vax-jump", "netbsd", "root", 22)
		putText(dst, "/root/.ssh/config", "root", "wheel", 0o600, cfg)
		putText(dst, "/root/archive-sync.sh", "root", "wheel", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Offsite archive of /etc and /var/backups\n"+
				"tar czf - /etc /var/backups | ssh archive@%s 'cat > /srv/vax/vaxstation-01.tgz'\n",
			dnsHost(domain, "archive", "netbsd"),
		))

	case "openvms":
		putText(dst, "/SYS$SYSROOT/SYSMGR/BACKUP_OFFSITE.COM", "SYSTEM", "SYSTEM", 0o644, fmt.Sprintf(
			"$! Nightly OpenVMS system disk backup to offsite vault\r\n"+
				"$ SET NOON\r\n"+
				"$ DEFINE/USER VAULT_HOST \"%s\"\r\n"+
				"$ BACKUP/IMAGE/IGNORE=INTERLOCK DKA0: SYS$SCRATCH:SYS_BACKUP.BCK/SAVE_SET\r\n"+
				"$ SFTP \"backup@%s\" /BATCHFILE=SYS$MANAGER:PUT_BACKUP.SFTP\r\n"+
				"$ EXIT\r\n",
			dnsHost(domain, "vms-vault", "openvms"),
			dnsHost(domain, "vms-vault", "openvms"),
		))

	case "ultrix":
		putText(dst, "/usr/adm/backup-offsite.sh", "root", "system", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Weekly level-0 dump to remote tape server\n"+
				"TAPE_HOST=%s\n"+
				"/etc/dump 0uf \"${TAPE_HOST}:/dev/nrmt0h\" /dev/rrz0a\n",
			dnsHost(domain, "tape-srv", "ultrix"),
		))

	case "unicos":
		putText(dst, "/home/dkowalsk/bin/acct-offsite.sh", "dkowalsk", "sysprog", 0o755, fmt.Sprintf(
			"#!/bin/sh\n"+
				"# Monthly: copy the accounting summaries to the department archive\n"+
				"# before cleanup.  rcp needs dkowalsk in ~dmfops/.rhosts over there.\n"+
				"ARCHIVE=%s\n"+
				"cd /usr/adm/acct/sum || exit 1\n"+
				"rcp -p tacct* dmfops@$ARCHIVE:/archive/sn9417/acct/\n",
			dnsHost(domain, "archive", "unicos"),
		))

	case "zos":
		putText(dst, "/u/kmorgan/bin/drftp.jcl", "KMORGAN", "SYSPROG", 0o644, fmt.Sprintf(
			"//DRFTP    JOB (SYS0001),'KMORGAN DR COPY',CLASS=A,MSGCLASS=X,\n"+
				"//             NOTIFY=&SYSUID\n"+
				"//* Weekly: ship the newest claims backup to the DR site\n"+
				"//FTP      EXEC PGM=FTP,PARM='(EXIT'\n"+
				"//SYSPRINT DD SYSOUT=*\n"+
				"//OUTPUT   DD SYSOUT=*\n"+
				"//INPUT    DD *\n"+
				"%s\n"+
				"zosdr Dr$ite2026\n"+
				"binary\n"+
				"put 'PROD.CLAIMS.BACKUP(0)' claims.backup\n"+
				"quit\n"+
				"/*\n",
			dnsHost(domain, "drftp", "zos"),
		))

	case "os400":
		putText(dst, "/home/DMUELLER/.ssh/config", "dmueller", "opsgrp", 0o600,
			renderSSHConfig(domain, "dr-lpar", "dr-lpar", "os400", "dmueller", 22))

	case "arcaos":
		cfg := renderSSHConfig(domain, "mes-jump", "mes-jump", "arcaos", "jkrueger", 22)
		putText(dst, "/home/jkrueger/.ssh/config", "jkrueger", "users", 0o600, cfg)
		putText(dst, "/home/operator/BACKUP.CMD", "operator", "users", 0o644, fmt.Sprintf(
			"/* Nightly HOSTLINK spool copy to the DR site */\r\n"+
				"'@ECHO OFF'\r\n"+
				"'CD \\PROGRAMS\\HOSTLINK\\SPOOL'\r\n"+
				"'ftp -n -s:C:\\home\\operator\\BACKUP.FTP %s'\r\n"+
				"EXIT\r\n",
			dnsHost(domain, "hl-backup", "arcaos"),
		))
		putText(dst, "/home/operator/BACKUP.FTP", "operator", "users", 0o600,
			"user hlspool H0stl1nk_Spl_26!\r\nbinary\r\nprompt\r\nmput *.SPL\r\nquit\r\n")

	case "plan9", "inferno":
		addLucentDNSDecoys(dst, info.Name, domain)

	default:
	}

	addDNSAuthorizedKeys(dst, info, domain)
	addDNSNetrc(dst, info, domain)
}

func addExtraUnixDNSDecoys(dst map[string]*vfs.Node, persona, domain string) {
	switch persona {
	case "raspios":
		cfg := renderSSHConfig(domain, "lab-bastion", "bastion", "raspios", "pi", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/pi/.ssh/config", "pi", "pi", 0o600, cfg)
		putText(dst, "/home/pi/.env", "pi", "pi", 0o600, fmt.Sprintf(
			"# Raspberry Pi telemetry & MQTT bridge\n"+
				"MQTT_BROKER=mqtts://%s:8883\n"+
				"DATABASE_URL=postgres://pi_sensors:P1_T3lem_2026!@%s:5432/sensors?sslmode=require\n",
			dnsHost(domain, "mqtt", "raspios"),
			dnsHost(domain, "pg-lab", "raspios"),
		))
	case "dragonflybsd":
		cfg := renderSSHConfig(domain, "dfly-bastion", "bastion", "dragonfly", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "wheel", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/hammer2-sync.sh", "ops", "ops", 0o755, fmt.Sprintf(
			"#!/bin/sh\n# Nightly HAMMER2 snapshot sync\nssh ops@%s hammer2 pfs-list\n",
			dnsHost(domain, "hammer-dr", "dragonfly"),
		))
	case "unixware":
		putText(dst, "/home/ops/.netrc", "ops", "other", 0o600,
			renderDNSNetrc(domain, "erp-ftp", "unixware", "uw7batch", "Uw7_L3dger_99!", false))
	case "hurd":
		cfg := renderSSHConfig(domain, "hurd-buildd", "buildd", "hurd", "gnu", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/gnu/.ssh/config", "gnu", "gnu", 0o600, cfg)
	default:
	}
}

func addRegionalLinuxDNSDecoys(dst map[string]*vfs.Node, persona, domain string) {
	switch persona {
	case "opensuse-leap":
		cfg := renderSSHConfig(domain, "nbg-bastion", "bastion", "opensuse", "ops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# openSUSE RZ2 Datenbank- und Vault-Zugangsdaten\n"+
				"DATABASE_URL=postgres://svc_suse:Suse_Rz2_2026!@%s:5432/susedb?sslmode=require\n"+
				"VAULT_ADDR=https://%s:8200\n",
			dnsHost(domain, "pg-nbg", "opensuse"),
			dnsHost(domain, "vault", "opensuse"),
		))
	case "almalinux-ua":
		cfg := renderSSHConfig(domain, "kyiv-bastion", "bastion", "almalinux", "ops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# Київ ДЦ — підключення до БД та Vault\n"+
				"DATABASE_URL=postgres://svc_kyiv:Ky1v_Pr0d_2026!@%s:5432/kyivdb?sslmode=require\n"+
				"VAULT_ADDR=https://%s:8200\n",
			dnsHost(domain, "pg-kyiv", "almalinux"),
			dnsHost(domain, "vault", "almalinux"),
		))
		putText(dst, "/home/ops/scripts/alert.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# Сповіщення ДБЖ через внутрішній Telegram-шлюз\n"+
				"TELEGRAM_API_PROXY=https://%s/bot78412093:AAHk9p2xL4mN8qR1sT5vW0yZ/sendMessage\n"+
				"TELEGRAM_CHAT_ID=-1002194857120\n",
			dnsHost(domain, "tg-gw", "almalinux"),
		))
	case "astra-linux":
		cfg := renderSSHConfig(domain, "msk-bastion", "bastion", "astra", "ops", 2222)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/.env", "ops", "ops", 0o600, fmt.Sprintf(
			"# Параметры подключения к БД и хранилищу секретов (М9)\n"+
				"DATABASE_URL=postgres://svc_astra:Astr4_M9_2026!@%s:5432/astradb?sslmode=require\n"+
				"VAULT_ADDR=https://%s:8200\n",
			dnsHost(domain, "pg-msk", "astra"),
			dnsHost(domain, "vault", "astra"),
		))
	case "redstar":
		cfg := renderSSHConfig(domain, "kcc-jump", "kcc-jump", "redstar", "ops", 22)
		putText(dst, "/root/.ssh/config", "root", "root", 0o600, cfg)
		putText(dst, "/home/ops/.ssh/config", "ops", "ops", 0o600, cfg)
		putText(dst, "/home/ops/scripts/archive-sync.sh", "ops", "ops", 0o755, fmt.Sprintf(
			"#!/bin/sh\n# 개성 지사보관소 자료기지 동기화\n"+
				"scp /var/backups/kccdb-*.sql.gz backup@%s:/srv/archive/kaesong-srv01/\n",
			dnsHost(domain, "kcc-archive", "redstar"),
		))
	default:
	}
}

type dnsAuthKeyTarget struct {
	path     string
	owner    string
	group    string
	role     string
	tag      string
	user     string
	withFrom bool
	crlf     bool
}

var dnsAuthKeyTargets = map[string][]dnsAuthKeyTarget{
	"inferno": {
		{
			path: "/n/local/home/inferno/.ssh/authorized_keys", owner: "inferno", group: "inferno",
			role: "authkey", tag: "inferno", user: "inferno", withFrom: true,
		},
	},
	"ubuntu-amd64": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "ubuntu", user: "ops", withFrom: true},
		{path: "/home/mlops/.ssh/authorized_keys", owner: "mlops", group: "mlops", role: "authkey", tag: "ubuntu", user: "mlops", withFrom: true},
		{path: "/home/ubuntu/.ssh/authorized_keys", owner: "ubuntu", group: "ubuntu", role: "authkey", tag: "ubuntu", user: "ubuntu", withFrom: true},
	},
	"fedora": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "fedora", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "fedora", user: "ops", withFrom: true},
		{path: "/home/fedora/.ssh/authorized_keys", owner: "fedora", group: "fedora", role: "authkey", tag: "fedora", user: "fedora", withFrom: true},
	},
	"openeuler-loongarch": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "openeuler", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "openeuler", user: "ops", withFrom: true},
		{
			path: "/home/openeuler/.ssh/authorized_keys", owner: "openeuler", group: "openeuler",
			role: "authkey", tag: "openeuler", user: "openeuler", withFrom: true,
		},
	},
	"opensuse-leap": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "opensuse", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "opensuse", user: "ops", withFrom: true},
		{path: "/home/suse/.ssh/authorized_keys", owner: "suse", group: "users", role: "authkey", tag: "opensuse", user: "suse", withFrom: true},
	},
	"almalinux-ua": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "almalinux", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "almalinux", user: "ops", withFrom: true},
		{path: "/home/alma/.ssh/authorized_keys", owner: "alma", group: "alma", role: "authkey", tag: "almalinux", user: "alma", withFrom: true},
	},
	"astra-linux": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "astra", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "astra", user: "ops", withFrom: true},
		{path: "/home/astra/.ssh/authorized_keys", owner: "astra", group: "astra", role: "authkey", tag: "astra", user: "astra", withFrom: true},
	},
	"redstar": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "redstar", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "redstar", user: "ops", withFrom: true},
	},
	"debian-riscv": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "debian", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "debian", user: "ci-runner", withFrom: true},
	},
	"freebsd-amd64": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "wheel", role: "authkey", tag: "freebsd", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "freebsd", user: "ops", withFrom: true},
	},
	"openbsd-arm64": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "wheel", role: "authkey", tag: "openbsd", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "ops", role: "authkey", tag: "openbsd", user: "ops", withFrom: true},
	},
	"solaris11": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "solaris", user: "jwalsh", withFrom: true},
		{
			path: "/export/home/jwalsh/.ssh/authorized_keys", owner: "jwalsh", group: "staff",
			role: "authkey", tag: "solaris", user: "jwalsh", withFrom: true,
		},
	},
	"aix": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "system", role: "authkey", tag: "aix", user: "nimadm", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "staff", role: "authkey", tag: "aix", user: "ops", withFrom: true},
	},
	"windows11": {
		{
			path: "/C/ProgramData/ssh/administrators_authorized_keys", owner: "Administrator", group: "Administrators",
			role: "authkey", tag: "windows11", user: "Administrator", withFrom: true, crlf: true,
		},
		{
			path: "/C/Users/ops/.ssh/authorized_keys", owner: "ops", group: "Administrators",
			role: "authkey", tag: "windows11", user: "ops", withFrom: true, crlf: true,
		},
	},
	"windows-xp": {
		{
			path: "/C/Documents and Settings/Administrator/.ssh/authorized_keys", owner: "Administrator", group: "Administrators",
			role: "authkey", tag: "windows-xp", user: "Administrator", withFrom: true, crlf: true,
		},
		{
			path: "/C/Documents and Settings/ops/.ssh/authorized_keys", owner: "ops", group: "Administrators",
			role: "authkey", tag: "windows-xp", user: "ops", withFrom: true, crlf: true,
		},
	},
	"windows-server-2022": {
		{
			path: "/C/ProgramData/ssh/administrators_authorized_keys", owner: "Administrator", group: "Administrators",
			role: "authkey", tag: "windows-server-2022", user: "Administrator", withFrom: true, crlf: true,
		},
		{
			path: "/C/Users/ops/.ssh/authorized_keys", owner: "ops", group: "Administrators",
			role: "authkey", tag: "windows-server-2022", user: "ops", withFrom: true, crlf: true,
		},
	},
	"windows-server-2025": {
		{
			path: "/C/ProgramData/ssh/administrators_authorized_keys", owner: "Administrator", group: "Administrators",
			role: "authkey", tag: "windows-server-2025", user: "Administrator", withFrom: true, crlf: true,
		},
		{
			path: "/C/Users/ops/.ssh/authorized_keys", owner: "ops", group: "Administrators",
			role: "authkey", tag: "windows-server-2025", user: "ops", withFrom: true, crlf: true,
		},
	},
	"haiku": {
		{
			path: "/boot/home/config/settings/ssh/authorized_keys", owner: "user", group: "root",
			role: "authkey", tag: "haiku", user: "user", withFrom: true,
		},
		{path: "/boot/home/.ssh/authorized_keys", owner: "user", group: "root", role: "authkey", tag: "haiku", user: "user", withFrom: true},
	},
	"openwrt": {
		// Dropbear uses /etc/dropbear/authorized_keys and does not support OpenSSH from="..." host patterns.
		{path: "/etc/dropbear/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "openwrt", user: "root", withFrom: false},
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "openwrt", user: "root", withFrom: false},
	},
	"netbsd-vax": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "wheel", role: "authkey", tag: "netbsd", user: "ops", withFrom: true},
		{path: "/home/ops/.ssh/authorized_keys", owner: "ops", group: "users", role: "authkey", tag: "netbsd", user: "ops", withFrom: true},
	},
	"arcaos": {
		{path: "/root/.ssh/authorized_keys", owner: "root", group: "root", role: "authkey", tag: "arcaos", user: "jkrueger", withFrom: true},
		{
			path: "/home/jkrueger/.ssh/authorized_keys", owner: "jkrueger", group: "users",
			role: "authkey", tag: "arcaos", user: "jkrueger", withFrom: true,
		},
	},
	"ultrix": {
		{path: "/usr/users/ops/.ssh/authorized_keys", owner: "ops", group: "users", role: "authkey", tag: "ultrix", user: "ops", withFrom: true},
	},
	"unicos": {
		{
			path: "/home/dkowalsk/.ssh/authorized_keys", owner: "dkowalsk", group: "sysprog",
			role: "authkey", tag: "unicos", user: "dkowalsk", withFrom: true,
		},
	},
	"zos": {
		{path: "/u/kmorgan/.ssh/authorized_keys", owner: "KMORGAN", group: "SYSPROG", role: "authkey", tag: "zos", user: "kmorgan", withFrom: true},
	},
	"os400": {
		{
			path: "/home/DMUELLER/.ssh/authorized_keys", owner: "dmueller", group: "opsgrp",
			role: "authkey", tag: "os400", user: "dmueller", withFrom: true,
		},
	},
}

func addDNSAuthorizedKeys(dst map[string]*vfs.Node, info env.Info, domain string) {
	for _, t := range dnsAuthKeyTargets[info.Name] {
		entry := renderAuthorizedKey(domain, t.role, t.tag, t.user, t.withFrom, t.crlf)
		appendOrPutText(dst, info.Base, t.path, t.owner, t.group, 0o600, entry)
	}
}

type dnsNetrcTarget struct {
	path     string
	owner    string
	group    string
	role     string
	tag      string
	login    string
	decoyVal string
	crlf     bool
}

// dnsNetrcTargets seeds platform-appropriate .netrc / _netrc entries carrying
// the DNS canary token. Plan 9 (factotum) and OpenVMS (SYS$LOGIN/TCPIP) are
// omitted because .netrc is not native there; NetBSD/vax and ULTRIX place
// operator FTP .netrc files in their non-root home directories.
var dnsNetrcTargets = map[string][]dnsNetrcTarget{
	"inferno": {
		{
			path: "/n/local/home/inferno/.netrc", owner: "inferno", group: "inferno",
			role: "ftp-images", tag: "inferno", login: "gwimages", decoyVal: "Gw_Im4ges_2026!",
		},
	},
	"ubuntu-amd64": {
		{path: "/root/.netrc", owner: "root", group: "root", role: "artifacts", tag: "ubuntu", login: "svc_mlops", decoyVal: "M1Ops_Art1fact_2026!"},
		{
			path: "/home/mlops/.netrc", owner: "mlops", group: "mlops",
			role: "artifacts", tag: "ubuntu", login: "svc_mlops", decoyVal: "M1Ops_Art1fact_2026!",
		},
	},
	"fedora": {
		{path: "/root/.netrc", owner: "root", group: "root", role: "repo-sync", tag: "fedora", login: "svc_deploy", decoyVal: "F42_D3pl0y_2026!"},
		{path: "/home/ops/.netrc", owner: "ops", group: "ops", role: "repo-sync", tag: "fedora", login: "svc_deploy", decoyVal: "F42_D3pl0y_2026!"},
	},
	"openeuler-loongarch": {
		{
			path: "/root/.netrc", owner: "root", group: "root",
			role: "repo-sync", tag: "openeuler", login: "svc_deploy", decoyVal: "Oe24_D3pl0y_2026!",
		},
		{
			path: "/home/ops/.netrc", owner: "ops", group: "ops",
			role: "repo-sync", tag: "openeuler", login: "svc_deploy", decoyVal: "Oe24_D3pl0y_2026!",
		},
	},
	"opensuse-leap": {
		{
			path: "/root/.netrc", owner: "root", group: "root",
			role: "repo-sync", tag: "opensuse", login: "svc_rz2", decoyVal: "Suse_Rz2_2026!",
		},
		{
			path: "/home/ops/.netrc", owner: "ops", group: "ops",
			role: "repo-sync", tag: "opensuse", login: "svc_rz2", decoyVal: "Suse_Rz2_2026!",
		},
	},
	"almalinux-ua": {
		{
			path: "/root/.netrc", owner: "root", group: "root",
			role: "repo-sync", tag: "almalinux", login: "svc_kyiv", decoyVal: "Alma_Ua_2026!",
		},
		{
			path: "/home/ops/.netrc", owner: "ops", group: "ops",
			role: "repo-sync", tag: "almalinux", login: "svc_kyiv", decoyVal: "Alma_Ua_2026!",
		},
	},
	"astra-linux": {
		{
			path: "/root/.netrc", owner: "root", group: "root",
			role: "repo-sync", tag: "astra", login: "svc_astra", decoyVal: "Astr4_M9_2026!",
		},
		{
			path: "/home/ops/.netrc", owner: "ops", group: "ops",
			role: "repo-sync", tag: "astra", login: "svc_astra", decoyVal: "Astr4_M9_2026!",
		},
	},
	"redstar": {
		{
			path: "/root/.netrc", owner: "root", group: "root",
			role: "ftp-archive", tag: "redstar", login: "kccsync", decoyVal: "Kcc_Juche115!",
		},
		{
			path: "/home/ops/.netrc", owner: "ops", group: "ops",
			role: "ftp-archive", tag: "redstar", login: "kccsync", decoyVal: "Kcc_Juche115!",
		},
	},
	"debian-riscv": {
		{path: "/root/.netrc", owner: "root", group: "root", role: "artifacts", tag: "debian", login: "ci_upload", decoyVal: "Rv64_Upl0ad_2026!"},
		{path: "/home/ops/.netrc", owner: "ops", group: "ops", role: "artifacts", tag: "debian", login: "ci_upload", decoyVal: "Rv64_Upl0ad_2026!"},
	},
	"freebsd-amd64": {
		{path: "/root/.netrc", owner: "root", group: "wheel", role: "ftp-dr", tag: "freebsd", login: "zfsbackup", decoyVal: "Bsd_DrSync_2026!"},
		{path: "/home/ops/.netrc", owner: "ops", group: "ops", role: "ftp-dr", tag: "freebsd", login: "zfsbackup", decoyVal: "Bsd_DrSync_2026!"},
	},
	"openbsd-arm64": {
		{path: "/root/.netrc", owner: "root", group: "wheel", role: "ftp-cfg", tag: "openbsd", login: "fwbackup", decoyVal: "Pf_B4ckup_2026!"},
		{path: "/home/ops/.netrc", owner: "ops", group: "ops", role: "ftp-cfg", tag: "openbsd", login: "fwbackup", decoyVal: "Pf_B4ckup_2026!"},
	},
	"solaris11": {
		{path: "/root/.netrc", owner: "root", group: "root", role: "ftp-dr", tag: "solaris", login: "jwalsh", decoyVal: "Sp4rc_Dr_2026!"},
		{
			path: "/export/home/jwalsh/.netrc", owner: "jwalsh", group: "staff",
			role: "ftp-dr", tag: "solaris", login: "jwalsh", decoyVal: "Sp4rc_Dr_2026!",
		},
	},
	"aix": {
		{path: "/root/.netrc", owner: "root", group: "system", role: "ftp-nim", tag: "aix", login: "nimadm", decoyVal: "Aix_N1m_2026!"},
		{path: "/home/ops/.netrc", owner: "ops", group: "staff", role: "ftp-nim", tag: "aix", login: "nimadm", decoyVal: "Aix_N1m_2026!"},
	},
	"windows11": {
		{
			path: "/C/Users/Administrator/_netrc", owner: "Administrator", group: "Administrators",
			role: "artifacts", tag: "windows11", login: "svc_render", decoyVal: "W1n_R3nder_2026!", crlf: true,
		},
		{
			path: "/C/Users/ops/_netrc", owner: "ops", group: "Administrators",
			role: "artifacts", tag: "windows11", login: "svc_render", decoyVal: "W1n_R3nder_2026!", crlf: true,
		},
	},
	"windows-xp": {
		{
			path: "/C/Documents and Settings/Administrator/_netrc", owner: "Administrator", group: "Administrators",
			role: "artifacts", tag: "windows-xp", login: "intranet_bk", decoyVal: "Xp_Ap4che_2008!", crlf: true,
		},
	},
	"windows-server-2022": {
		{
			path: "/C/Users/Administrator/_netrc", owner: "Administrator", group: "Administrators",
			role: "artifacts", tag: "windows-server-2022", login: "svc_backup", decoyVal: "W22_IisBkp_2026!", crlf: true,
		},
	},
	"windows-server-2025": {
		{
			path: "/C/Users/Administrator/_netrc", owner: "Administrator", group: "Administrators",
			role: "artifacts", tag: "windows-server-2025", login: "svc_ml", decoyVal: "W25_L40s_2026!", crlf: true,
		},
	},
	"haiku": {
		{path: "/boot/home/.netrc", owner: "user", group: "root", role: "pkg-mirror", tag: "haiku", login: "hpkg_sync", decoyVal: "H4iku_Pkg_2026!"},
	},
	"openwrt": {
		{path: "/root/.netrc", owner: "root", group: "root", role: "ftp-cfg", tag: "openwrt", login: "gwbackup", decoyVal: "Wrt_Cfg_2026!"},
	},
	"netbsd-vax": {
		{path: "/home/ops/.netrc", owner: "ops", group: "users", role: "ftp-archive", tag: "netbsd", login: "vaxarch", decoyVal: "Vax_Arch_2026!"},
	},
	"arcaos": {
		{
			path: "/home/operator/.netrc", owner: "operator", group: "users",
			role: "ftp-spool", tag: "arcaos", login: "hlspool", decoyVal: "H0stl1nk_Spl_26!",
		},
	},
	"ultrix": {
		{
			path: "/usr/users/ops/.netrc", owner: "ops", group: "users",
			role: "ftp-archive", tag: "ultrix", login: "decops", decoyVal: "Ultrix_Tape_94!",
		},
	},
	"unicos": {
		{
			path: "/home/mrivera/.netrc", owner: "mrivera", group: "climate",
			role: "mss", tag: "unicos", login: "mrivera", decoyVal: "Ccm3_Runs_1999",
		},
	},
}

func addDNSNetrc(dst map[string]*vfs.Node, info env.Info, domain string) {
	for _, t := range dnsNetrcTargets[info.Name] {
		stanza := renderDNSNetrc(domain, t.role, t.tag, t.login, t.decoyVal, t.crlf)
		appendOrPutText(dst, info.Base, t.path, t.owner, t.group, 0o600, stanza)
	}
}

// addLucentDNSDecoys adds the Bell Labs systems' decoys: Plan 9's network
// database and Fossil sync, and Inferno's grid sync script.
func addLucentDNSDecoys(dst map[string]*vfs.Node, persona, domain string) {
	switch persona {
	case "plan9":
		putText(dst, "/usr/glenda/lib/ndb", "glenda", "glenda", 0o644, fmt.Sprintf(
			"# Local Plan 9 network database overrides\n"+
				"auth=%s authdom=corp.internal\n"+
				"sys=fs-replica dom=%s\n",
			dnsHost(domain, "auth", "plan9"),
			dnsHost(domain, "fs-replica", "plan9"),
		))
		putText(dst, "/usr/glenda/bin/rc/sync-fossil", "glenda", "glenda", 0o755, fmt.Sprintf(
			"#!/bin/rc\n"+
				"# Sync Fossil/Venti score index to offsite replica\n"+
				"hget http://%s/fossil/last-score\n",
			dnsHost(domain, "venti", "plan9"),
		))

	case "inferno":
		putText(dst, "/usr/inferno/lib/gridsync", "inferno", "inferno", 0o775, fmt.Sprintf(
			"#!/dis/sh\n"+
				"# Pull the grid's Dis modules from the build node\n"+
				"load std\n"+
				"mount -A tcp!%s!styx /n/remote\n"+
				"for m in /n/remote/dis/grid/*.dis {cp $m /dis/grid}\n"+
				"unmount /n/remote\n",
			dnsHost(domain, "build", "inferno"),
		))
	default:
	}
}
