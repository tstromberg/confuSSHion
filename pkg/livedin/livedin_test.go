package livedin

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/arcaos"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/endeavouros"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/inferno"
	"github.com/tstromberg/confuSSHion/pkg/env/irix"
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/netlinkgpon"
	"github.com/tstromberg/confuSSHion/pkg/env/nextstep"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/rhapsody"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/env/wolfi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func allRealPersonas(t *testing.T) []env.Persona {
	t.Helper()
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatalf("construct persona: %v", err)
		}
		return p
	}
	baseRoot := func() map[string]*vfs.Node {
		return map[string]*vfs.Node{
			"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: time.Now().UTC(), Size: 512},
		}
	}
	return []env.Persona{
		must(ubuntuamd64.New(baseRoot(), ubuntuamd64.Config{})),
		must(endeavouros.New(baseRoot(), endeavouros.Config{})),
		must(nixos.New(baseRoot(), nixos.Config{})),
		must(fedora.New(baseRoot(), fedora.Config{})),
		must(openeuler.New(baseRoot(), openeuler.Config{})),
		must(opensuse.New(baseRoot(), opensuse.Config{})),
		must(almalinux.New(baseRoot(), almalinux.Config{})),
		must(astralinux.New(nil, astralinux.Config{})),
		must(redstar.New(nil, redstar.Config{})),
		must(debianamd64.New(baseRoot(), debianamd64.Config{})),
		must(debianriscv.New(baseRoot(), debianriscv.Config{})),
		must(freebsdamd64.New(baseRoot(), freebsdamd64.Config{})),
		must(freebsdamd64.New(baseRoot(), freebsdamd64.Config{ReferenceHost: "smaug"})),
		must(openbsdarm64.New(baseRoot(), openbsdarm64.Config{})),
		must(solaris11.New(baseRoot(), solaris11.Config{})),
		must(aix73.New(baseRoot(), aix73.Config{})),
		must(windows11.New(nil, windows11.Config{})),
		must(windows11.NewXP(nil, windows11.Config{})),
		must(windows11.NewServer2022(nil, windows11.Config{})),
		must(windows11.NewServer2025(nil, windows11.Config{})),
		must(windows11.NewWin311(nil, windows11.Config{})),
		must(windows11.NewWin95(nil, windows11.Config{})),
		must(windows11.NewNT351(nil, windows11.Config{})),
		must(windows11.NewNT40(nil, windows11.Config{})),
		must(haiku.New(baseRoot(), haiku.Config{})),
		must(openwrt.New(baseRoot(), openwrt.Config{})),
		must(netlinkgpon.New(nil, netlinkgpon.Config{})),
		must(hisilicon.New(nil, hisilicon.Config{})),
		must(plan9.New(nil, plan9.Config{})),
		must(inferno.New(nil, inferno.Config{})),
		must(openvms.New(nil, openvms.Config{})),
		must(netbsdvax.New(baseRoot(), netbsdvax.Config{})),
		must(ultrix.New(baseRoot(), ultrix.Config{})),
		must(unixware.New(nil, unixware.Config{})),
		must(raspios.New(nil, raspios.Config{})),
		must(dragonflybsd.New(nil, dragonflybsd.Config{})),
		must(hurd.New(nil, hurd.Config{})),
		must(arcaos.New(nil, arcaos.Config{})),
		must(wolfi.New(nil, wolfi.Config{})),
		must(macos.New(nil, macos.Config{})),
		must(rhapsody.New(nil, rhapsody.Config{})),
		must(nextstep.New(nil, nextstep.Config{})),
		must(irix.New(nil, irix.Config{})),
	}
}

var expectedSeedPaths = map[string][]string{
	"ubuntu-amd64": {
		"/srv/models/nohup.out",
		"/srv/models/train_v2.py",
		"/srv/models/weights/epoch3_backup.pt",
		"/etc/apt/sources.list.d/ubuntu.sources",
		"/var/spool/cron/crontabs/root",
		"/var/log/unattended-upgrades/unattended-upgrades.log",
		"/home/deploy/.bash_history",
		"/var/log/auth.log",
		"/var/log/apt/history.log",
		"/var/backups/mysql/backup.log",
		"/etc/ssh/sshd_config.bak",
	},
	"endeavouros": {
		"/home/alex/.bash_history",
		"/home/alex/.config/fish/config.fish",
		"/home/alex/notes/zfs-tuning.md",
		"/home/deploy/.bash_history",
		"/etc/pacman.d/endeavouros-mirrorlist.pacnew",
		"/var/spool/cron/root",
		"/var/log/auth.log",
		"/tmp/nvidia-smi-check.log",
		"/data/vllm/bench-qwen38.json",
	},
	"fedora": {
		"/home/ops/deploy-notes.txt",
		"/home/ops/scripts/check-services.sh",
		"/etc/yum.repos.d/fedora.repo",
		"/etc/chrony.conf",
		"/var/spool/cron/root",
		"/var/log/messages",
		"/var/log/secure",
		"/var/log/dnf5.log",
		"/home/admin/.bash_history",
		"/home/deploy/.bash_history",
		"/etc/ssh/sshd_config.rpmnew",
	},
	"openeuler-loongarch": {
		"/home/ops/loong-notes.txt",
		"/home/ops/运维记录.md",                 //nolint:gosmopolitan // authentic Simplified Chinese filename
		"/home/ops/Documents/信创迁移清单.txt",    //nolint:gosmopolitan // authentic Simplified Chinese filename
		"/home/ops/Documents/上线前检查表.md",     //nolint:gosmopolitan // authentic Simplified Chinese filename
		"/home/ops/Documents/A-Tune调优记录.md", //nolint:gosmopolitan // authentic Simplified Chinese filename
		"/home/ops/scripts/notify_alert.sh",
		"/etc/atuned/atuned.cnf",
		"/home/lwang/scripts/check_health.sh",
		"/home/zchen/交接说明.txt", //nolint:gosmopolitan // authentic Simplified Chinese filename
		"/home/admin/.bash_history",
		"/home/deploy/.bash_history",
		"/etc/yum.repos.d/openEuler.repo",
		"/etc/chrony.conf",
		"/var/log/messages",
		"/var/log/secure",
		"/var/log/dnf.log",
		"/etc/ssh/sshd_config.rpmnew",
	},
	"opensuse-leap": {
		"/etc/chrony.conf",
		"/etc/zypp/repos.d/repo-oss.repo",
		"/etc/snapper/configs/root",
		"/home/ops/Documents/wartungsfenster-rz2.txt",
		"/home/ops/scripts/snapper-audit.sh",
		"/var/log/zypp/history",
		"/var/log/messages",
	},
	"almalinux-ua": {
		"/etc/chrony.conf",
		"/etc/yum.repos.d/almalinux-ua.repo",
		"/etc/ups/upsmon.conf",
		"/home/ops/Documents/регламент-обслуговування.txt",
		"/home/ops/scripts/ups-telegram-alert.sh",
		"/var/log/ups-power.log",
		"/var/log/messages",
	},
	"astra-linux": {
		"/etc/fstab",
		"/etc/chrony/chrony.conf",
		"/etc/apt/sources.list",
		"/etc/apt/sources.list.d/astra-docker.list",
		"/etc/parsec/aud.conf",
		"/etc/ssh/sshd_config.ucf-old",
		"/var/spool/cron/crontabs/root",
		"/var/spool/mail/root",
		"/home/ops/Documents/регламент-мрд-parsec.txt",
		"/home/ops/Documents/журнал-обновлений-1.7.5.md",
		"/home/ops/Documents/продление-гост-сертификатов.md",
		"/home/ops/scripts/parsec-audit.sh",
		"/home/ops/scripts/check-gost-certs.sh",
		"/home/emorozova/передача-дел.txt",
		"/home/astra/Documents/aldpro-domain-notes.txt",
		"/var/log/parsec/audit.log",
		"/var/log/parsec/audit.log.1.gz",
		"/var/log/apt/history.log",
		"/var/log/syslog",
		"/var/log/syslog.2.gz",
	},
	"redstar": {
		"/etc/fstab",
		"/etc/ntp.conf",
		"/etc/yum.repos.d/redstar-kcc.repo",
		"/etc/sysconfig/iptables",
		"/etc/ssh/sshd_config.rpmorig",
		"/root/anaconda-ks.cfg",
		"/root/install.log",
		"/var/spool/cron/root",
		"/var/spool/mail/root",
		"/home/ops/Documents/봉사기-점검일지.txt",
		"/home/ops/Documents/자료기지-보관절차.txt",
		"/home/ops/Documents/주체115년-4분기-보안점검표.txt",
		"/home/ops/scripts/pg-backup.sh",
		"/home/ops/scripts/check-rtscan.sh",
		"/home/kcc/Documents/저장소-동기화안내.txt",
		"/home/ckim/작업메모.txt",
		"/home/rpak/인계서.txt",
		"/var/backups/kccdb-20261204.sql.gz",
		"/var/log/rtscan.log",
		"/var/log/opprc.log",
		"/var/log/rsbav.log",
		"/var/log/audit/audit.log",
		"/var/log/messages",
		"/var/log/messages-20261122.gz",
	},
	"debian-amd64": {
		"/home/ops/.bash_history",
		"/home/ops/notes/zfs-scrub.md",
		"/home/deploy/.bash_history",
		"/var/spool/cron/crontabs/root",
		"/var/log/auth.log",
		"/var/log/apt/history.log",
		"/tmp/zpool-status.txt",
	},
	"nixos": {
		"/root/.bash_history",
		"/home/ops/.bash_history",
		"/home/ops/notes/pg18-hugepages.md",
		"/home/ops/notes/zrepl-gandalf.md",
		"/home/deploy/.bash_history",
		"/tmp/zpool-status.txt",
		"/tmp/pg-bloat-check.sql",
		"/tmp/nixos-gen32-diff.txt",
		"/var/log/zrepl.log",
		"/var/log/auth.log",
	},
	"debian-riscv": {
		"/srv/build/last-build.log",
		"/home/ops/src/bench-rv64/bench.c",
		"/etc/fstab",
		"/etc/apt/sources.list.d/debian.sources",
		"/var/spool/cron/crontabs/root",
		"/var/log/apt/history.log",
		"/var/log/dpkg.log",
		"/home/rgarcia/handover.txt",
		"/home/deploy/.bash_history",
		"/etc/ssh/sshd_config.ucf-old",
	},
	"freebsd-amd64": {
		"/var/mail/root",
		"/etc/rc.conf.bak",
		"/tmp/zfs-send.err",
		"/var/backups/master.passwd.bak",
	},
	"openbsd-arm64": {
		"/var/mail/root",
		"/etc/pf.conf.old",
		"/var/backups/etc_pf.conf.current",
		"/root/syspatch.log",
	},
	"solaris11": {
		"/etc/ipf/ipf.conf.pre-2026",
		"/var/mail/jwalsh",
		"/var/mail/root",
		"/export/home/jwalsh/dead.letter",
		"/tmp/truss-sshd.out",
	},
	"aix": {
		"/root/smit.log",
		"/root/smit.script",
		"/home/ops/lpar-notes.txt",
		"/var/adm/sulog",
	},
	"windows11": {
		"/C/Users/Administrator/Downloads/npp.8.7.Installer.x64.exe",
		"/C/Users/ops/Downloads/blender-4.2.1-windows-x64.zip",
		"/C/Users/Administrator/Desktop/TODO.txt",
		"/C/Temp/blender_crash.txt",
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"/C/Users/mreed/Documents/Studio-Lighting-Notes.txt",
		"/C/Windows/Logs/CBS/CBS.log",
		"/C/Windows/Prefetch/BLENDER.EXE-7F3A19C2.pf",
	},
	"windows-xp": {
		"/C/Documents and Settings/Administrator/Desktop/TODO.txt",
		"/C/Documents and Settings/ops/Desktop/apache-notes.txt",
		"/C/cygwin/etc/sshd_config.bak",
		"/C/Temp/netcheck.log",
		"/C/boot.ini",
		"/C/Windows/WindowsUpdate.log",
		"/C/Windows/KB958644.log",
		"/C/Documents and Settings/Administrator/My Documents/XP-EOL-Exception-2014.pdf",
		"/C/Documents and Settings/jcarter/My Documents/Timesheet-Q3-2015.xls",
	},
	"windows-server-2022": {
		"/C/Users/Administrator/Downloads/npp.8.7.Installer.x64.exe",
		"/C/Users/Administrator/Desktop/TODO.txt",
		"/C/ProgramData/ssh/sshd_config.bak",
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"/C/Users/deploy/Documents/release-notes.txt",
		"/C/Tools/Sysinternals/procexp64.exe",
		"/C/Backups/backup.log",
	},
	"windows-server-2025": {
		"/C/Users/Administrator/Downloads/npp.8.7.Installer.x64.exe",
		"/C/Users/Administrator/Desktop/TODO.txt",
		"/C/ProgramData/ssh/sshd_config.bak",
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"/C/Users/kpatel/Documents/cuda-12.8-notes.txt",
		"/C/ProgramData/NVIDIA Corporation/NVSMI/nvml.log",
		"/C/Scripts/Monitor-L40S.ps1",
	},
	"windows-311": {
		"/C/DOCS/TODO.TXT",
		"/C/AUTOEXEC.BAK",
		"/C/TEMP/MEM.TXT",
		"/C/IO.SYS",
		"/C/DOS/HIMEM.SYS",
		"/C/WINDOWS/PROGMAN.INI",
		"/C/WP51/MEMO95.WP",
		"/C/LOTUS123/BUDGET96.WK1",
		"/C/DOCS/Y2KMEMO.TXT",
	},
	"windows-95": {
		"/C/My Documents/TODO.TXT",
		"/C/AUTOEXEC.BAK",
		"/C/TEMP/scandisk.log",
		"/C/SETUPLOG.TXT",
		"/C/WINDOWS/SYSTEM.DAT",
		"/C/My Documents/Y2K-Audit-1999.doc",
		"/C/Downloads/winamp205.exe",
	},
	"windows-nt-351": {
		"/C/users/default/TODO.txt",
		"/C/TEMP/ntbackup.log",
		"/C/WINNT35/system32/drivers/etc/hosts.bak",
		"/C/boot.ini",
		"/C/WINNT35/repair/setup.log",
		"/C/WINNT35/system32/LogFiles/W3SVC/in970314.log",
		"/C/SCRIPTS/tape_backup.cmd",
	},
	"windows-nt-40": {
		"/C/WINNT/Profiles/Administrator/Personal/TODO.txt",
		"/C/WINNT/Profiles/ops/Personal/sp6a-notes.txt",
		"/C/TEMP/iis4-audit.log",
		"/C/WINNT/iis4.log",
		"/C/WINNT/Q246009.log",
		"/C/WINNT/system32/LogFiles/W3SVC1/ex000102.log",
		"/C/WINNT/Profiles/Administrator/Personal/Y2K-Signoff-2000.doc",
	},
	"haiku": {
		"/boot/home/mail/in/Re__beta5_wifi_driver_notes",
		"/boot/home/Desktop/notes.txt",
		"/boot/home/Downloads/git-2.45.2-1-x86_64.hpkg",
		"/boot/system/cache/tmp/pkgman-check.log",
	},
	"openwrt": {
		"/tmp/dhcp.leases",
		"/etc/config/firewall.bak",
		"/etc/crontabs/root",
		"/etc/ethers",
		"/root/.ash_history",
		"/root/sysupgrade-backup-2026-10.tar.gz",
	},
	"netlink-gpon": {
		"/root/.ash_history",
		"/var/config/lastgood.xml.bak",
		"/tmp/dhcp.leases",
		"/tmp/pon_status.txt",
		"/var/log/boa_access.log",
	},
	"hisilicon-dvr": {
		"/root/.ash_history",
		"/mnt/mtd/Config/General.bak",
		"/mnt/mtd/Log/motion.log",
		"/var/log/uc-httpd.log",
	},
	"inferno": {
		"/usr/inferno/notes",
		"/usr/inferno/tmp/scan.sh",
		"/n/local/var/log/syslog",
		"/n/local/var/log/auth.log",
		"/usr/akaur/src/envd/envd.b",
		"/services/logs/collect",
	},
	"plan9": {
		"/usr/glenda/tmp/notes",
		"/usr/glenda/tmp/test.c",
		"/mail/box/glenda/mbox",
		"/sys/log/cron",
	},
	"openvms": {
		"/SYS$SYSROOT/SYSMGR/OPERATOR.LOG",
		"/SYS$SYSROOT/SYSMGR/NIGHTLY_BACKUP.COM",
		"/SYS$SYSROOT/SYSMGR/SYSTARTUP_VMS.OLD",
		"/DSA0/USERS/OPS/NOTES.TXT",
	},
	"netbsd-vax": {
		"/home/ops/notes.txt",
		"/home/ops/dead.letter",
		"/var/mail/root",
		"/etc/rc.conf.old",
	},
	"arcaos": {
		"/POPUPLOG.OS2",
		"/home/operator/CHECKLST.TXT",
		"/PROGRAMS/HOSTLINK/HOSTLINK.BAK",
		"/PROGRAMS/HOSTLINK/SPOOL/0001204.SPL",
		"/var/log/messages",
	},
	"ultrix": {
		"/usr/users/ops/notes.txt",
		"/usr/users/ops/Makefile.old",
		"/usr/adm/sulog",
		"/usr/tmp/core",
	},
	"unixware": {
		"/home/mhenderson/erp-notes.txt",
		"/home/mhenderson/backup-ledger.sh",
		"/etc/vfstab.bak",
		"/var/adm/sulog",
	},
	"raspios": {
		"/home/pi/scripts/read_bme280.py",
		"/home/pi/docker-compose.yml",
		"/home/pi/pi-notes.txt",
		"/boot/firmware/config.txt.bak",
	},
	"dragonflybsd": {
		"/home/dillon/hammer2-notes.txt",
		"/etc/rc.conf.bak",
		"/var/mail/root",
		"/var/log/auth.log",
	},
	"hurd": {
		"/home/gnu/hurd-notes.txt",
		"/home/gnu/check-translators.sh",
		"/etc/network/interfaces.orig",
		"/var/log/auth.log",
	},
	"freebsd-arm64": {
		"/etc/rc.conf.bak",
		"/var/log/auth.log",
		"/home/ops/.sh_history",
	},
	"wolfi": {
		"/root/.ash_history",
		"/home/nonroot/build-notes.txt",
		"/var/log/apk.log",
		"/tmp/apko-sbom.json",
	},
	"macos": {
		"/var/root/.zsh_history",
		"/Users/mara/Desktop/studio-checklist.txt",
		"/var/log/system.log",
		"/tmp/archive-scan.log",
	},
	"rhapsody": {
		"/var/root/.cshrc",
		"/Users/mara/Documents/yellowbox-notes.txt",
		"/var/log/system.log",
	},
	"nextstep": {
		"/Users/mara/README.txt",
		"/usr/adm/messages",
		"/tmp/npd.log",
	},
	"irix": {
		"/usr/people/mara/.cshrc",
		"/usr/people/mara/render-notes.txt",
		"/var/adm/SYSLOG",
		"/usr/tmp/xfs_check.log",
	},
}

func TestSeedBaseAll14PersonasWithCanaryComposition(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	for _, p := range allRealPersonas(t) {
		info := p.Info()
		t.Run(info.Name, func(t *testing.T) {
			lived := SeedBaseAt(info, refNow)
			if lived == nil || lived == info.Base {
				t.Fatalf("SeedBaseAt(%s) returned unmodified base", info.Name)
			}

			// Layer canary.SeedBase on top exactly as holodeck does.
			info.Base = lived
			combined := canary.SeedBase(info)
			if combined == nil {
				t.Fatalf("canary.SeedBase(%s) returned nil", info.Name)
			}

			fsys := &vfs.FS{Base: combined, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			wantPaths := expectedSeedPaths[info.Name]
			if len(wantPaths) == 0 {
				t.Fatalf("missing expectedPaths entry for %s", info.Name)
			}
			mtimes := make(map[time.Time]bool)
			for _, wp := range wantPaths {
				st, err := fsys.Stat(wp)
				if err != nil {
					t.Errorf("Stat(%s) error = %v", wp, err)
					continue
				}
				if st.Size <= 0 {
					t.Errorf("%s has zero size", wp)
				}
				mtimes[st.MTime] = true
			}
			if len(mtimes) < 2 {
				t.Errorf("%s timestamps not stratified: only %d distinct mtime(s)", info.Name, len(mtimes))
			}
		})
	}
}

func TestHistoryAndFstabPreserveAllLayers(t *testing.T) {
	const (
		testWebDAVHost     = "webdav.example.invalid"
		testWebDAVURL      = "https://" + testWebDAVHost
		testWebDAVIdentURL = "https://testuser:testpass@" + testWebDAVHost
	)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "webdav.url"), []byte(testWebDAVIdentURL+"\n"), 0o600); err != nil {
		t.Fatalf("write webdav.url: %v", err)
	}
	canary.SetAssetDir(dir)
	t.Cleanup(func() { canary.SetAssetDir("") })

	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	// Ubuntu: persona + livedin + canary in /root/.bash_history and /etc/fstab.
	uEnv, err := ubuntuamd64.New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: refNow, Size: 512},
	}, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}
	uInfo := uEnv.Info()
	uInfo.Base = SeedBaseAt(uInfo, refNow)
	uBase := canary.SeedBase(uInfo)
	uFS := &vfs.FS{Base: uBase, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	hist, err := uFS.ReadFile("/root/.bash_history")
	if err != nil {
		t.Fatalf("ReadFile(/root/.bash_history): %v", err)
	}
	for _, want := range []string{"apt list --upgradable", "nvidia-smi", testWebDAVIdentURL} {
		if !strings.Contains(string(hist), want) {
			t.Errorf("ubuntu /root/.bash_history missing %q", want)
		}
	}

	fstab, err := uFS.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("ReadFile(/etc/fstab): %v", err)
	}
	for _, want := range []string{"/srv/models", testWebDAVURL} {
		if !strings.Contains(string(fstab), want) {
			t.Errorf("ubuntu /etc/fstab missing %q", want)
		}
	}

	// Windows 11: livedin PowerShell history + canary WebDAV commands preserved together.
	wEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("windows11.New: %v", err)
	}
	wInfo := wEnv.Info()
	wInfo.Base = SeedBaseAt(wInfo, refNow)
	wBase := canary.SeedBase(wInfo)
	wFS := &vfs.FS{Base: wBase, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}

	psHist, err := wFS.ReadFile("/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")
	if err != nil {
		t.Fatalf("ReadFile(ConsoleHost_history.txt): %v", err)
	}
	for _, want := range []string{"nvidia-smi", "ipconfig /all", "cmdkey /generic:" + testWebDAVHost} {
		if !strings.Contains(string(psHist), want) {
			t.Errorf("windows ConsoleHost_history.txt missing %q", want)
		}
	}
}

func runPersonaCmd(t *testing.T, p env.Persona, refNow time.Time, user, group, cmdline string) (stdout string, exitCode int) {
	t.Helper()
	info := p.Info()
	base := SeedBaseAt(info, refNow)
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: user, Group: group}
	var out, errBuf bytes.Buffer
	initEnv := p.InitialEnv(user)
	sh := shell.New(fsys, 1200, initEnv["HOME"], initEnv)
	sh.Cmds = p.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	rc := sh.RunCommand(context.Background(), cmdline)
	return out.String(), rc
}

func TestUserDatabaseCommandsReflectLivedInAccounts(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	// Ubuntu: verify pre-existing base /etc/group is preserved AND merged, and
	// getent/groups/id all reflect lived-in accounts and supplementary groups.
	existingBase := map[string]*vfs.Node{
		"/":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: refNow, Size: 512},
		"/etc":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: refNow, Size: 512},
		"/etc/group": {Mode: 0o644, Owner: "root", Group: "root", MTime: refNow, Data: []byte("root:x:0:\nsudo:x:27:\ncustombase:x:500:\n"), Size: 38},
	}
	uEnv, err := ubuntuamd64.New(existingBase, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}
	fEnv, err := fedora.New(nil, fedora.Config{})
	if err != nil {
		t.Fatalf("fedora.New: %v", err)
	}
	oEnv, err := openbsdarm64.New(nil, openbsdarm64.Config{})
	if err != nil {
		t.Fatalf("openbsdarm64.New: %v", err)
	}
	fbEnv, err := freebsdamd64.New(nil, freebsdamd64.Config{})
	if err != nil {
		t.Fatalf("freebsdamd64.New: %v", err)
	}
	sEnv, err := solaris11.New(map[string]*vfs.Node{
		"/":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: refNow, Size: 512},
		"/usr":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", MTime: refNow, Size: 512},
		"/usr/bin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", MTime: refNow, Size: 512},
		"/usr/bin/id": {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
	}, solaris11.Config{})
	if err != nil {
		t.Fatalf("solaris11.New: %v", err)
	}

	checks := []struct {
		name  string
		p     env.Persona
		user  string
		group string
		cmd   string
		wants []string
	}{
		{"ubuntu-groups-self", uEnv, "mlops", "mlops", "groups", []string{"sudo", "docker", "video"}},
		{"ubuntu-groups-user", uEnv, "root", "root", "groups mchen", []string{"mchen", "docker", "render"}},
		{"ubuntu-id-user", uEnv, "root", "root", "id mchen", []string{"uid=1002(mchen)", "(docker)", "(video)"}},
		{"ubuntu-getent-passwd", uEnv, "root", "root", "getent passwd dpatel", []string{"Dev Patel (offboarded)"}},
		{"ubuntu-getent-group-base", uEnv, "root", "root", "getent group custombase", []string{"custombase:x:500:"}},
		{"fedora-id-selinux", fEnv, "root", "root", "id knovak", []string{"uid=1002(knovak)", "(wheel)", "context=unconfined_u:"}},
		{"openbsd-id-groups", oEnv, "root", "wheel", "id mellis", []string{"uid=1001(mellis)", "0(wheel)", "20(staff)"}},
		{"freebsd-getent-passwd", fbEnv, "root", "wheel", "getent passwd ahansen", []string{"Anders Hansen"}},
		{"freebsd-groups-user", fbEnv, "root", "wheel", "groups ahansen", []string{"wheel", "staff"}},
		{"solaris-id-supplementary", sEnv, "jwalsh", "staff", "id -a", []string{"uid=1001(jwalsh)", "14(sysadmin)"}},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			out, rc := runPersonaCmd(t, tc.p, refNow, tc.user, tc.group, tc.cmd)
			if rc != 0 {
				t.Fatalf("%s rc=%d out=%q", tc.cmd, rc, out)
			}
			for _, w := range tc.wants {
				if !strings.Contains(out, w) {
					t.Errorf("%s out = %q, want substring %q", tc.cmd, out, w)
				}
			}
		})
	}
}

func TestUserDatabaseAuthenticityAcrossPersonas(t *testing.T) {
	// Verify no placeholder hash strings remain in AIX / OpenWrt and ULTRIX uses DES hashes.
	aixEnv, err := aix73.New(nil, aix73.Config{})
	if err != nil {
		t.Fatalf("aix73.New: %v", err)
	}
	aixFS := &vfs.FS{Base: aixEnv.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	secRaw, err := aixFS.ReadFile("/etc/security/passwd")
	if err != nil || strings.Contains(string(secRaw), "placeholder") {
		t.Errorf("AIX /etc/security/passwd err=%v contains placeholder=%v", err, strings.Contains(string(secRaw), "placeholder"))
	}

	wrtEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatalf("openwrt.New: %v", err)
	}
	wrtFS := &vfs.FS{Base: wrtEnv.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	wrtShadow, err := wrtFS.ReadFile("/etc/shadow")
	if err != nil || strings.Contains(string(wrtShadow), "placeholder") {
		t.Errorf("OpenWrt /etc/shadow err=%v contains placeholder=%v", err, strings.Contains(string(wrtShadow), "placeholder"))
	}

	ultEnv, err := ultrix.New(nil, ultrix.Config{})
	if err != nil {
		t.Fatalf("ultrix.New: %v", err)
	}
	ultFS := &vfs.FS{Base: ultEnv.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	ultPasswd, err := ultFS.ReadFile("/etc/passwd")
	if err != nil || strings.Contains(string(ultPasswd), ":x:") {
		t.Errorf("ULTRIX /etc/passwd err=%v still contains Linux-style :x: shadow token", err)
	}

	// Windows 11: net user & net localgroup reflect mreed and svc_render.
	wEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("windows11.New: %v", err)
	}
	wFS := &vfs.FS{Base: wEnv.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	var wOut, wErr bytes.Buffer
	wRC := wEnv.RunExec(context.Background(), env.ExecRequest{
		FS: wFS, Stdout: &wOut, Stderr: &wErr, Home: "/C/Users/Administrator", Cmd: "net user",
	})
	if wRC != 0 || !strings.Contains(wOut.String(), "mreed") || !strings.Contains(wOut.String(), "svc_render") {
		t.Errorf("windows `net user` = %q (rc=%d), want mreed and svc_render", wOut.String(), wRC)
	}
}

func TestSymlinkedOSDirsPreserved(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		build    func() env.Info
		symlinks []string
	}{
		{
			name: "openwrt",
			build: func() env.Info {
				e, err := openwrt.New(nil, openwrt.Config{})
				if err != nil {
					t.Fatalf("openwrt.New: %v", err)
				}
				return e.Info()
			},
			symlinks: []string{"/var"},
		},
		{
			name: "haiku",
			build: func() env.Info {
				e, err := haiku.New(nil, haiku.Config{})
				if err != nil {
					t.Fatalf("haiku.New: %v", err)
				}
				return e.Info()
			},
			symlinks: []string{"/etc", "/var", "/tmp", "/bin"},
		},
		{
			name: "windows11",
			build: func() env.Info {
				e, err := windows11.New(nil, windows11.Config{})
				if err != nil {
					t.Fatalf("windows11.New: %v", err)
				}
				return e.Info()
			},
			symlinks: []string{"/tmp"},
		},
		{
			name: "openvms",
			build: func() env.Info {
				e, err := openvms.New(nil, openvms.Config{})
				if err != nil {
					t.Fatalf("openvms.New: %v", err)
				}
				return e.Info()
			},
			symlinks: []string{"/tmp"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info := tc.build()
			seeded := SeedBaseAt(info, refNow)
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			for _, sym := range tc.symlinks {
				st, err := fsys.Lstat(sym)
				if err != nil {
					t.Fatalf("Lstat(%s) error = %v", sym, err)
				}
				if st.Mode&fs.ModeSymlink == 0 {
					t.Errorf("%s lost symlink bit after livedin seeding (mode=%v)", sym, st.Mode)
				}
			}
		})
	}
}

func TestSyntheticReaderMagicAndZeroHeapData(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	uEnv, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}
	seeded := SeedBaseAt(uEnv.Info(), refNow)
	fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	st, err := fsys.Stat("/var/log/auth.log.2.gz")
	if err != nil {
		t.Fatalf("Stat(/var/log/auth.log.2.gz): %v", err)
	}
	if st.Size < 4096 {
		t.Errorf("auth.log.2.gz size = %d, want >= 4096", st.Size)
	}
	if len(st.Data) != 0 {
		t.Errorf("auth.log.2.gz allocated %d bytes in Data; expected Source-backed zero-RAM node", len(st.Data))
	}
	buf := make([]byte, len(magicGzip))
	if _, err := st.Source.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt gzip header: %v", err)
	}
	if !bytes.Equal(buf, magicGzip) {
		t.Errorf("gzip header = %x, want %x", buf, magicGzip)
	}
}

func TestDeterminismAndPerHostVariation(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	makeUbuntu := func(host, ip string) *vfs.Base {
		e, err := ubuntuamd64.New(nil, ubuntuamd64.Config{Hostname: host, IPv4: ip})
		if err != nil {
			t.Fatalf("ubuntuamd64.New: %v", err)
		}
		return SeedBaseAt(e.Info(), refNow)
	}

	b1a := makeUbuntu("ml-node-01", "10.32.4.18")
	b1b := makeUbuntu("ml-node-01", "10.32.4.18")
	b2 := makeUbuntu("gpu-box-07", "10.88.12.44")

	fs1a := &vfs.FS{Base: b1a, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	fs1b := &vfs.FS{Base: b1b, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	fs2 := &vfs.FS{Base: b2, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	st1a, err := fs1a.Stat("/srv/models/nohup.out")
	if err != nil {
		t.Fatalf("Stat b1a: %v", err)
	}
	st1b, err := fs1b.Stat("/srv/models/nohup.out")
	if err != nil {
		t.Fatalf("Stat b1b: %v", err)
	}
	st2, err := fs2.Stat("/srv/models/nohup.out")
	if err != nil {
		t.Fatalf("Stat b2: %v", err)
	}

	if !st1a.MTime.Equal(st1b.MTime) {
		t.Errorf("non-deterministic mtime: %v != %v", st1a.MTime, st1b.MTime)
	}
	if st1a.MTime.Equal(st2.MTime) {
		t.Errorf("different hosts produced identical mtime %v", st1a.MTime)
	}

	kh2, err := fs2.ReadFile("/root/.ssh/known_hosts")
	if err != nil {
		t.Fatalf("ReadFile known_hosts: %v", err)
	}
	if !strings.Contains(string(kh2), "10.88.12.2") {
		t.Errorf("known_hosts did not adapt to host subnet 10.88.12.x:\n%s", string(kh2))
	}
}

func TestAstraAndRedStarRegionalAuthenticity(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	// Astra Linux: no English boring docs in /home/ops/Documents, Russian docs present,
	// Vim 8.1 dotfiles without github.com, and /etc/fstab ready for WebDAV canary composition.
	aEnv, err := astralinux.New(nil, astralinux.Config{Hostname: "spb-astra-09", IPv4: "10.62.22.29"})
	if err != nil {
		t.Fatalf("astralinux.New: %v", err)
	}
	aFS := &vfs.FS{Base: SeedBaseAt(aEnv.Info(), refNow), Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	if _, err := aFS.Stat("/home/ops/Documents/maintenance-notes.txt"); err == nil {
		t.Errorf("astra-linux should not seed English maintenance-notes.txt in /home/ops/Documents")
	}
	if hsts, err := aFS.ReadFile("/root/.wget-hsts"); err != nil || strings.Contains(string(hsts), "github.com") {
		t.Errorf("astra-linux /root/.wget-hsts err=%v content=%q, should reference dl.astralinux.ru not github.com", err, string(hsts))
	}

	// Red Star OS 3.0: custom hostname flows into rtscan.log, Munhwaŏ vocabulary used (no South Korean
	// loanwords), OpenSSH 5.3 ssh-rsa known_hosts, Vim 7.2 .viminfo, and no .wget-hsts.
	rEnv, err := redstar.New(nil, redstar.Config{Hostname: "kcc-node-07", IPv4: "10.76.3.77"})
	if err != nil {
		t.Fatalf("redstar.New: %v", err)
	}
	rFS := &vfs.FS{Base: SeedBaseAt(rEnv.Info(), refNow), Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	rtLog, err := rFS.ReadFile("/var/log/rtscan.log")
	if err != nil || !strings.Contains(string(rtLog), "kcc-node-07") || strings.Contains(string(rtLog), "kaesong-srv01") {
		t.Errorf("redstar /var/log/rtscan.log err=%v content=%q, want hostname kcc-node-07", err, string(rtLog))
	}
	fwDoc, err := rFS.ReadFile("/home/ops/Documents/광명망-방화벽규정.txt")
	if err != nil {
		t.Fatalf("ReadFile 광명망-방화벽규정.txt: %v", err)
	}
	for _, want := range []string{"전자표식", "꾸러미", "핵심모듈"} {
		if !strings.Contains(string(fwDoc), want) {
			t.Errorf("redstar firewall doc missing Munhwaŏ term %q", want)
		}
	}
	for _, avoid := range []string{"전자워터마크", "패키지", "커널모듈"} {
		if strings.Contains(string(fwDoc), avoid) {
			t.Errorf("redstar firewall doc still contains South Korean term %q", avoid)
		}
	}
	kh, err := rFS.ReadFile("/root/.ssh/known_hosts")
	if err != nil || !strings.Contains(string(kh), "ssh-rsa ") || strings.Contains(string(kh), "ssh-ed25519") {
		t.Errorf("redstar OpenSSH 5.3 known_hosts err=%v content=%q, want ssh-rsa only", err, string(kh))
	}
	if _, err := rFS.Stat("/root/.wget-hsts"); err == nil {
		t.Errorf("redstar (Wget 1.12 / air-gapped) should not contain /root/.wget-hsts")
	}
}

func TestWindowsAgeAndLivedInAuthenticity(t *testing.T) {
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	ageChecks := []struct {
		name     string
		build    func() (*windows11.Env, error)
		oldPath  string
		wantYear int
		newPath  string
	}{
		{
			name:     "windows-311",
			build:    func() (*windows11.Env, error) { return windows11.NewWin311(nil, windows11.Config{}) },
			oldPath:  "/C/DOS/COMMAND.COM",
			wantYear: 1994,
			newPath:  "/C/DOCS/TODO.TXT",
		},
		{
			name:     "windows-95",
			build:    func() (*windows11.Env, error) { return windows11.NewWin95(nil, windows11.Config{}) },
			oldPath:  "/C/WINDOWS/EXPLORER.EXE",
			wantYear: 1996,
			newPath:  "/C/TEMP/scandisk.log",
		},
		{
			name:     "windows-nt-351",
			build:    func() (*windows11.Env, error) { return windows11.NewNT351(nil, windows11.Config{}) },
			oldPath:  "/C/WINNT35/system32/cmd.exe",
			wantYear: 1996,
			newPath:  "/C/TEMP/ntbackup.log",
		},
		{
			name:     "windows-nt-40",
			build:    func() (*windows11.Env, error) { return windows11.NewNT40(nil, windows11.Config{}) },
			oldPath:  "/C/WINNT/system32/cmd.exe",
			wantYear: 1999,
			newPath:  "/C/TEMP/iis4-audit.log",
		},
		{
			name:     "windows-xp",
			build:    func() (*windows11.Env, error) { return windows11.NewXP(nil, windows11.Config{}) },
			oldPath:  "/C/Windows/System32/cmd.exe",
			wantYear: 2008,
			newPath:  "/C/Documents and Settings/ops/Desktop/apache-notes.txt",
		},
		{
			name:     "windows-server-2022",
			build:    func() (*windows11.Env, error) { return windows11.NewServer2022(nil, windows11.Config{}) },
			oldPath:  "/C/Windows/System32/cmd.exe",
			wantYear: 2023,
			newPath:  "/C/Backups/backup.log",
		},
		{
			name:     "windows-server-2025",
			build:    func() (*windows11.Env, error) { return windows11.NewServer2025(nil, windows11.Config{}) },
			oldPath:  "/C/Windows/System32/cmd.exe",
			wantYear: 2025,
			newPath:  "/C/ProgramData/NVIDIA Corporation/NVSMI/nvml.log",
		},
		{
			name:     "windows11",
			build:    func() (*windows11.Env, error) { return windows11.New(nil, windows11.Config{}) },
			oldPath:  "/C/Windows/System32/cmd.exe",
			wantYear: 2025,
			newPath:  "/C/Temp/blender_crash.txt",
		},
	}

	for _, tc := range ageChecks {
		t.Run(tc.name, func(t *testing.T) {
			e, err := tc.build()
			if err != nil {
				t.Fatalf("build %s: %v", tc.name, err)
			}
			base := SeedBaseAt(e.Info(), refNow)
			fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}

			oldSt, err := fsys.Stat(tc.oldPath)
			if err != nil {
				t.Fatalf("Stat(%s): %v", tc.oldPath, err)
			}
			if oldSt.MTime.Year() != tc.wantYear {
				t.Errorf("%s %s MTime year = %d, want %d", tc.name, tc.oldPath, oldSt.MTime.Year(), tc.wantYear)
			}

			newSt, err := fsys.Stat(tc.newPath)
			if err != nil {
				t.Fatalf("Stat(%s): %v", tc.newPath, err)
			}
			if newSt.MTime.Year() != 2026 {
				t.Errorf("%s %s MTime year = %d, want 2026 (active operational log)", tc.name, tc.newPath, newSt.MTime.Year())
			}
		})
	}

	// Ensure Windows personas do not get Unix-flavored boring docs (/var/tmp, journal/syslog).
	for _, tc := range []struct {
		name  string
		build func() (*windows11.Env, error)
		dir   string
	}{
		{"windows11", func() (*windows11.Env, error) { return windows11.New(nil, windows11.Config{}) }, "/C/Users/Administrator/Documents"},
		{"windows-xp", func() (*windows11.Env, error) { return windows11.NewXP(nil, windows11.Config{}) }, "/C/Documents and Settings/Administrator/My Documents"},
		{"windows-server-2022", func() (*windows11.Env, error) { return windows11.NewServer2022(nil, windows11.Config{}) }, "/C/Users/Administrator/Documents"},
	} {
		e, err := tc.build()
		if err != nil {
			t.Fatalf("build %s: %v", tc.name, err)
		}
		fsys := &vfs.FS{Base: SeedBaseAt(e.Info(), refNow), Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
		entries, err := fsys.ReadDir(tc.dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", tc.dir, err)
		}
		for _, name := range entries {
			if !strings.HasSuffix(strings.ToLower(name), ".txt") {
				continue
			}
			raw, rerr := fsys.ReadFile(tc.dir + "/" + name)
			if rerr != nil {
				continue
			}
			body := string(raw)
			for _, bad := range []string{"/var/tmp", "journal/syslog", "openssl s_client"} {
				if strings.Contains(body, bad) {
					t.Errorf("%s %s/%s contains Unix anachronism %q", tc.name, tc.dir, name, bad)
				}
			}
		}
	}
}
