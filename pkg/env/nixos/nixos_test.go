package nixos

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestShell(t *testing.T, user, group, home string) (envInst *Env, sh *shell.Shell, outBuf, errBuf *bytes.Buffer) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{
		Base:  e.Base,
		Over:  vfs.NewOverlay(nil),
		User:  user,
		Group: group,
	}
	outBuf = &bytes.Buffer{}
	errBuf = &bytes.Buffer{}
	sh = shell.New(fsys, 1200, home, e.InitialEnv(user))
	sh.Cmds = e.Commands()
	sh.SetBash(e.Bash(), "/run/current-system/sw/bin/bash")
	sh.Stdout = outBuf
	sh.Stderr = errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
		return 127
	}
	return e, sh, outBuf, errBuf
}

func TestMinasTirithAuditCommands(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t, "root", "root", "/root")

	if info := e.Info(); info.Name != "nixos" || info.Hostname != "minas-tirith" || info.SSHBanner != DefaultSSHBanner {
		t.Fatalf("Info() = %+v", info)
	}
	if got := e.Prompt("ops", "/home/ops"); got != "[ops@minas-tirith:~]$ " {
		t.Errorf("Prompt(ops) = %q, want [ops@minas-tirith:~]$ ", got)
	}
	if got := e.Prompt("root", "/root"); got != "[root@minas-tirith:~]# " {
		t.Errorf("Prompt(root) = %q, want [root@minas-tirith:~]# ", got)
	}
	if !strings.Contains(e.Info().MOTD, "M I N A S - T I R I T H") {
		t.Errorf("MOTD missing Minas Tirith tower art:\n%s", e.Info().MOTD)
	}

	cases := []struct {
		cmd   string
		wants []string
	}{
		{"uname -a", []string{"Linux minas-tirith 6.18.63 #1-NixOS", "x86_64 GNU/Linux"}},
		{"cat /etc/os-release", []string{`PRETTY_NAME="NixOS 26.05 (Yarara)"`, `BUILD_ID="26.05.14630.f68407657ad2"`}},
		{"nixos-version", []string{"26.05.14630.f68407657ad2 (Yarara)"}},
		{"nixos-version --json", []string{`"nixosVersion":"26.05.14630.f68407657ad2"`, `"nixpkgsRevision":"f68407657ad294471eb4b2e65d193df26edf729f"`}},
		{"nix --version", []string{"nix (Nix) 2.34.9"}},
		{"nixos-rebuild list-generations", []string{"32          2026-11-27 12:48:19", "6.18.63", "True"}},
		{"bash --version | head -1", []string{"GNU bash, version 5.3.9(1)-release (x86_64-pc-linux-gnu)"}},
		{"hostnamectl", []string{"Static hostname: minas-tirith", "NixOS 26.05 (Yarara)", "ProArt X870E-CREATOR WIFI", "2402"}},
		{"timedatectl", []string{"America/New_York"}},
		{"lscpu", []string{"AMD Ryzen 9 9950X3D2 16-Core Processor", "CPU(s):", "32", "192 MiB"}},
		{"free -h", []string{"249Gi", "31Gi"}},
		{"dmidecode -t system", []string{"dmidecode 3.7", "Manufacturer: ASUS"}},
		{"dmidecode -t baseboard", []string{"ASUSTeK COMPUTER INC.", "ProArt X870E-CREATOR WIFI"}},
		{"lspci -nnk", []string{"Optane SSD 900P", "KIOXIA Corporation NVMe SSD Controller CD8", "I226-V", "AQC113", "GeForce GT 710", "Granite Ridge"}},
		{"lsblk", []string{"nvme0n1", "nvme2n1", "/boot", "/"}},
		{"lsblk -f", []string{"nvme2n1p2", "ext4", "11fe03b1-6483-4231-b75b-d58a5bcfbc8f", "zfs_member"}},
		{"df -hT", []string{"/dev/nvme2n1p2", "tank/pgdata", "/var/lib/postgresql/18", "scratch/pgtemp"}},
		{"df -h /var/lib/postgresql/18", []string{"tank/pgdata", "/var/lib/postgresql/18"}},
		{"findmnt", []string{"/nix/store", "tank/pgdata", "scratch/pgtemp"}},
		{"blkid", []string{"11fe03b1-6483-4231-b75b-d58a5bcfbc8f", "A2BE-DA6E", "zfs_member"}},
		{"fdisk -l /dev/nvme2n1", []string{"WD_BLACK SN850X HS 4000GB", "/dev/nvme2n1p2"}},
		{"swapon --show", []string{"/var/lib/swapfile", "file", "32G"}},
		{"mount", []string{"/dev/nvme2n1p2 on / type ext4", "tank/pgdata on /var/lib/postgresql/18 type zfs"}},
		{"zpool list", []string{"scratch  3.25T", "tank     14.0T"}},
		{"zpool status", []string{"nvme-KIOXIA_KCD8XRUG7T68_53U0A00VTM9J", "nvme-INTEL_SSDPED1D280GA_PHMB747200PK280CGN-part1"}},
		{"zpool status -x", []string{"all pools are healthy"}},
		{"zpool iostat", []string{"scratch", "tank"}},
		{"zfs list", []string{"tank/pgdata", "/var/lib/postgresql/18", "tank/pgwal", "scratch/pgtemp"}},
		{"zfs list -t snapshot", []string{"tank/pgdata@pre-backfill", "tank/pgdata@zrepl_20261207_152409_000"}},
		{"zfs get all", []string{"recordsize", "8K", "logbias", "throughput"}},
		{"zfs --version", []string{"zfs-2.4.4-1", "zfs-kmod-2.4.4-1"}},
		{"zrepl version", []string{"zrepl version=0.7.0", "go=go1.26.10"}},
		{"sensors", []string{"k10temp-pci-00c3", "asusec-isa-000a", "nvme-pci-0200", "spd5118-i2c-1-50"}},
		{"perl -v", []string{"5.42.3"}},
		{"journalctl -n 5", []string{"zrepl", "10.9.8.3:8888"}},
		{"ip -br addr", []string{"enp12s0", "10.9.8.4/24", "enp13s0", "wlp11s0"}},
		{"ip route", []string{"default via 10.9.8.1 dev enp12s0"}},
		{"ss -tln", []string{"0.0.0.0:5432", "0.0.0.0:22", "127.0.0.1:9811", "127.0.0.1:9633", "127.0.0.1:12345"}},
		{"netstat -tlnp", []string{"0.0.0.0:6379", "2571/redis-server"}},
		{"ps aux", []string{redisStoreDir + "/bin/redis-server *:6379"}},
		{"systemctl --version", []string{"systemd 260 (260.5)"}},
		{"systemctl list-units --type=service", []string{"postgresql.service", "zrepl.service", "nix-daemon.service", "alloy.service"}},
		{"systemctl list-timers", []string{"zfs-recursive-snap.timer", "host-mon-zrepl.timer", "8 timers listed."}},
		{"ps -ef", []string{"/run/current-system/systemd/lib/systemd/systemd", "nix-daemon --daemon", "zrepl", "postgres"}},
		{"top -bn1", []string{"%Cpu(s):", "postgres"}},
		{"which ls", []string{"/run/current-system/sw/bin/ls"}},
		{"which sudo", []string{"/run/wrappers/bin/sudo"}},
		{"readlink /bin/sh", []string{"/nix/store/9g53s4a9kv7k5xbfjhyaxjymgw62di6r-bash-interactive-5.3p9/bin/sh"}},
		{"readlink /usr/bin/env", []string{"/nix/store/p7ip75rls2g87d1yy4568djpa244c7ww-coreutils-9.11/bin/env"}},
		{"readlink /proc/self/exe", []string{currentSystemDrv + "/sw/bin/readlink"}},
		{"cat /proc/sys/vm/nr_hugepages", []string{"34000"}},
		{"cat /proc/spl/kstat/zfs/arcstats", []string{"demand_data_hits", "c_max"}},
		{"cat /etc/nixos/configuration.nix", []string{`networking.hostName = "minas-tirith"`, `hugepages=34000`}},
		{"cat /etc/nixos/MINAS_TIRITH.md", []string{"Ryzen 9 9950X3D2", "10.9.8.3:8888", "tank/pgdata"}},
		{"ls -la /etc/nixos /scratch", []string{"zfs-snap.nix.bak-20261111-enospc", ".wtest2", "pgtemp"}},
		{"cat /var/lib/postgresql/18/PG_VERSION", []string{"18"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -c 'SELECT version();'", []string{"PostgreSQL 18.7"}},
		{"/bin/sh -c 'echo posix-ok'", []string{"posix-ok"}},
		{"/usr/bin/env", []string{"PATH=/run/wrappers/bin:"}},
	}

	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			outBuf.Reset()
			errBuf.Reset()
			code := sh.RunCommand(t.Context(), tc.cmd)
			if code != 0 || errBuf.Len() != 0 {
				t.Fatalf("%q => exit=%d stderr=%q stdout=%q", tc.cmd, code, errBuf.String(), outBuf.String())
			}
			for _, w := range tc.wants {
				if !strings.Contains(outBuf.String(), w) {
					t.Errorf("%q missing %q in:\n%s", tc.cmd, w, outBuf.String())
				}
			}
		})
	}

	// NixOS FHS minimalism: /bin contains only sh, /usr/bin contains only env.
	binEntries, err := sh.FS.ReadDir("/bin")
	if err != nil || len(binEntries) != 1 || binEntries[0] != "sh" {
		t.Errorf("/bin entries = %v (err=%v), want [sh]", binEntries, err)
	}
	usrBinEntries, err := sh.FS.ReadDir("/usr/bin")
	if err != nil || len(usrBinEntries) != 1 || usrBinEntries[0] != "env" {
		t.Errorf("/usr/bin entries = %v (err=%v), want [env]", usrBinEntries, err)
	}
}

func TestMinasTirithPermissionsAndELF(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t, "ops", "users", "/home/ops")

	// Unprivileged user denied on root-only commands.
	for _, tc := range []struct {
		cmd     string
		wantErr string
	}{
		{"dmesg", "Operation not permitted"},
		{"dmidecode", "Permission denied"},
		{"nixos-rebuild switch", "must be run as root"},
		{"nix-collect-garbage", "Permission denied"},
	} {
		outBuf.Reset()
		errBuf.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code == 0 || !strings.Contains(errBuf.String(), tc.wantErr) {
			t.Errorf("%q as ops => exit=%d stderr=%q, want non-zero + %q", tc.cmd, code, errBuf.String(), tc.wantErr)
		}
	}

	// CheckELF accepts x86_64 and rejects arm64.
	makeELF := func(machine elf.Machine) []byte {
		buf := make([]byte, 64)
		copy(buf, "\x7fELF")
		buf[4] = byte(elf.ELFCLASS64)
		buf[5] = byte(elf.ELFDATA2LSB)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
		return buf
	}
	if msg := e.CheckELF(makeELF(elf.EM_X86_64), "./ok"); msg != "" {
		t.Errorf("CheckELF(x86_64) = %q, want empty", msg)
	}
	if msg := e.CheckELF(makeELF(elf.EM_AARCH64), "./arm"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(aarch64) = %q, want Exec format error", msg)
	}
}

func TestNixOSDocker(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t, "root", "root", "/root")
	if e.Docker() == nil || len(e.WebSites()) != 3 || e.WebSites()[0].Port != 2375 {
		t.Fatalf("unexpected Docker setup: docker=%v sites=%+v", e.Docker(), e.WebSites())
	}
	for _, tc := range []struct{ cmd, want string }{
		{"docker ps", "pg-exporter"},
		{"docker info", "Operating System: NixOS 26.05 (Yarara)"},
		{"docker info", "Logging Driver: journald"},
		{"curl -s http://127.0.0.1:2375/version", `"Version":"28.5.1"`},
		{"curl -s http://127.0.0.1:2375/info", `"LoggingDriver":"journald"`},
		{"ss -tln", "0.0.0.0:2375"},
		{"netstat -tlnp", "dockerd"},
		{"ps aux", dockerStoreDir + "/bin/dockerd"},
		{"ip addr", "docker0"},
		{"cat /etc/nixos/configuration.nix", "virtualisation.docker.enable = true;"},
		{"systemctl status docker.service", "Docker Application Container Engine"},
	} {
		outBuf.Reset()
		errBuf.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}
}
