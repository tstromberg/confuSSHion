package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedUbuntu() {
	// Realistic shell histories (prepended before existing persona history so
	// canary WebDAV appends layer naturally at the tail).
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"journalctl -u nvidia-persistenced -n 30",
		"apt list --upgradable",
		"df -h / /srv/models",
		"du -sh /var/lib/docker/*",
		"tail -n 40 /var/log/auth.log",
		"vim /etc/ssh/sshd_config",
		"systemctl reload ssh",
		"sl",
		"ls -la /var/backups/mysql",
	}, "\n")+"\n")

	s.prependOrPut("/home/mlops/.bash_history", "mlops", "mlops", 0o600, epochToday, strings.Join([]string{
		"cd /srv/models",
		"ls -lh",
		"nvidia-smi -l 5",
		"source .venv/bin/activate",
		"python3 train_v2.py --batch-size 32 --epochs 6",
		"tail -n 50 nohup.out",
		"python3 train_v2.py --batch-size 16 --epochs 6",
		"docker ps -a",
		"docker system df",
		"git status",
		"gt status",
		"exit",
	}, "\n")+"\n")

	s.prependOrPut("/home/ubuntu/.bash_history", "ubuntu", "ubuntu", 0o600, epochRecent, strings.Join([]string{
		"uptime",
		"free -h",
		"ls -la ~/Documents",
		"sudo apt update",
		"df -h",
		"exit",
	}, "\n")+"\n")

	// Dotfiles & SSH known_hosts matching the compute subnet.
	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50), "bastion.compute.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/mlops/.ssh", "mlops", "mlops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/mlops", "mlops", "mlops", "bash")
	s.seedUnixDotfiles("/home/ubuntu", "ubuntu", "ubuntu", "bash")

	s.putFile("/home/mlops/.bashrc", "mlops", "mlops", 0o644, epochInstall,
		"# ~/.bashrc\n"+
			"export PATH=\"$HOME/.local/bin:/usr/local/cuda/bin:$PATH\"\n"+
			"alias ll='ls -alF'\n"+
			"alias gpu='nvidia-smi --query-gpu=utilization.gpu,memory.used,temperature.gpu --format=csv'\n"+
			"# export HF_HOME=/mnt/scratch/hf-cache  # old NFS mount removed in Oct\n")
	s.putFile("/home/mlops/.python_history", "mlops", "mlops", 0o600, epochRecent,
		"import torch\ntorch.cuda.is_available()\ntorch.cuda.get_device_name(0)\n"+
			"torch.cuda.mem_get_info()\nquit()\n")
	s.putFile("/home/mlops/.gitconfig", "mlops", "mlops", 0o644, epochInstall,
		"[user]\n\tname = ML Ops\n\temail = mlops@compute.local\n[pull]\n\trebase = false\n")

	// GPU compute workspace clutter under /srv/models and /home/mlops.
	s.putFile("/srv/models/requirements.txt", "mlops", "mlops", 0o644, epochMaint,
		"torch==2.5.1+cu124\ntransformers==4.46.2\naccelerate==1.1.1\nmlflow==2.18.0\nnumpy==1.26.4\npsycopg2-binary==2.9.10\n")
	s.putFile("/srv/models/train_v2.py", "mlops", "mlops", 0o644, epochRecent,
		"#!/usr/bin/env python3\n"+
			"\"\"\"Fine-tuning runner for internal classifier (WIP - batch 32 OOMs on 24GB).\"\"\"\n"+
			"import argparse\nimport os\nimport time\n\n"+
			"def main():\n"+
			"    p = argparse.ArgumentParser()\n"+
			"    p.add_argument('--batch-size', type=int, default=16)\n"+
			"    p.add_argument('--epochs', type=int, default=6)\n"+
			"    args = p.parse_args()\n"+
			"    print(f'starting run batch={args.batch_size} epochs={args.epochs} host={os.uname().nodename}')\n\n"+
			"if __name__ == '__main__':\n    main()\n")
	s.putFile("/srv/models/nohup.out", "mlops", "mlops", 0o644, epochRecent,
		"starting run batch=32 epochs=6 host="+s.host+"\n"+
			"Epoch 1/6: step 100/1240 loss=1.4821 lr=3.0e-05\n"+
			"Epoch 1/6: step 200/1240 loss=1.2104 lr=2.9e-05\n"+
			"Traceback (most recent call last):\n"+
			"  File \"/srv/models/train_v2.py\", line 142, in <module>\n"+
			"    loss.backward()\n"+
			"torch.cuda.OutOfMemoryError: CUDA out of memory. Tried to allocate 1.42 GiB. "+
			"GPU 0 has a total capacity of 23.64 GiB of which 612.12 MiB is free.\n")
	s.putFile("/srv/models/docker-compose.yml", "mlops", "mlops", 0o644, epochMaint,
		"services:\n"+
			"  inference:\n"+
			"    # image: nvcr.io/nvidia/tritonserver:24.08-py3\n"+
			"    image: nvcr.io/nvidia/tritonserver:24.10-py3\n"+
			"    restart: unless-stopped\n"+
			"    ports:\n"+
			"      - \"127.0.0.1:8000:8000\"\n"+
			"    volumes:\n"+
			"      - /srv/models/weights:/models:ro\n")
	s.putSynthetic("/srv/models/weights/epoch3_backup.pt", "mlops", "mlops", 0o644, epochMaint,
		magicZip, 84<<20, 210<<20)
	s.putFile("/home/mlops/.cache/pip/selfcheck.json", "mlops", "mlops", 0o644, epochMaint,
		fmt.Sprintf(`{"key":"pypi","last_check":"%s","pypi_version":"24.3.1"}`+"\n",
			s.now.AddDate(0, 0, -19).Format(time.RFC3339)))

	// Boring Documents siblings + MySQL backup siblings to camouflage canaries.
	s.seedBoringDocs("/home/mlops/Documents", "mlops", "mlops", false)
	s.seedBoringDocs("/home/ubuntu/Documents", "ubuntu", "ubuntu", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)
	s.seedMySQLBackupSiblings("root")

	// Config edit scars & apt/system logs.
	s.backupConfig("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.bak", "#", "saved before tuning sftp subsystem")
	s.backupConfig("/etc/sysctl.conf", "/etc/sysctl.conf.dpkg-old", "#", "previous sysctl defaults")
	s.putFile("/etc/fstab", "root", "root", 0o644, epochInstall,
		"# /etc/fstab: static file system information.\n"+
			"UUID=a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d /           ext4 errors=remount-ro 0 1\n"+
			"UUID=A1B2-C3D4                            /boot/efi   vfat umask=0077        0 1\n"+
			"UUID=88d1e420-1c7a-4b92-9f11-4c22e81b9a03 /srv/models ext4 noatime           0 2\n"+
			"/swap.img                                 none        swap sw                0 0\n")

	// Enrich logs & rotated archives.
	s.putFile("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "mlops"))
	s.putFile("/var/log/auth.log.1", "root", "adm", 0o640, epochRecent, s.buildSSHNoiseLines(true, "sshd", "ubuntu"))
	s.putSynthetic("/var/log/auth.log.2.gz", "root", "adm", 0o640, epochMaint, magicGzip, 6<<10, 22<<10)
	s.prependOrPut("/var/log/syslog", "root", "adm", 0o640, epochToday, fmt.Sprintf(
		"%s %s systemd[1]: Starting logrotate.service - Rotate log files...\n"+
			"%s %s systemd[1]: logrotate.service: Deactivated successfully.\n"+
			"%s %s dockerd[944]: time=%q level=info msg=\"container healthcheck passed\"\n"+
			"%s %s CRON[18422]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)\n",
		formatLogTime(s.now.Add(-9*time.Hour), true), s.host,
		formatLogTime(s.now.Add(-9*time.Hour+4*time.Second), true), s.host,
		formatLogTime(s.now.Add(-5*time.Hour), true), s.host, s.now.Add(-5*time.Hour).Format(time.RFC3339),
		formatLogTime(s.now.Add(-2*time.Hour), true), s.host,
	))
	s.putFile("/var/log/syslog.1", "root", "adm", 0o640, epochRecent, fmt.Sprintf(
		"%s %s systemd[1]: Finished apt-daily.service - Daily apt download activities.\n"+
			"%s %s systemd[1]: Starting logrotate.service - Rotate log files...\n"+
			"%s %s systemd[1]: logrotate.service: Deactivated successfully.\n",
		formatLogTime(s.now.AddDate(0, 0, -2), true), s.host,
		formatLogTime(s.now.AddDate(0, 0, -2).Add(12*time.Minute), true), s.host,
		formatLogTime(s.now.AddDate(0, 0, -2).Add(12*time.Minute+3*time.Second), true), s.host,
	))
	s.putSynthetic("/var/log/syslog.2.gz", "root", "adm", 0o640, epochMaint, magicGzip, 12<<10, 40<<10)
	s.putFile("/var/log/apt/history.log", "root", "root", 0o644, epochMaint, fmt.Sprintf(
		"Start-Date: %s\nCommandline: apt install -y nvidia-driver-550 docker.io nvtop\n"+
			"Install: nvidia-driver-550:amd64 (550.120-0ubuntu0.24.04.1), docker.io:amd64 (24.0.7-0ubuntu4.1)\n"+
			"End-Date: %s\n",
		s.now.AddDate(0, 0, -44).Format("2006-01-02  15:04:05"),
		s.now.AddDate(0, 0, -44).Add(3*time.Minute).Format("2006-01-02  15:04:05"),
	))
	s.putFile("/var/mail/root", "root", "mail", 0o600, epochRecent, fmt.Sprintf(
		"From root@%s %s\nSubject: Cron <root@%s> /usr/sbin/logrotate /etc/logrotate.conf\n\n"+
			"error: skipping \"/var/log/nvidia-installer.log\" because parent directory has insecure permissions\n",
		s.host, s.now.AddDate(0, 0, -4).Format(time.ANSIC), s.host))
	s.seedTmpDebris("root")
	s.putFile("/tmp/nvidia-smi-check.log", "mlops", "mlops", 0o644, epochRecent,
		"Mon Nov 16 04:12:08 2026\nNVIDIA GeForce RTX 4090 | Temp 41C | Pwr 28W / 450W | Mem 1420MiB / 24564MiB\n")

	// Lived-in home directories for named and offboarded accounts.
	s.putFile("/home/mchen/.bashrc", "mchen", "mchen", 0o644, epochInstall,
		"export PATH=\"$HOME/.local/bin:/usr/local/cuda/bin:$PATH\"\nalias ll='ls -alh'\n")
	s.putFile("/home/mchen/.bash_history", "mchen", "mchen", 0o600, epochRecent,
		"nvidia-smi\ncd /srv/models\nls -lh weights/\ndocker ps\nexit\n")
	s.putFile("/home/dpatel/.bashrc", "dpatel", "dpatel", 0o644, epochInstall,
		"# old profile\nalias ll='ls -la'\n")
	s.putFile("/home/dpatel/README-handover.txt", "dpatel", "dpatel", 0o644, epochMaint,
		"Moved remaining training scripts into /srv/models before leaving.\n-- dev\n")
}

func (s *seeder) seedFedora() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"dnf check-update",
		"sestatus",
		"firewall-cmd --list-all",
		"systemctl status cockpit.socket",
		"journalctl -u sshd -n 30",
		"df -h",
		"rpm -qa | grep -i openssl",
		"vim /etc/ssh/sshd_config",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"uptime",
		"podman ps -a",
		"ls -la ~/Documents",
		"tail -n 30 /var/log/secure",
		"cat ~/deploy-notes.txt",
		"suod dnf check-update",
		"sudo dnf check-update",
		"exit",
	}, "\n")+"\n")

	s.prependOrPut("/home/fedora/.bash_history", "fedora", "fedora", 0o600, epochRecent, strings.Join([]string{
		"ls -la",
		"free -h",
		"systemctl --failed",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(14), "sparky-t4.corp.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")
	s.seedUnixDotfiles("/home/fedora", "fedora", "fedora", "bash")

	s.putFile("/home/ops/deploy-notes.txt", "ops", "ops", 0o644, epochRecent,
		"Fedora 42 Server ("+s.host+") notes:\n"+
			"- SELinux stays enforcing; use restorecon -Rv if copying configs into /etc\n"+
			"- Cockpit bound on :9090 (internal VLAN only)\n"+
			"- Podman rootless timers moved to ops user in October\n")
	s.putFile("/home/ops/.bashrc", "ops", "ops", 0o644, epochInstall,
		"# .bashrc\nalias ll='ls -alh'\nalias fw='sudo firewall-cmd --list-all'\nexport EDITOR=vim\n")

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/home/fedora/Documents", "fedora", "fedora", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)
	s.seedMySQLBackupSiblings("root")

	// Config scars & Fedora-specific /etc + /var/log files.
	s.putFile("/etc/fstab", "root", "root", 0o644, epochInstall,
		"# /etc/fstab\n"+
			"/dev/mapper/fedora-root                   /         xfs  defaults                   0 0\n"+
			"UUID=64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a /boot     ext4 defaults                   1 2\n"+
			"UUID=8F2A-4C19                            /boot/efi vfat umask=0077,shortname=winnt 0 2\n")
	s.backupConfig("/etc/selinux/config", "/etc/selinux/config.rpmorig", "#", "stock fedora selinux config")
	s.putFile("/etc/ssh/sshd_config.rpmnew", "root", "root", 0o600, epochMaint,
		"# OpenSSH 9.9 package default - review before replacing\nInclude /etc/ssh/sshd_config.d/*.conf\n")

	s.putFile("/var/log/secure", "root", "root", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/secure-20261122.gz", "root", "root", 0o600, epochMaint, magicGzip, 8<<10, 26<<10)
	s.putFile("/var/log/dnf5.log", "root", "root", 0o644, epochMaint, fmt.Sprintf(
		"%s [1842] INFO DNF5 version 5.2.12.0\n"+
			"%s [1842] INFO Transaction succeeded: upgraded kernel-core, openssl-libs, openssh-server\n",
		s.now.AddDate(0, 0, -21).Format(time.RFC3339),
		s.now.AddDate(0, 0, -21).Add(82*time.Second).Format(time.RFC3339),
	))
	s.putFile("/var/spool/mail/root", "root", "mail", 0o600, epochRecent, fmt.Sprintf(
		"From root@%s %s\nSubject: Anacron job 'cron.daily' on %s\n\n"+
			"/etc/cron.daily/logrotate:\nwarning: /var/log/audit/audit.log rotated cleanly\n",
		s.host, s.now.AddDate(0, 0, -3).Format(time.ANSIC), s.host))
	s.seedTmpDebris("root")
	s.putDir("/tmp/tmux-1001", "ops", "ops", 0o700, epochRecent)
	s.putFile("/home/knovak/.bashrc", "knovak", "knovak", 0o644, epochInstall,
		"alias ll='ls -alF'\nexport EDITOR=vim\n")
	s.putFile("/home/knovak/.bash_history", "knovak", "knovak", 0o600, epochRecent,
		"systemctl status cockpit.socket\njournalctl -n 20\ndf -h\nexit\n")
	s.putFile("/home/tnguyen/.bashrc", "tnguyen", "tnguyen", 0o644, epochInstall,
		"# inactive account\n")
}

func (s *seeder) seedDebianRISCV() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"dmesg | tail -n 30",
		"cat /proc/device-tree/model",
		"apt update && apt list --upgradable",
		"systemctl status rv-worker",
		"df -h / /srv/build",
		"lsblk -f",
		"tail -n 50 /var/log/auth.log",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"cd /srv/build",
		"ls -la",
		"tail -n 40 /srv/build/last-build.log",
		"cat /proc/cpuinfo | grep isa",
		"free -m",
		"ls -la ~/Documents",
		"exit",
	}, "\n")+"\n")

	s.prependOrPut("/home/debian/.bash_history", "debian", "debian", 0o600, epochRecent, strings.Join([]string{
		"uname -a",
		"ls -la",
		"gcc --version",
		"df -h",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50), "ci-master.lab.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")
	s.seedUnixDotfiles("/home/debian", "debian", "debian", "bash")

	// Build worker clutter under /srv/build and /home/ops/src.
	s.putFile("/srv/build/last-build.log", "buildbot", "buildbot", 0o644, epochToday, fmt.Sprintf(
		"[%s] starting riscv64 package build: libzstd-1.5.6\n"+
			"[%s] dpkg-buildpackage -us -uc -b -j4\n"+
			"[%s] cc -O2 -march=rv64gc -c lib/compress/zstd_compress.c\n"+
			"[%s] build succeeded in 4m18s (artifacts uploaded)\n",
		s.now.Add(-6*time.Hour).Format(time.RFC3339),
		s.now.Add(-6*time.Hour+4*time.Second).Format(time.RFC3339),
		s.now.Add(-6*time.Hour+42*time.Second).Format(time.RFC3339),
		s.now.Add(-6*time.Hour+258*time.Second).Format(time.RFC3339),
	))
	s.putFile("/srv/build/Makefile.local", "buildbot", "buildbot", 0o644, epochMaint,
		"# Local RISC-V worker overrides\nJOBS ?= 4\nDEB_BUILD_OPTIONS = parallel=$(JOBS) nocheck\n")
	s.putFile("/home/ops/src/bench-rv64/Makefile", "ops", "ops", 0o644, epochMaint,
		"CC=gcc\nCFLAGS=-O2 -Wall\n\nall: bench\n\nbench: bench.c\n\t$(CC) $(CFLAGS) -o bench bench.c\n")
	s.putFile("/home/ops/src/bench-rv64/bench.c", "ops", "ops", 0o644, epochMaint,
		"#include <stdio.h>\nint main(void) {\n    puts(\"rv64gc quick smoke test ok\");\n    return 0;\n}\n")

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/home/debian/Documents", "debian", "debian", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)
	s.seedMySQLBackupSiblings("root")

	s.backupConfig("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.ucf-old", "#", "prior sshd_config before trixie upgrade")
	s.prependOrPut("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "ops"))
	s.putFile("/var/log/auth.log.1", "root", "adm", 0o640, epochRecent, s.buildSSHNoiseLines(true, "sshd", "debian"))
	s.putSynthetic("/var/log/syslog.2.gz", "root", "adm", 0o640, epochMaint, magicGzip, 10<<10, 32<<10)
	s.putFile("/var/log/dpkg.log", "root", "root", 0o644, epochMaint, fmt.Sprintf(
		"%s status installed openssh-server:riscv64 1:10.0p2-5\n"+
			"%s status installed linux-image-6.12.27-riscv64:riscv64 6.12.27-1\n",
		s.now.AddDate(0, 0, -28).Format("2006-01-02 15:04:05"),
		s.now.AddDate(0, 0, -28).Add(14*time.Second).Format("2006-01-02 15:04:05"),
	))
	s.putFile("/var/mail/ops", "ops", "mail", 0o600, epochRecent, fmt.Sprintf(
		"From buildbot@%s %s\nSubject: rv-worker disk check\n\n/srv/build at 26%% (161G free). No action needed.\n",
		s.host, s.now.AddDate(0, 0, -2).Format(time.ANSIC)))
	s.seedTmpDebris("root")
	s.putFile("/home/sbrooks/.bashrc", "sbrooks", "sbrooks", 0o644, epochInstall,
		"alias ll='ls -alF'\n")
	s.putFile("/home/sbrooks/.bash_history", "sbrooks", "sbrooks", 0o600, epochRecent,
		"ls -la /srv/build\njournalctl -u rv-worker -n 30\nexit\n")
	s.putFile("/home/rgarcia/.bashrc", "rgarcia", "rgarcia", 0o644, epochInstall,
		"# former build maintainer\n")
}
