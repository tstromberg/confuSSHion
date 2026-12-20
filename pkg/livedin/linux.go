package livedin

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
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
		"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -d mlflow -c '\\dt'",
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
	s.putFile("/etc/apt/sources.list.d/ubuntu.sources", "root", "root", 0o644, epochInstall,
		"Types: deb\n"+
			"URIs: http://archive.ubuntu.com/ubuntu/\n"+
			"Suites: noble noble-updates noble-backports\n"+
			"Components: main restricted universe multiverse\n"+
			"Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\n"+
			"Types: deb\n"+
			"URIs: http://security.ubuntu.com/ubuntu/\n"+
			"Suites: noble-security\n"+
			"Components: main restricted universe multiverse\n"+
			"Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
	s.putFile("/etc/timezone", "root", "root", 0o644, epochInstall, "Etc/UTC\n")
	s.putFile("/etc/systemd/timesyncd.conf", "root", "root", 0o644, epochInstall,
		"[Time]\nNTP=ntp.ubuntu.com\nFallbackNTP=0.pool.ntp.org 1.pool.ntp.org\n")
	s.putFile("/var/spool/cron/crontabs/root", "root", "crontab", 0o600, epochMaint,
		"# m h  dom mon dow   command\n"+
			"15 3 * * * /usr/bin/pg_dump -U postgres mlflow | gzip > /var/backups/postgresql/mlflow_$(date +\\%F).sql.gz\n"+
			"0 4 * * 0 /usr/bin/docker system prune -f --filter until=168h >/dev/null 2>&1\n")
	s.putFile("/var/spool/cron/crontabs/mlops", "mlops", "crontab", 0o600, epochMaint,
		"# m h  dom mon dow   command\n"+
			"*/15 * * * * /usr/bin/nvidia-smi --query-gpu=timestamp,utilization.gpu,memory.used,temperature.gpu "+
			"--format=csv,noheader >> /tmp/nvidia-smi-check.log\n")
	s.putFile("/var/log/unattended-upgrades/unattended-upgrades.log", "root", "adm", 0o640, epochRecent, fmt.Sprintf(
		"%s INFO Starting unattended upgrades script\n"+
			"%s INFO Allowed origins are: o=Ubuntu,a=noble-security\n"+
			"%s INFO No packages found that can be upgraded unattended\n",
		s.now.AddDate(0, 0, -2).Format("2006-01-02 06:25:01,104"),
		s.now.AddDate(0, 0, -2).Format("2006-01-02 06:25:01,412"),
		s.now.AddDate(0, 0, -2).Format("2006-01-02 06:25:04,881"),
	))

	// Enrich logs & rotated archives.
	rotated := s.now.Truncate(24 * time.Hour)
	rotated = rotated.AddDate(0, 0, -int(rotated.Weekday())) // logrotate runs weekly, on Sunday
	s.putFile("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.authLog(rotated, s.now))
	s.putFile("/var/log/auth.log.1", "root", "adm", 0o640, epochRecent, s.authLog(rotated.AddDate(0, 0, -7), rotated))
	if n := s.extra["/var/log/auth.log.1"]; n != nil {
		n.MTime = rotated
	}
	s.putSynthetic("/var/log/auth.log.2.gz", "root", "adm", 0o640, epochMaint, magicGzip, 6<<10, 22<<10)
	hourly := s.now.Add(-2 * time.Hour).Truncate(time.Hour).Add(17*time.Minute + time.Second) // per /etc/crontab
	s.prependOrPut("/var/log/syslog", "root", "adm", 0o640, epochToday, fmt.Sprintf(
		"%s %s systemd[1]: Starting logrotate.service - Rotate log files...\n"+
			"%s %s systemd[1]: logrotate.service: Deactivated successfully.\n"+
			"%s %s dockerd[944]: time=%q level=info msg=\"container healthcheck passed\"\n"+
			"%s %s CRON[%d]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)\n",
		formatLogTime(s.now.Add(-9*time.Hour), true), s.host,
		formatLogTime(s.now.Add(-9*time.Hour+4*time.Second), true), s.host,
		formatLogTime(s.now.Add(-5*time.Hour), true), s.host, s.now.Add(-5*time.Hour).Format(time.RFC3339),
		formatLogTime(hourly, true), s.host, s.pidAt(hourly, 18422),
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
		"Start-Date: %s\nCommandline: apt install -y nvidia-driver-550 docker-ce nvtop\n"+
			"Install: nvidia-driver-550:amd64 (550.144.03-0ubuntu0.24.04.1), docker-ce:amd64 (5:27.3.1-1~ubuntu.24.04~noble)\n"+
			"End-Date: %s\n",
		s.now.AddDate(0, 0, -44).Format("2006-01-02  15:04:05"),
		s.now.AddDate(0, 0, -44).Add(3*time.Minute).Format("2006-01-02  15:04:05"),
	))
	s.putFile("/var/mail/root", "root", "mail", 0o600, epochRecent, fmt.Sprintf(
		"From root@%s %s\nSubject: Cron <root@%s> /usr/sbin/logrotate /etc/logrotate.conf\n\n"+
			"error: skipping \"/var/log/nvidia-installer.log\" because parent directory has insecure permissions\n",
		s.host, s.now.AddDate(0, 0, -4).Format(time.ANSIC), s.host))
	s.seedTmpDebris("root")
	// What mlops's cron job has written, every 15 minutes for two days.
	var gpuLog strings.Builder
	last := s.now.Truncate(15 * time.Minute)
	for t := last.AddDate(0, 0, -2); !t.After(last); t = t.Add(15 * time.Minute) {
		fmt.Fprintf(&gpuLog, "%s.%03d, 0 %%, 21931 MiB, %d\n", t.Add(time.Second).Format("2006/01/02 15:04:05"), 40+s.rng.IntN(300), 39+s.rng.IntN(4))
	}
	s.putFile("/tmp/nvidia-smi-check.log", "mlops", "mlops", 0o664, epochToday, gpuLog.String())
	if n := s.extra["/tmp/nvidia-smi-check.log"]; n != nil {
		n.MTime = last.Add(time.Second)
	}

	// Lived-in home directories for named and offboarded accounts.
	s.putFile("/home/mchen/.bashrc", "mchen", "mchen", 0o644, epochInstall,
		"export PATH=\"$HOME/.local/bin:/usr/local/cuda/bin:$PATH\"\nalias ll='ls -alh'\n")
	s.putFile("/home/mchen/.bash_history", "mchen", "mchen", 0o600, epochRecent,
		"nvidia-smi\ncd /srv/models\nls -lh weights/\ndocker ps\nexit\n")
	s.putFile("/home/dpatel/.bashrc", "dpatel", "dpatel", 0o644, epochInstall,
		"# old profile\nalias ll='ls -la'\n")
	s.putFile("/home/dpatel/README-handover.txt", "dpatel", "dpatel", 0o644, epochMaint,
		"Moved remaining training scripts into /srv/models before leaving.\n-- dev\n")
	s.putFile("/home/deploy/.bashrc", "deploy", "deploy", 0o644, epochInstall,
		"# deploy automation profile\nalias ll='ls -alF'\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"docker ps\nsystemctl status portal.service\ncurl -sI http://127.0.0.1:3000/\nexit\n")
}

func (s *seeder) seedEndeavourOS() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"pacman -Syu",
		"zpool status",
		"zfs list",
		"nvidia-smi",
		"systemctl status vllm-qwen postgresql",
		"journalctl -u vllm-qwen -n 40",
		"dmidecode -t system",
		"sensors",
	}, "\n")+"\n")
	s.prependOrPut("/home/alex/.bash_history", "alex", "alex", 0o600, epochToday, strings.Join([]string{
		"nvidia-smi",
		"doas dmidecode -t system",
		"zpool status -x",
		"zfs list",
		"pacman -Qi linux-lts nvidia-open cuda",
		"yay -Qu",
		"sensors",
		"tail -n 20 /data/vllm/logs/qwen38.log",
		"exit",
	}, "\n")+"\n")
	s.putFile("/home/alex/.config/fish/config.fish", "alex", "alex", 0o644, epochInstall,
		"if status is-interactive\n    set -gx PATH /opt/cuda/bin $HOME/.local/bin $PATH\nend\n")
	s.putFile("/home/alex/notes/zfs-tuning.md", "alex", "alex", 0o644, epochMaint,
		"# ZFS tuning on galadriel\n- tank/pgdata: recordsize=8k, compression=lz4, atime=off\n- evo/vllm: recordsize=1M, compression=zstd\n- arc_max: 64 GiB\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"systemctl status vllm-qwen\ncurl -s http://127.0.0.1:8000/v1/models\npsql -U postgres -c 'SELECT version();'\nexit\n")
	s.putFile("/etc/pacman.d/endeavouros-mirrorlist.pacnew", "root", "root", 0o644, epochMaint,
		"## Updated EndeavourOS mirrorlist (review before merging)\nServer = https://mirror.alpix.eu/endeavouros/repo/$repo/$arch\n")
	s.putFile("/var/spool/cron/root", "root", "root", 0o600, epochMaint,
		"0 3 * * 0 /usr/bin/zpool scrub tank\n30 3 * * 0 /usr/bin/zpool scrub evo\n")
	s.putFile("/var/log/auth.log", "root", "root", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "alex"))
	s.putFile("/tmp/nvidia-smi-check.log", "vllm", "vllm", 0o644, epochRecent,
		"Mon Dec  7 08:45:01 2026\nNVIDIA RTX PRO 6000 Blackwell Workstation Edition | Temp 84C | Pwr 492W / 500W | Mem 95410MiB / 97887MiB | Util 100%\n")
	s.putFile("/data/vllm/bench-qwen38.json", "vllm", "vllm", 0o644, epochRecent,
		`{"model":"Qwen/Qwen3.8-27B-FP8","gpu":"NVIDIA RTX PRO 6000 Blackwell Workstation Edition","prompt_tok_s":4820.4,"decode_tok_s":612.8,"max_model_len":65536}`+"\n")
	s.seedTmpDebris("root")
}

func (s *seeder) seedDebianAmd64() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"apt update && apt list --upgradable",
		"zpool status",
		"zpool list",
		"zfs list -t snapshot | tail -n 20",
		"systemctl status zrepl zfs-zed smartctl_exporter host-alloy",
		"journalctl -u zrepl -n 40",
		"journalctl -u host-alloy -n 25",
		"swapon --show",
		"blkid",
		"dmidecode -t bios -t system -t baseboard",
		"smartctl -H /dev/sda",
		"smartctl -a /dev/nvme0n1 | grep -E 'Percentage|Temperature|Media'",
		"ss -tulnp",
		"ip -br a",
		"nft list ruleset",
		"df -hT",
		"free -h",
		"dpkg -l | grep linux-image",
		"cat /etc/zrepl/zrepl.yml",
		"tail -n 30 /var/log/zrepl-check.log",
		"crontab -l",
		"exit",
	}, "\n")+"\n")
	s.prependOrPut("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"zpool status -x",
		"zpool list -o name,size,alloc,free,frag,cap,health",
		"zfs list -t filesystem -o name,used,avail,refer,mountpoint",
		"df -h",
		"free -h",
		"uptime",
		"lscpu | head -n 20",
		"lsblk -f",
		"systemctl list-timers --no-pager",
		"systemctl status zrepl host-alloy smartctl_exporter",
		"journalctl -u rsync-pull@galadriel.service -n 20",
		"journalctl -u rsync-pull@sauron.service -n 20",
		"doas /usr/sbin/blkid",
		"doas /usr/sbin/smartctl -H /dev/sda",
		"apt-cache policy linux-image-amd64 zfsutils-linux",
		"ls -lh /backup/rsync/",
		"ls -lh /backup/rsync/sauron /backup/rsync/galadriel",
		"du -sh /srv/data/* /backup/rsync/*",
		"cat ~/notes/zfs-scrub.md",
		"~/scripts/check-pools.sh",
		"curl -s http://127.0.0.1:9811/metrics | grep zrepl_ | head -n 15",
		"curl -s http://127.0.0.1:9633/metrics | grep smartctl_device_temperature",
		"ss -tuln",
		"ip -br a",
		"ps -ef | grep -E 'zrepl|alloy|smartctl'",
		"top -b -n 1 | head -n 20",
		"git -C ~/scripts status",
		"exit",
	}, "\n")+"\n")

	peers := []string{
		s.peerIP(2), "bilbo.lan", "galadriel.lan", "minas-tirith.lan", "sauron.lan",
	}
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")
	s.seedUnixDotfiles("/home/deploy", "deploy", "deploy", "bash")
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)

	s.putFile("/home/ops/.ssh/config", "ops", "ops", 0o600, epochMaint, strings.Join([]string{
		"Host bilbo",
		"  HostName " + s.peerIP(2),
		"  User ops",
		"",
		"Host minas-tirith",
		"  HostName " + s.peerIP(10),
		"  User ops",
		"",
		"Host galadriel",
		"  HostName " + s.peerIP(149),
		"  User ops",
	}, "\n")+"\n")
	s.putFile("/home/ops/notes/zfs-scrub.md", "ops", "ops", 0o644, epochMaint,
		"# ZFS Scrub & Replication Log (gandalf)\n"+
			"- backup pool: 25.5T ST28000NM001C, last scrub 0 errors\n"+
			"- zrepl sink active on 10.9.8.3:8888 (metrics on 127.0.0.1:9811)\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent, strings.Join([]string{
		"ls -la /srv/data",
		"ls -lh /srv/data/archive",
		"systemctl status zrepl",
		"df -h /srv /backup/rsync",
		"zpool status -x",
		"uptime",
		"free -h",
		"ps -ef | grep zrepl",
		"tail -n 20 /var/log/zrepl-check.log",
		"exit",
	}, "\n")+"\n")
	s.putFile("/etc/alloy/config.alloy", "root", "alloy", 0o640, epochMaint, strings.Join([]string{
		"prometheus.exporter.unix \"host\" {}",
		"prometheus.scrape \"smartctl\" {",
		"  targets = [{\"__address__\" = \"127.0.0.1:9633\"}]",
		"  forward_to = [prometheus.remote_write.lan.receiver]",
		"}",
		"prometheus.scrape \"zrepl\" {",
		"  targets = [{\"__address__\" = \"127.0.0.1:9811\"}]",
		"  forward_to = [prometheus.remote_write.lan.receiver]",
		"}",
		"prometheus.remote_write \"lan\" {",
		"  endpoint { url = \"http://" + s.peerIP(2) + ":9090/api/v1/write\" }",
		"}",
	}, "\n")+"\n")
	s.putFile("/usr/local/bin/check-zrepl-lag.sh", "root", "root", 0o755, epochMaint, strings.Join([]string{
		"#!/bin/sh",
		"set -eu",
		"date -u '+%Y-%m-%dT%H:%M:%SZ zrepl-check'",
		"zpool status -x",
		"zfs list -t snapshot -o name,creation -S creation backup | head -n 5",
	}, "\n")+"\n")
	s.putFile("/var/log/zrepl-check.log", "root", "adm", 0o644, epochToday,
		"2026-12-08T04:15:01Z zrepl-check\npool 'backup' is healthy\nbackup/minas-tirith/tank/pgdata@zrepl_20261208_0400  Tue Dec  8  4:00 2026\n")
	s.putDir("/var/log/journal/588e5ae235794a0b911b11440187dcf3", "root", "systemd-journal", 0o2755, epochToday)
	s.putFile("/var/spool/cron/crontabs/root", "root", "crontab", 0o600, epochMaint,
		"# DO NOT EDIT THIS FILE - edit the master and reinstall.\n15 4 * * * /usr/local/bin/check-zrepl-lag.sh >> /var/log/zrepl-check.log 2>&1\n")
	s.putFile("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "ops"))
	s.putFile("/var/log/apt/history.log", "root", "adm", 0o644, epochRecent,
		"Start-Date: 2026-12-04  06:14:11\nCommandline: apt-get upgrade -y\n"+
			"Upgrade: linux-image-amd64:amd64 (7.2.12-1, 7.3.5-1), curl:amd64 (8.23.0-1, 8.23.0-2)\n"+
			"End-Date: 2026-12-04  06:14:49\n")
	s.putFile("/tmp/zpool-status.txt", "root", "root", 0o644, epochRecent,
		"pool: backup\nstate: ONLINE\nerrors: No known data errors\n")
	s.seedTmpDebris("root")
}

func (s *seeder) seedNixOS() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"nixos-version --json",
		"nixos-rebuild list-generations",
		"zpool status",
		"zfs list -t snapshot | tail -n 10",
		"sensors",
		"nvme list",
		"systemctl list-timers --no-pager",
		"systemctl status postgresql zrepl alloy",
		"journalctl -u zrepl -n 40",
		"dmidecode -t system -t baseboard",
	}, "\n")+"\n")
	s.prependOrPut("/home/ops/.bash_history", "ops", "users", 0o600, epochToday, strings.Join([]string{
		"nixos-version",
		"zpool status -x",
		"zfs list",
		"df -hT",
		"free -h",
		"sensors",
		"systemctl list-timers --no-pager",
		"doas nixos-rebuild dry-build",
		"doas zrepl status",
		"exit",
	}, "\n")+"\n")
	s.putFile("/home/ops/notes/pg18-hugepages.md", "ops", "users", 0o644, epochMaint,
		"# PostgreSQL 18.7 & ZFS tuning (minas-tirith)\n"+
			"- hugepages=34000 (68 GiB) for shared_buffers=64GB on 249 GiB RAM\n"+
			"- tank/pgdata: recordsize=8K, compression=lz4, atime=off, logbias=throughput\n"+
			"- tank/pgwal: recordsize=128K, logbias=latency (Optane 900P SLOG)\n"+
			"- scratch/pgtemp: sync=disabled for temp_tablespaces\n"+
			"- keep tank@pre-backfill until gandalf mirror verification finishes\n")
	s.putFile("/home/ops/notes/zrepl-gandalf.md", "ops", "users", 0o644, epochMaint,
		"# zrepl push_gandalf notes\n"+
			"- pushes tank/pgdata + tank/pgwal every 15m to 10.9.8.3:8888 (gandalf)\n"+
			"- prometheus metrics scraped by alloy on 127.0.0.1:9811\n"+
			"- trimmed hourly snapshot retention after 2026-11-11 ENOSPC warning\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "users", 0o600, epochRecent,
		"nixos-version\nsystemctl status postgresql zrepl\nzfs list\ndf -h /var/lib/postgresql/18\nexit\n")
	s.putFile("/tmp/zpool-status.txt", "root", "root", 0o644, epochRecent,
		"pool: tank\nstate: ONLINE\nscan: scrub repaired 0B in 03:15:46 with 0 errors\nerrors: No known data errors\n")
	s.putFile("/tmp/pg-bloat-check.sql", "ops", "users", 0o644, epochRecent,
		"SELECT relname, pg_size_pretty(pg_total_relation_size(relid)) AS total_size\n"+
			"FROM pg_catalog.pg_statio_user_tables\n"+
			"ORDER BY pg_total_relation_size(relid) DESC LIMIT 20;\n")
	s.putFile("/tmp/nixos-gen32-diff.txt", "root", "root", 0o644, epochRecent,
		"<<< /nix/var/nix/profiles/system-31-link\n"+
			">>> /nix/var/nix/profiles/system-32-link\n"+
			"[U.]  #1  zrepl-config  push_gandalf -> 10.9.8.3:8888\n"+
			"Closure size: 1142 -> 1142 (14 paths added, 14 paths removed, delta +0 KiB)\n")
	s.prependOrPut("/var/log/zrepl.log", "root", "root", 0o644, epochToday, s.buildSSHNoiseLines(true, "sshd", "ops"))
	s.putFile("/var/log/auth.log", "root", "root", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "ops"))
	s.seedTmpDebris("root")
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
		"docker ps -a",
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
	s.putFile("/home/ops/scripts/check-services.sh", "ops", "ops", 0o755, epochMaint, strings.Join([]string{
		"#!/bin/bash",
		"# Quick health check for Fedora 42 application host",
		"set -euo pipefail",
		"systemctl is-active sshd firewalld docker httpd metabase opsportal kestra",
		"sestatus | grep -E 'SELinux status|Current mode'",
		"df -h / /boot /boot/efi",
	}, "\n")+"\n")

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
	s.putFile("/etc/locale.conf", "root", "root", 0o644, epochInstall, "LANG=\"en_US.UTF-8\"\n")
	s.putFile("/etc/chrony.conf", "root", "root", 0o644, epochInstall,
		"pool 2.fedora.pool.ntp.org iburst\ndriftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\n")
	s.putFile("/etc/yum.repos.d/fedora.repo", "root", "root", 0o644, epochInstall, strings.Join([]string{
		"[fedora]",
		"name=Fedora $releasever - $basearch",
		"metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-$releasever&arch=$basearch",
		"enabled=1",
		"gpgcheck=1",
		"gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch",
	}, "\n")+"\n")
	s.putFile("/var/spool/cron/root", "root", "root", 0o600, epochMaint,
		"# Nightly service health check\n"+
			"20 3 * * * /home/ops/scripts/check-services.sh >> /var/log/health-check.log 2>&1\n")

	s.putFile("/var/log/messages", "root", "root", 0o600, epochToday, fmt.Sprintf(
		"%s %s systemd[1]: Started sshd.service - OpenSSH server daemon.\n"+
			"%s %s systemd[1]: Started firewalld.service - firewalld - dynamic firewall daemon.\n"+
			"%s %s systemd[1]: Started docker.service - Docker Application Container Engine.\n"+
			"%s %s systemd[1]: Starting dnf-makecache.service - dnf makecache...\n"+
			"%s %s systemd[1]: Finished dnf-makecache.service - dnf makecache.\n",
		formatLogTime(s.now.Add(-18*time.Hour), false), s.host,
		formatLogTime(s.now.Add(-18*time.Hour+2*time.Second), false), s.host,
		formatLogTime(s.now.Add(-18*time.Hour+5*time.Second), false), s.host,
		formatLogTime(s.now.Add(-4*time.Hour), false), s.host,
		formatLogTime(s.now.Add(-4*time.Hour+11*time.Second), false), s.host,
	))
	s.putFile("/var/log/secure", "root", "root", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/secure-20261122.gz", "root", "root", 0o600, epochMaint, magicGzip, 8<<10, 26<<10)
	s.putSynthetic("/var/log/audit/audit.log.1.gz", "root", "root", 0o600, epochMaint, magicGzip, 14<<10, 38<<10)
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
	s.putFile("/home/tnguyen/README-handover.txt", "tnguyen", "tnguyen", 0o644, epochMaint,
		"Handed Cockpit and httpd configs over to ops before moving teams.\n-- Tuan\n")
	s.putFile("/home/admin/.bashrc", "admin", "admin", 0o644, epochInstall,
		"alias ll='ls -alh'\nexport EDITOR=vim\n")
	s.putFile("/home/admin/.bash_history", "admin", "admin", 0o600, epochRecent,
		"sestatus\nfirewall-cmd --list-all\ndnf check-update\nexit\n")
	s.putFile("/home/deploy/.bashrc", "deploy", "deploy", 0o644, epochInstall,
		"alias ll='ls -alF'\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"docker ps\nsystemctl status opsportal.service kestra.service\nexit\n")
}

//nolint:gosmopolitan // authentic Simplified Chinese openEuler artifacts
func (s *seeder) seedOpenEuler() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"dnf check-update",
		"lscpu",
		"timedatectl",
		"atune-adm list",
		"sestatus",
		"firewall-cmd --list-all",
		"docker ps -a",
		"isula ps -a",
		"su - postgres -c \"psql -l\"",
		"journalctl -u sshd -n 30",
		"df -h",
		"rpm -qa | grep -i openssl",
		"vim /etc/ssh/sshd_config",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"uptime",
		"docker ps -a",
		"isula ps -a",
		"psql -h 127.0.0.1 -U postgres -d eulerdb -c '\\dt'",
		"ls -la ~/Documents",
		"tail -n 30 /var/log/secure",
		"cat ~/运维记录.md",
		"cat ~/loong-notes.txt",
		"sudo dnf check-update",
		"exit",
	}, "\n")+"\n")

	s.prependOrPut("/home/openeuler/.bash_history", "openeuler", "openeuler", 0o600, epochRecent, strings.Join([]string{
		"uname -a",
		"ls -la",
		"free -h",
		"docker images",
		"systemctl --failed",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(14), "euler-repo.corp.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")
	s.seedUnixDotfiles("/home/openeuler", "openeuler", "openeuler", "bash")

	s.putFile("/home/ops/loong-notes.txt", "ops", "ops", 0o644, epochRecent,
		"openEuler 24.03 LTS LoongArch64 ("+s.host+") notes:\n"+
			"- Hardware: Loongson-3C5000 16-core server (7A2000 bridge)\n"+
			"- SELinux stays enforcing; run restorecon -Rv after editing /etc configs\n"+
			"- Docker & iSulad pull loongarch64 images via hub.oepkgs.net\n"+
			"- PostgreSQL 16 (eulerdb) listens on :5432 with Asia/Shanghai timezone\n")
	s.putFile("/home/ops/运维记录.md", "ops", "ops", 0o644, epochRecent, strings.Join([]string{
		"# " + s.host + " 龙芯 3C5000 节点运维记录",
		"",
		"## 2026-11-18 — 例行巡检与软件更新",
		"- 系统：openEuler 24.03 (LTS) loongarch64，内核 `6.6.0-28.0.0.34.oe2403.loongarch64`",
		"- 硬件检查：Loongson-3C5000 16核温度正常，NVMe 健康度 99%，内存 64G 余量充足",
		"- 容器引擎：Docker 24.0.9 + iSulad 2.1.5 均运行正常，镜像加速已切至 `hub.oepkgs.net`",
		"- 待办：CI 联调结束后关闭 Docker TCP 2375 端口或补齐双向 TLS 证书（@lwang 跟进）",
		"",
		"## 2026-11-04 — PostgreSQL 16 迁移与备份",
		"- `eulerdb` 已从旧测试机迁入本机 `/var/lib/pgsql/data`，时区统一为 `Asia/Shanghai`",
		"- 每日凌晨 03:30 通过 root crontab 备份到 `/var/backups/mysql` 与 NAS 归档",
		"- 重启窗口仅限周日 02:00-04:00 (CST)，变更前先在运维群报备",
	}, "\n")+"\n")
	s.putFile("/home/ops/Documents/信创迁移清单.txt", "ops", "ops", 0o644, epochMaint, strings.Join([]string{
		"龙芯 LoongArch64 信创平台迁移核对清单 (" + s.host + ")",
		"====================================================",
		"[已完成] 操作系统: openEuler 24.03 LTS (loongarch64)",
		"[已完成] JDK 环境: OpenJDK 17 / 21 (oe2403 原生构建，替代原 x86 二进制)",
		"[已完成] 数据库:   PostgreSQL 16.4 (兼容现有业务库 eulerdb)",
		"[已完成] 中间件:   Apache httpd 2.4.58 / Redis 7.2 / Node.js 20.18",
		"[已完成] 容器镜像: 已重新构建 linux/loongarch64 架构镜像并推送至内网仓库",
		"[待收尾] 监控告警: 企业微信/钉钉告警脚本联调，核对 chrony 时钟漂移",
	}, "\n")+"\n")
	s.putFile("/home/ops/Documents/上线前检查表.md", "ops", "ops", 0o644, epochRecent, strings.Join([]string{
		"# 上线前安全与基线检查表",
		"",
		"1. 确认 SELinux 保持 `Enforcing` (`getenforce`)",
		"2. 核对 `firewall-cmd --list-all` 仅放行必要业务端口",
		"3. 检查 `docker ps` 与 `isula ps` 容器状态及日志轮转限制",
		"4. 确认 `systemctl is-active postgresql sshd firewalld docker atuned` 均为 active",
		"5. 抽查 `/var/log/secure` 与 `/var/log/dnf.log` 无异常登录或升级报错",
	}, "\n")+"\n")
	s.putFile("/home/ops/Documents/A-Tune调优记录.md", "ops", "ops", 0o644, epochMaint, strings.Join([]string{
		"# 龙芯 3C5000 A-Tune 与数据库选型评估记录 (" + s.host + ")",
		"",
		"- 机房位置：北京亦庄机房 B04 机柜 U12",
		"- A-Tune 当前生效配置：`postgresql-2p-tpcc` (`atune-adm list`)",
		"- 对比结果：开启 A-Tune 后 PostgreSQL 16 (eulerdb) 并发 TPS 提升约 14%，sysctl 与透明大页参数已持久化",
		"- openGauss 5.0 评估：已验证兼容，当前生产仍沿用 PostgreSQL 16.4 以减少存量 SQL 改动",
		"- JDK 备注：业务服务已统一采用 openEuler 原生 BiSheng JDK / OpenJDK 17 与 21",
	}, "\n")+"\n")
	s.putFile("/home/ops/scripts/notify_alert.sh", "ops", "ops", 0o755, epochMaint, strings.Join([]string{
		"#!/bin/bash",
		"# 企业微信 / 钉钉 运维群告警推送脚本（北京亦庄机房 B04）",
		"set -euo pipefail",
		"SCRIPT_DIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"",
		"if [ -f \"${SCRIPT_DIR}/alert.env\" ]; then",
		"  # shellcheck disable=SC1091",
		"  source \"${SCRIPT_DIR}/alert.env\"",
		"fi",
		"MSG=\"${1:-节点例行巡检正常}\"",
		"PAYLOAD=$(printf '{\"msgtype\":\"text\",\"text\":{\"content\":\"【北京亦庄B04 龙芯节点告警】主机: %s\\n详情: %s\"}}' \"$(hostname)\" \"${MSG}\")",
		"if [ -n \"${WECOM_WEBHOOK_URL:-}\" ]; then",
		"  curl -fsS -m 5 -H 'Content-Type: application/json' -d \"${PAYLOAD}\" \"${WECOM_WEBHOOK_URL}\" >/dev/null",
		"fi",
		"if [ -n \"${DINGTALK_WEBHOOK_URL:-}\" ]; then",
		"  curl -fsS -m 5 -H 'Content-Type: application/json' -d \"${PAYLOAD}\" \"${DINGTALK_WEBHOOK_URL}\" >/dev/null",
		"fi",
	}, "\n")+"\n")
	s.putFile("/home/openeuler/README.txt", "openeuler", "openeuler", 0o644, epochInstall,
		"openEuler 24.03 LTS (LoongArch64) 节点说明\n"+
			"- 默认软件源: repo.openeuler.org（内网慢时可切换 /etc/yum.repos.d/openEuler.repo 中的清华 TUNA 源）\n"+
			"- 维护窗口: 每周日 02:00-04:00 CST (Asia/Shanghai)\n"+
			"- 联系人: 王磊 (lwang) / 运维组 (ops)\n")
	s.putFile("/home/ops/.bashrc", "ops", "ops", 0o644, epochInstall,
		"# .bashrc\nalias ll='ls -alh'\nalias fw='sudo firewall-cmd --list-all'\nexport TZ=Asia/Shanghai\nexport EDITOR=vim\n")

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/home/openeuler/Documents", "openeuler", "openeuler", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)
	s.seedMySQLBackupSiblings("root")

	s.seedOpenEulerConfigs()
}

//nolint:gosmopolitan // authentic Simplified Chinese openEuler configs and scripts
func (s *seeder) seedOpenEulerConfigs() {
	// Chinese openEuler infrastructure configs & cron.
	s.putFile("/etc/locale.conf", "root", "root", 0o644, epochInstall,
		"# 系统默认简体中文，SSH 脚本环境可覆盖为 en_US.UTF-8\nLANG=\"zh_CN.UTF-8\"\n")
	s.putFile("/etc/yum.repos.d/openEuler.repo", "root", "root", 0o644, epochInstall, strings.Join([]string{
		"[OS]",
		"name=OS",
		"baseurl=http://repo.openeuler.org/openEuler-24.03-LTS/OS/$basearch/",
		"# baseurl=https://mirrors.tuna.tsinghua.edu.cn/openeuler/openEuler-24.03-LTS/OS/$basearch/",
		"enabled=1",
		"gpgcheck=1",
		"gpgkey=http://repo.openeuler.org/openEuler-24.03-LTS/OS/$basearch/RPM-GPG-KEY-openEuler",
		"",
		"[everything]",
		"name=everything",
		"baseurl=http://repo.openeuler.org/openEuler-24.03-LTS/everything/$basearch/",
		"# baseurl=https://mirrors.tuna.tsinghua.edu.cn/openeuler/openEuler-24.03-LTS/everything/$basearch/",
		"enabled=1",
		"gpgcheck=1",
		"gpgkey=http://repo.openeuler.org/openEuler-24.03-LTS/everything/$basearch/RPM-GPG-KEY-openEuler",
		"",
		"[update]",
		"name=update",
		"baseurl=http://repo.openeuler.org/openEuler-24.03-LTS/update/$basearch/",
		"enabled=1",
		"gpgcheck=1",
		"gpgkey=http://repo.openeuler.org/openEuler-24.03-LTS/OS/$basearch/RPM-GPG-KEY-openEuler",
	}, "\n")+"\n")
	s.putFile("/etc/isulad/daemon.json", "root", "root", 0o640, epochInstall,
		"{\n"+
			"    \"group\": \"isula\",\n"+
			"    \"default-runtime\": \"lcr\",\n"+
			"    \"graph\": \"/var/lib/isulad\",\n"+
			"    \"state\": \"/var/run/isulad\",\n"+
			"    \"registry-mirrors\": [\n"+
			"        \"https://hub.oepkgs.net\"\n"+
			"    ]\n"+
			"}\n")
	s.putFile("/etc/atuned/atuned.cnf", "root", "root", 0o640, epochInstall, strings.Join([]string{
		"# 龙芯 3C5000 A-Tune 性能调优服务配置 (北京亦庄 B04-U12)",
		"[server]",
		"protocol = unix",
		"address = /var/run/atuned/atuned.sock",
		"connect = localhost:3838",
		"",
		"[system]",
		"disk = nvme0n1",
		"network = enp3s0",
		"user = root",
		"",
		"[tuning]",
		"noise = 0.000000001",
		"sel_feature = false",
	}, "\n")+"\n")
	s.putFile("/etc/chrony.conf", "root", "root", 0o644, epochInstall,
		"# 国内 NTP 授时源 (Asia/Shanghai)\n"+
			"pool ntp.aliyun.com iburst\n"+
			"pool cn.pool.ntp.org iburst\n"+
			"driftfile /var/lib/chrony/drift\n"+
			"makestep 1.0 3\n"+
			"rtcsync\n")
	s.putFile("/var/spool/cron/root", "root", "root", 0o600, epochMaint,
		"# 每天凌晨 03:30 备份 PostgreSQL 数据库并记录巡检结果\n"+
			"30 3 * * * /home/lwang/scripts/check_health.sh >> /var/log/health-check.log 2>&1\n")

	s.putFile("/etc/fstab", "root", "root", 0o644, epochInstall,
		"# /etc/fstab\n"+
			"/dev/mapper/openeuler-root                /         xfs  defaults                   0 0\n"+
			"UUID=31f8c4a2-7b9d-4e0a-9c52-8d1f3a6e4b71 /boot     ext4 defaults                   1 2\n"+
			"UUID=4C1E-9A2B                            /boot/efi vfat umask=0077,shortname=winnt 0 2\n"+
			"/dev/mapper/openeuler-swap                none      swap defaults                   0 0\n")
	s.backupConfig("/etc/selinux/config", "/etc/selinux/config.rpmorig", "#", "stock openEuler selinux config")
	s.putFile("/etc/ssh/sshd_config.rpmnew", "root", "root", 0o600, epochMaint,
		"# OpenSSH 9.3 package default - review before replacing\nInclude /etc/ssh/sshd_config.d/*.conf\n")

	s.putFile("/var/log/messages", "root", "root", 0o600, epochToday, fmt.Sprintf(
		"%s %s systemd[1]: Started sshd.service - OpenSSH server daemon.\n"+
			"%s %s systemd[1]: Started firewalld.service - firewalld - dynamic firewall daemon.\n"+
			"%s %s systemd[1]: Started atuned.service - A-Tune Daemon.\n"+
			"%s %s systemd[1]: Started docker.service - Docker Application Container Engine.\n"+
			"%s %s systemd[1]: Started postgresql.service - PostgreSQL database server.\n"+
			"%s %s systemd[1]: Started isulad.service - iSulad Application Container Engine.\n",
		formatLogTime(s.now.Add(-16*time.Hour), false), s.host,
		formatLogTime(s.now.Add(-16*time.Hour+2*time.Second), false), s.host,
		formatLogTime(s.now.Add(-16*time.Hour+3*time.Second), false), s.host,
		formatLogTime(s.now.Add(-16*time.Hour+4*time.Second), false), s.host,
		formatLogTime(s.now.Add(-16*time.Hour+7*time.Second), false), s.host,
		formatLogTime(s.now.Add(-16*time.Hour+9*time.Second), false), s.host,
	))
	s.putFile("/var/log/secure", "root", "root", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/secure-20261122.gz", "root", "root", 0o600, epochMaint, magicGzip, 8<<10, 26<<10)
	s.putFile("/var/log/dnf.log", "root", "root", 0o644, epochMaint, fmt.Sprintf(
		"%s INFO DNF version: 4.16.2\n"+
			"%s INFO Upgraded: kernel-6.6.0-28.0.0.34.oe2403.loongarch64, openssh-server-9.3p2-3.oe2403.loongarch64\n",
		s.now.AddDate(0, 0, -24).Format(time.RFC3339),
		s.now.AddDate(0, 0, -24).Add(94*time.Second).Format(time.RFC3339),
	))
	s.putFile("/var/log/health-check.log", "root", "root", 0o644, epochToday, fmt.Sprintf(
		"[%s] 节点 %s 巡检完成: load=0.09 根分区使用率=11%% postgresql=active docker=active isulad=active\n",
		s.now.Add(-6*time.Hour).Format("2006-01-02 15:04:05"), s.host))
	s.putFile("/var/spool/mail/root", "root", "mail", 0o600, epochRecent, fmt.Sprintf(
		"From root@%s %s\nSubject: Anacron job 'cron.daily' on %s\n\n"+
			"/etc/cron.daily/logrotate:\nwarning: /var/log/audit/audit.log rotated cleanly\n",
		s.host, s.now.AddDate(0, 0, -3).Format(time.ANSIC), s.host))
	s.seedTmpDebris("root")
	s.putDir("/tmp/tmux-1001", "ops", "ops", 0o700, epochRecent)
	s.putFile("/home/lwang/.bashrc", "lwang", "lwang", 0o644, epochInstall,
		"alias ll='ls -alF'\nexport TZ=Asia/Shanghai\nexport EDITOR=vim\n")
	s.putFile("/home/lwang/.bash_history", "lwang", "lwang", 0o600, epochRecent,
		"docker ps\nisula ps\n./scripts/check_health.sh\njournalctl -n 20\ndf -h\nexit\n")
	s.putFile("/home/lwang/scripts/check_health.sh", "lwang", "lwang", 0o755, epochMaint, strings.Join([]string{
		"#!/bin/bash",
		"# 龙芯 3C5000 节点日常巡检脚本 (openEuler 24.03 LTS)",
		"set -euo pipefail",
		"echo \"=== 节点巡检: $(hostname) ($(date '+%F %T')) ===\"",
		"uptime",
		"free -h",
		"df -h / /boot",
		"systemctl is-active sshd postgresql docker isulad firewalld",
		"docker ps --format 'table {{.Names}}\\t{{.Status}}'",
	}, "\n")+"\n")
	s.putFile("/home/zchen/.bashrc", "zchen", "zchen", 0o644, epochInstall,
		"# inactive account\n")
	s.putFile("/home/zchen/交接说明.txt", "zchen", "zchen", 0o644, epochMaint,
		"离职交接说明（陈志）：\n"+
			"1. 原龙芯适配构建脚本已整理移交至 /home/lwang/scripts/\n"+
			"2. PostgreSQL 测试数据已并入 eulerdb，运维文档见 /home/ops/运维记录.md\n")
	s.putFile("/home/admin/.bashrc", "admin", "admin", 0o644, epochInstall,
		"alias ll='ls -alh'\nexport TZ=Asia/Shanghai\n")
	s.putFile("/home/admin/.bash_history", "admin", "admin", 0o600, epochRecent,
		"sestatus\nfirewall-cmd --list-all\ndnf check-update\nexit\n")
	s.putFile("/home/deploy/.bashrc", "deploy", "deploy", 0o644, epochInstall,
		"alias ll='ls -alF'\nexport TZ=Asia/Shanghai\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"docker ps\nisula ps\nsystemctl status opsportal.service kestra.service\nexit\n")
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
		"docker ps -a",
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

	s.putFile("/etc/fstab", "root", "root", 0o644, epochInstall,
		"# /etc/fstab: static file system information.\n"+
			"UUID=8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204 /          ext4 errors=remount-ro 0 1\n"+
			"UUID=41e9a812-30f1-4c2b-9d1a-61e04b8c12a0 /boot/efi  vfat umask=0077        0 1\n"+
			"UUID=c21b09e2-4a91-428d-8e5c-9410a28f0b17 /srv/build ext4 noatime           0 2\n"+
			"/swapfile                                 none       swap sw                0 0\n")
	s.putFile("/etc/apt/sources.list.d/debian.sources", "root", "root", 0o644, epochInstall,
		"Types: deb\n"+
			"URIs: http://deb.debian.org/debian\n"+
			"Suites: trixie trixie-updates\n"+
			"Components: main non-free-firmware\n"+
			"Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\n"+
			"Types: deb\n"+
			"URIs: http://deb.debian.org/debian-security\n"+
			"Suites: trixie-security\n"+
			"Components: main non-free-firmware\n"+
			"Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg\n")
	s.putFile("/etc/timezone", "root", "root", 0o644, epochInstall, "Etc/UTC\n")
	s.putFile("/var/spool/cron/crontabs/root", "root", "crontab", 0o600, epochMaint,
		"# m h  dom mon dow   command\n"+
			"45 2 * * * find /srv/build/tmp -type f -mtime +14 -delete\n")
	s.backupConfig("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.ucf-old", "#", "prior sshd_config before trixie upgrade")
	s.prependOrPut("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "ops"))
	s.putFile("/var/log/auth.log.1", "root", "adm", 0o640, epochRecent, s.buildSSHNoiseLines(true, "sshd", "debian"))
	s.putSynthetic("/var/log/syslog.2.gz", "root", "adm", 0o640, epochMaint, magicGzip, 10<<10, 32<<10)
	s.putFile("/var/log/apt/history.log", "root", "root", 0o644, epochMaint, fmt.Sprintf(
		"Start-Date: %s\nCommandline: apt install -y build-essential debhelper zstd docker.io\n"+
			"Install: build-essential:riscv64 (12.12), zstd:riscv64 (1.5.6+dfsg-2)\n"+
			"End-Date: %s\n",
		s.now.AddDate(0, 0, -28).Format("2006-01-02  15:04:05"),
		s.now.AddDate(0, 0, -28).Add(2*time.Minute).Format("2006-01-02  15:04:05"),
	))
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
	s.putFile("/home/rgarcia/handover.txt", "rgarcia", "rgarcia", 0o644, epochMaint,
		"RISC-V sbuild recipes moved to /srv/build; contact ops for upload credentials.\n-- Rosa\n")
	s.putFile("/home/deploy/.bashrc", "deploy", "deploy", 0o644, epochInstall,
		"alias ll='ls -alF'\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"ls -la /srv/build\ndocker ps\nsystemctl status rv-worker\nexit\n")
}

func (s *seeder) seedWolfi() {
	s.prependOrPut("/root/.ash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"apk update",
		"apk list --installed",
		"ps -ef",
		"cat /etc/os-release",
		"df -h",
	}, "\n")+"\n")
	s.prependOrPut("/home/nonroot/.ash_history", "nonroot", "nonroot", 0o600, epochRecent, strings.Join([]string{
		"id",
		"apk info -v",
		"ls -la /work",
		"exit",
	}, "\n")+"\n")
	s.putFile("/home/nonroot/build-notes.txt", "nonroot", "nonroot", 0o644, epochMaint,
		"Wolfi runner image (apko/melange).\nPackages pinned from packages.wolfi.dev/os.\n")
	s.putFile("/var/log/apk.log", "root", "root", 0o644, epochInstall,
		"OK: 18 MiB in 24 packages\n")
	s.putFile("/tmp/apko-sbom.json", "nonroot", "nonroot", 0o644, epochRecent,
		`{"spdxVersion":"SPDX-2.3","name":"wolfi-base","packages":24}`+"\n")
	s.seedTmpDebris("root")
}

// authLog returns the authentication log from one time to another: hourly
// cron jobs, password guessers, and the logins PriorLogins reports.
func (s *seeder) authLog(from, to time.Time) string {
	type entry struct {
		at   time.Time
		text string
	}
	var log []entry
	add := func(at time.Time, proc, format string, args ...any) {
		if !at.Before(from) && at.Before(to) {
			log = append(log, entry{at, fmt.Sprintf("%s %s %s: %s\n", formatLogTime(at, true), s.host, proc, fmt.Sprintf(format, args...))})
		}
	}
	for hour := from.Truncate(time.Hour); hour.Before(to); hour = hour.Add(time.Hour) {
		at := hour.Add(17*time.Minute + time.Second + time.Duration(2000+s.rng.IntN(60_000))*time.Microsecond)
		proc := fmt.Sprintf("CRON[%d]", s.pidAt(at, 18422))
		add(at, proc, "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)")
		add(at.Add(4*time.Millisecond), proc, "pam_unix(cron:session): session closed for user root")
	}
	guesses := []string{"admin", "test", "oracle", "ubnt", "pi", "git", "hadoop", "support"}
	sources := []string{"185.220.101.42", "45.155.205.93", "193.32.162.157", "92.118.39.84", "167.94.138.44"}
	for at := from; ; {
		at = at.Add(time.Duration(40+s.rng.IntN(400))*time.Minute + time.Duration(s.rng.IntN(60_000_000))*time.Microsecond)
		if !at.Before(to) {
			break
		}
		user, ip, port := guesses[s.rng.IntN(len(guesses))], sources[s.rng.IntN(len(sources))], 32_768+s.rng.IntN(28_000)
		proc := fmt.Sprintf("sshd[%d]", s.pidAt(at, 18422))
		add(at, proc, "Invalid user %s from %s port %d", user, ip, port)
		add(at.Add(212*time.Millisecond), proc, "Connection closed by invalid user %s %s port %d [preauth]", user, ip, port)
	}
	if s.info.PriorLogins != nil {
		for i, r := range s.info.PriorLogins(s.now) {
			id, _ := shell.ResolveIDFromFS(s.baseFS, r.User)
			port := 48_000 + (i*7919)%12_000
			proc := fmt.Sprintf("sshd[%d]", s.pidAt(r.Start, 18422))
			add(r.Start, proc, "Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%s", r.User, r.From, port, fingerprint(r.User))
			add(r.Start.Add(3*time.Millisecond), proc, "pam_unix(sshd:session): session opened for user %s(uid=%d) by %[1]s(uid=0)", r.User, id.UID)
			add(r.Start.Add(9*time.Millisecond), "systemd-logind[775]", "New session %d of user %s.", 400+i*37, r.User)
			add(r.End, proc, "Received disconnect from %s port %d:11: disconnected by user", r.From, port)
			add(r.End.Add(time.Millisecond), proc, "Disconnected from user %s %s port %d", r.User, r.From, port)
			add(r.End.Add(2*time.Millisecond), proc, "pam_unix(sshd:session): session closed for user %s", r.User)
		}
	}
	slices.SortStableFunc(log, func(a, b entry) int { return a.at.Compare(b.at) })
	var b strings.Builder
	for _, e := range log {
		b.WriteString(e.text)
	}
	return b.String()
}

// fingerprint returns the SHA-256 fingerprint sshd logs for user's key.
func fingerprint(user string) string {
	sum := sha256.Sum256([]byte("ml-node key of " + user))
	return base64.RawStdEncoding.EncodeToString(sum[:])
}
