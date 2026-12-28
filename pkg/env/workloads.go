package env

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type workloadProfile struct {
	user, command string
	launchers     string // outer to inner, separated by newlines
	parentPID     int    // existing daemon PID; negative for an unparented launcher
	cpus, workers int
	cpu           float64 // requested utilization of one CPU per worker
	rss           int
	restart       time.Duration
}

const supervised = 5 * time.Second

// These are process-table fixtures. In particular, the mining processes are
// evidence of an earlier compromise in the story of those two hosts.
var workloadProfiles = map[string]workloadProfile{
	// Scientific and creative workstations.
	"ultrix":       {user: "dreed", launchers: "/bin/sh /usr/local/nmr/reprocess.sh", command: "/usr/local/nmr/bin/ftproc sample-{worker}.fid", cpus: 1, workers: 2, cpu: 73, rss: 1800},
	"irix":         {user: "mara", parentPID: 82, launchers: "/bin/sh /shots/render/nightly.sh", command: "/usr/aw/maya/bin/Render -r sw -s {worker} -e {worker} /shots/title/shot12.mb", cpus: 1, workers: 2, cpu: 82, rss: 84000},
	"unicos":       {user: "hpark", parentPID: 174, launchers: "/bin/sh /home/hpark/reactor/run-transients", command: "/home/hpark/bin/relap5", cpus: 8, workers: 9, cpu: 92, rss: 46000},
	"ubuntu-amd64": {user: "mlops", launchers: "/usr/bin/python3 -m torch.distributed.run --nproc-per-node=1 /opt/training/train.py\n/opt/training/.venv/bin/python3 /opt/training/train.py", command: "/opt/training/.venv/bin/python3 /opt/training/preprocess.py", cpus: 16, workers: 20, cpu: 93, rss: 82000},
	"endeavouros":  {user: "root", launchers: "/bin/sh /srv/ci/rebuild\n/usr/bin/ninja -j76 -C /var/tmp/build", command: "/usr/lib/gcc/x86_64-pc-linux-gnu/15.2.1/cc1plus", cpus: 64, workers: 76, cpu: 92, rss: 103000},
	"haiku":        {user: "user", launchers: "/bin/sh /boot/home/build-packages\n/boot/system/bin/ninja -j6", command: "/boot/system/bin/clang -c Tracker.cpp", cpus: 4, workers: 6, cpu: 89, rss: 35000},
	"macos":        {user: "root", launchers: "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds", command: "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mdworker_shared", cpus: 8, workers: 10, cpu: 88, rss: 33000, restart: supervised},
	"rhapsody":     {user: "root", launchers: "/bin/sh /etc/daily", command: "/usr/bin/gzip /var/log/system.log.0", cpus: 1, workers: 1, cpu: 98, rss: 2200},
	"nextstep":     {user: "mara", launchers: "/bin/sh /Users/mara/bin/archive-projects\n/usr/bin/tar cf - /Users/mara/Projects", command: "/usr/ucb/compress", cpus: 1, workers: 1, cpu: 98, rss: 1360},

	// Linux servers and appliances.
	"fedora":              {user: "root", launchers: "/bin/bash /srv/build/rebuild-rpms\n/usr/bin/rpmbuild -ba /srv/build/codec.spec\n/usr/bin/make -j12", command: "/usr/libexec/gcc/x86_64-redhat-linux/15/cc1 codec_{worker}.c", cpus: 8, workers: 12, cpu: 83, rss: 90000},
	"almalinux-ua":        {user: "root", launchers: "/opt/backup/bin/backup-agent --workers 20", command: "/usr/bin/zstd -T1 -q", cpus: 16, workers: 20, cpu: 92, rss: 36000, restart: supervised},
	"debian-amd64":        {user: "www-data", launchers: "/bin/sh /var/tmp/.cache/worker.sh", command: "/var/tmp/.cache/xmrig --config=/var/tmp/.cache/config.json", cpus: 16, workers: 1, cpu: 1755, rss: 160000},
	"opensuse-leap":       {user: "nobody", launchers: "/bin/sh /var/tmp/.cache/worker.sh", command: "/var/tmp/.cache/xmrig -c /var/tmp/.cache/config.json", cpus: 16, workers: 1, cpu: 1820, rss: 160000, restart: 12 * time.Second},
	"debian-riscv":        {user: "root", launchers: "/bin/sh /usr/local/sbin/build-images", command: "/usr/bin/zstd -T6 -10 /srv/images/rootfs.tar", cpus: 4, workers: 1, cpu: 540, rss: 64000},
	"astra-linux":         {user: "root", launchers: "/bin/sh /usr/local/sbin/archive-audit\n/usr/bin/xargs -P20 /usr/bin/gzip", command: "/usr/bin/gzip -6", cpus: 16, workers: 20, cpu: 85, rss: 5600},
	"nixos":               {user: "root", launchers: "/bin/sh /var/lib/zrepl/archive-snapshots", command: "/run/current-system/sw/bin/zstd -T20", cpus: 16, workers: 1, cpu: 1790, rss: 64000},
	"openeuler-loongarch": {user: "root", launchers: "/bin/sh /srv/ci/rebuild\n/usr/bin/make -j20", command: "/usr/bin/as /var/tmp/libmath_{worker}.s", cpus: 16, workers: 20, cpu: 87, rss: 17000},
	"raspios":             {user: "pi", launchers: "/bin/sh /usr/local/sbin/archive-camera", command: "/usr/bin/ffmpeg -i /srv/camera/live.mjpeg -c:v libx264 /srv/camera/today.mp4", cpus: 4, workers: 1, cpu: 445, rss: 94000, restart: supervised},
	"redstar":             {user: "root", launchers: "/bin/sh /usr/local/sbin/backup\n/usr/bin/xargs -P16 /bin/gzip", command: "/bin/gzip -6", cpus: 12, workers: 16, cpu: 81, rss: 6600},
	"wolfi":               {user: "nonroot", launchers: "/usr/local/bin/index-worker --workers=6", command: "/usr/local/bin/index-worker --child", cpus: 4, workers: 6, cpu: 82, rss: 62000, restart: supervised},
	"openwrt":             {user: "root", launchers: "/bin/sh /usr/sbin/rotate-flow-logs", command: "/bin/busybox gzip -c", cpus: 4, workers: 5, cpu: 91, rss: 1400},
	"hisilicon-dvr":       {user: "root", launchers: "/bin/sh /usr/local/bin/archive-recordings", command: "/bin/busybox gzip -c", cpus: 1, workers: 2, cpu: 72, rss: 2200},
	"netlink-gpon":        {user: "root", launchers: "/bin/sh /usr/local/bin/diag-export", command: "/bin/busybox gzip -c", cpus: 2, workers: 3, cpu: 82, rss: 1000},

	// BSD and commercial UNIX servers.
	"freebsd-amd64": {user: "root", launchers: "/bin/sh /usr/local/sbin/pkg-build\n/usr/bin/make -j12", command: "/usr/bin/cc /usr/ports/work/codec_{worker}.c", cpus: 8, workers: 12, cpu: 83, rss: 44000},
	"freebsd-arm64": {user: "root", launchers: "/bin/sh /usr/local/sbin/archive-jails", command: "/usr/bin/xz -T18 /var/backups/jail-{worker}.tar", cpus: 128, workers: 8, cpu: 1710, rss: 49000},
	"dragonflybsd":  {user: "root", launchers: "/bin/sh /usr/local/sbin/mirror-backup\n/usr/bin/xargs -P10 /usr/bin/bzip2", command: "/usr/bin/bzip2 -9", cpus: 8, workers: 10, cpu: 91, rss: 12000},
	"openbsd-arm64": {user: "root", launchers: "/bin/sh /usr/local/sbin/mirror\n/usr/bin/xargs -P6 /usr/bin/gzip", command: "/usr/bin/gzip -6", cpus: 4, workers: 6, cpu: 83, rss: 14000},
	"netbsd-vax":    {user: "root", launchers: "/bin/sh /etc/daily", command: "/usr/bin/gzip /var/log/messages.0", cpus: 1, workers: 1, cpu: 98, rss: 500},
	"hurd":          {user: "root", launchers: "/bin/sh /srv/build/rebuild\n/usr/bin/make -j2", command: "cc1 libports-{worker}.c", cpus: 1, workers: 2, cpu: 76, rss: 21000},
	"solaris11":     {user: "root", launchers: "/bin/sh /opt/backup/nightly\n/usr/bin/xargs -P72 /usr/bin/gzip", command: "/usr/bin/gzip -6", cpus: 64, workers: 72, cpu: 91, rss: 29000},
	"aix":           {user: "root", launchers: "/usr/bin/ksh /usr/local/sbin/export\n/usr/bin/xargs -P20 /usr/bin/compress", command: "/usr/bin/compress", cpus: 16, workers: 20, cpu: 86, rss: 5500},
	"unixware":      {user: "root", launchers: "/usr/bin/sh /etc/cron.d/backup", command: "/usr/bin/compress", cpus: 2, workers: 3, cpu: 81, rss: 2200},

	// DOS, NT, and later Windows process managers.
	"arcaos":              {parentPID: -1, user: "root", launchers: "CMD.EXE /C C:/MAINT/SCAN.CMD", command: "CLAMSCAN.EXE C:/SPOOL", cpus: 2, workers: 3, cpu: 83, rss: 12000},
	"windows11":           {user: "svc_render", parentPID: 880, launchers: "cmd.exe /c C:/Render/queue.cmd", command: "blender.exe -b C:/Render/scene.blend -a", cpus: 32, workers: 2, cpu: 1760, rss: 512000},
	"windows-xp":          {user: "Administrator", parentPID: 880, launchers: "cmd.exe /c C:/Backup/nightly.cmd", command: "NTBACKUP.EXE backup C:/Data", cpus: 2, workers: 1, cpu: 190, rss: 18000},
	"windows-server-2022": {user: "svc_backup", parentPID: 880, launchers: "cmd.exe /c C:/Backup/rotate.cmd", command: "7z.exe a -mmt36 C:/Backup/archive.7z C:/Data", cpus: 32, workers: 1, cpu: 3390, rss: 120000},
	"windows-server-2025": {user: "svc_ml", parentPID: 880, launchers: "python.exe C:/ML/dispatch.py", command: "python.exe C:/ML/inference.py", cpus: 64, workers: 4, cpu: 1700, rss: 430000, restart: supervised},
	"windows-311":         {parentPID: -1, user: "Administrator", launchers: "COMMAND.COM /C C:/BACKUP/NIGHTLY.BAT", command: "PKZIP.EXE C:/BACKUP/DATA.ZIP C:/DATA/*.*", cpus: 1, workers: 1, cpu: 98, rss: 640},
	"windows-95":          {parentPID: -1, user: "Administrator", launchers: "EXPLORER.EXE", command: "DEFRAG.EXE C:", cpus: 1, workers: 1, cpu: 98, rss: 1800},
	"windows-nt-351":      {user: "Administrator", parentPID: 48, launchers: "CMD.EXE /C C:/Backup/NIGHTLY.CMD", command: "NTBACKUP.EXE", cpus: 2, workers: 2, cpu: 98, rss: 3400},
	"windows-nt-40":       {user: "Administrator", parentPID: 48, launchers: "CMD.EXE /C C:/Backup/NIGHTLY.CMD", command: "COMPRESS.EXE", cpus: 2, workers: 3, cpu: 85, rss: 4300},

	// Batch and distinct native process models.
	"openvms": {user: "SYSTEM", launchers: "DCL SYS$MANAGER:DAILY_BACKUP.COM", command: "BACKUP", cpus: 2, workers: 3, cpu: 79, rss: 4200},
	"os400":   {user: "QSYS", launchers: "QCMD", command: "SAVLIB", cpus: 4, workers: 5, cpu: 87, rss: 26000},
	"zos":     {user: "IBMUSER", launchers: "/bin/sh /u/ibmuser/bin/export-reports", command: "/bin/pax -wf /tmp/reports.pax", cpus: 4, workers: 5, cpu: 87, rss: 9000},
	"plan9":   {user: "glenda", launchers: "/bin/rc /sys/lib/buildall\n/bin/mk all", command: "/amd64/bin/6c /sys/src/cmd/lib.c", cpus: 2, workers: 3, cpu: 84, rss: 6700},
	"inferno": {user: "inferno", launchers: "/dis/sh.dis /usr/inferno/lib/archive", command: "/dis/gzip.dis", cpus: 1, workers: 2, cpu: 76, rss: 3100},
	"multics": {user: "Volume_Dumper", launchers: "absentee_process", command: "backup_dump", cpus: 1, workers: 1, cpu: 98, rss: 3600},
}

// ResidentWorkload matches the job to the machine's role and generation.
func ResidentWorkload(persona string, now time.Time) *vfs.Workload {
	p, ok := workloadProfiles[persona]
	if !ok {
		return nil
	}
	var parents []string
	for command := range strings.SplitSeq(p.launchers, "\n") {
		if command != "" {
			parents = append(parents, command)
		}
	}
	return vfs.NewWorkload(vfs.WorkloadSpec{
		User: p.user, Parents: parents, ParentPID: p.parentPID, Command: p.command,
		CPUs: p.cpus, Workers: p.workers, WorkerCPU: p.cpu, WorkerRSSKB: p.rss, Restart: p.restart,
		KeepParentID: strings.HasPrefix(persona, "windows") || persona == "arcaos",
	}, now)
}
