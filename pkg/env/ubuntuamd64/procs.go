package ubuntuamd64

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Process IDs of the inference container, which was started 16 days after
// boot; see pidAt.
const (
	containerUp    = 16 * 24 * time.Hour
	dockerProxyPID = 82384
	shimPID        = 82391
	vllmPID        = 82412
	vllmTrackerPID = 82530
	vllmEnginePID  = 82531
)

// vLLM keeps the model in a child process, so that is what holds the GPU.
const (
	engineGPUMiB = 21918
	containerPy  = "/opt/conda/bin/python3"
)

// service is one of the distribution's own daemons.
type service struct {
	unit, desc string
	user, stat string
	comm, args string
	pr         string
	pid, ni    int
	vsz, rss   int
	cpuDiv     int64 // uptime divided by CPU time used
}

// services are the stock server install's daemons. The set, states, and
// argument vectors follow a running Ubuntu server's.
var services = []service{
	{
		"systemd-journald.service", "Journal Service", "root", "S<s", "systemd-journal",
		"/usr/lib/systemd/systemd-journald", "", 412, -1, 66_968, 31_616, 31_000,
	},
	{
		"multipathd.service", "Device-Mapper Multipath Device Controller", "root", "SLsl", "multipathd",
		"/sbin/multipathd -d -s", "rt", 463, 0, 289_128, 27_392, 19_000,
	},
	{
		"systemd-udevd.service", "Rule-based Manager for Device Events and Files", "root", "Ss", "systemd-udevd",
		"/usr/lib/systemd/systemd-udevd", "", 471, 0, 30_016, 8_576, 410_000,
	},
	{
		"systemd-networkd.service", "Network Configuration", "systemd-network", "Ss", "systemd-network",
		"/usr/lib/systemd/systemd-networkd", "", 604, 0, 19_008, 9_600, 170_000,
	},
	{
		"systemd-resolved.service", "Network Name Resolution", "systemd-resolve", "Ss", "systemd-resolve",
		"/usr/lib/systemd/systemd-resolved", "", 618, 0, 21_584, 12_928, 62_000,
	},
	{
		"systemd-timesyncd.service", "Network Time Synchronization", "systemd-timesync", "Ssl", "systemd-timesyn",
		"/usr/lib/systemd/systemd-timesyncd", "", 621, 0, 91_024, 7_680, 320_000,
	},
	{
		"dbus.service", "D-Bus System Message Bus", "messagebus", "Ss", "dbus-daemon",
		"@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", "", 742, 0, 9_808, 5_376, 74_000,
	},
	{
		"irqbalance.service", "irqbalance daemon", "root", "Ssl", "irqbalance",
		"/usr/sbin/irqbalance --foreground", "", 751, 0, 82_792, 4_096, 12_500,
	},
	{
		"networkd-dispatcher.service", "Dispatcher daemon for systemd-networkd", "root", "Ss", "networkd-dispat",
		"/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers", "", 757, 0, 32_468, 20_608, 2_400_000,
	},
	{
		"polkit.service", "Authorization Manager", "polkitd", "Ssl", "polkitd",
		"/usr/lib/polkit-1/polkitd --no-debug", "", 763, 0, 308_164, 7_936, 210_000,
	},
	{
		"rsyslog.service", "System Logging Service", "syslog", "Ssl", "rsyslogd",
		"/usr/sbin/rsyslogd -n -iNONE", "", 772, 0, 222_508, 6_016, 48_000,
	},
	{
		"systemd-logind.service", "User Login Management", "root", "Ss", "systemd-logind",
		"/usr/lib/systemd/systemd-logind", "", 775, 0, 18_148, 8_832, 96_000,
	},
	{
		"udisks2.service", "Disk Manager", "root", "Ssl", "udisksd",
		"/usr/libexec/udisks2/udisksd", "", 779, 0, 469_008, 13_696, 105_000,
	},
	{
		"nvidia-persistenced.service", "NVIDIA Persistence Daemon", "nvidia-persistenced", "Ss", "nvidia-persiste",
		"/usr/bin/nvidia-persistenced --user nvidia-persistenced --no-persistence-mode --verbose", "", 788, 0, 5_320, 1_920, 2_900_000,
	},
	{
		"cron.service", "Regular background program processing daemon", "root", "Ss", "cron",
		"/usr/sbin/cron -f -P", "", 801, 0, 6_824, 2_944, 780_000,
	},
	{
		"ssh.service", "OpenBSD Secure Shell server", "root", "Ss", "sshd",
		"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "", 812, 0, 12_020, 8_064, 560_000,
	},
	{
		"ModemManager.service", "Modem Manager", "root", "Ssl", "ModemManager",
		"/usr/sbin/ModemManager", "", 829, 0, 392_092, 12_800, 2_100_000,
	},
	{
		"getty@tty1.service", "Getty on tty1", "root", "Ss+", "agetty",
		`/sbin/agetty -o -p -- \u --noclear - linux`, "", 842, 0, 6_104, 1_920, 0,
	},
	{
		"unattended-upgrades.service", "Unattended Upgrades Shutdown", "root", "Ssl", "unattended-upgr",
		"/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal", "", 853, 0, 109_668, 23_040, 2_600_000,
	},
}

func serviceUnits(boot time.Time) []debianriscv.Unit {
	units := make([]debianriscv.Unit, len(services))
	for i := range services {
		s := &services[i]
		units[i] = debianriscv.Unit{
			Name: s.unit, Load: "loaded", Active: "active", Sub: "running", Description: s.desc, MainPID: s.pid, Since: boot,
		}
	}
	return units
}

// pidAt returns roughly the last process ID handed out by t. Cron jobs,
// health checks, and login scripts use up some 5,000 a day, so a process's
// ID tells how long after boot it began: mchen's dev server and the
// container above follow the same line as a visitor's shell.
func (e *Env) pidAt(t time.Time) int {
	return 1500 + int(max(t.Sub(e.BootTime), 0).Seconds()*0.0585)
}

// kernelThreads returns the threads a 16-core 6.8 kernel starts at boot, in
// its order. Workqueue rescuers' names are cut at 15 bytes, as 6.8 does.
func kernelThreads(up time.Duration) []unixcmd.Proc {
	var rows []unixcmd.Proc
	pid := 2
	add := func(name, stat, pr string, ni int, cpuDiv int64) {
		ppid := 2
		if pid == 2 {
			ppid = 0
		}
		rows = append(rows, unixcmd.Proc{
			PID: pid, PPID: ppid, User: "root", TTY: "?", Stat: stat, PR: pr, NI: ni, Cmd: name, Args: "[" + name + "]",
			CPU: unixcmd.DaemonCPU(up, cpuDiv, 0),
		})
		pid++
	}
	wq := func(names ...string) {
		for _, name := range names {
			add("kworker/R-"+name, "I<", "0", -20, 0)
		}
	}
	plain := func(name string, cpuDiv int64) { add(name, "S", "20", 0, cpuDiv) }

	plain("kthreadd", 820_000)
	plain("pool_workqueue_release", 0)
	wq("rcu_g", "rcu_p", "slub_", "netns")
	pid++ // kworker/0:0, long gone
	add("kworker/0:0H-events_highpri", "I<", "0", -20, 0)
	pid += 2
	wq("mm_pe")
	for _, name := range []string{"rcu_tasks_kthread", "rcu_tasks_rude_kthread", "rcu_tasks_trace_kthread"} {
		add(name, "I", "20", 0, 0)
	}
	plain("ksoftirqd/0", 310_000)
	add("rcu_preempt", "I", "20", 0, 4_100)
	add("migration/0", "S", "rt", 0, 290_000)
	add("idle_inject/0", "S", "-51", 0, 0)
	plain("cpuhp/0", 0)
	for cpu := 1; cpu < cpuCores; cpu++ {
		vary := int64(cpu*7919%13) * 21_000
		plain(fmt.Sprintf("cpuhp/%d", cpu), 0)
		add(fmt.Sprintf("idle_inject/%d", cpu), "S", "-51", 0, 0)
		add(fmt.Sprintf("migration/%d", cpu), "S", "rt", 0, 270_000+vary)
		plain(fmt.Sprintf("ksoftirqd/%d", cpu), 340_000+2*vary)
		pid++ // the CPU's first normal worker, since replaced
		add(fmt.Sprintf("kworker/%d:0H-kblockd", cpu), "I<", "0", -20, 0)
	}
	plain("kdevtmpfs", 0)
	wq("inet_")
	plain("kauditd", 900_000)
	plain("khungtaskd", 610_000)
	plain("oom_reaper", 0)
	pid++
	wq("write")
	plain("kcompactd0", 21_000)
	add("ksmd", "SN", "25", 5, 0)
	add("khugepaged", "SN", "39", 19, 190_000)
	wq("kinte", "kbloc", "blkcg")
	add("irq/9-acpi", "S", "-51", 0, 0)
	wq("tpm_d", "ata_s", "md", "md_bi", "edac-", "devfr")
	add("watchdogd", "S", "-51", 0, 0)
	pid++
	plain("kswapd0", 2_300_000)
	plain("ecryptfs-kthread", 0)
	wq("kthro", "acpi_", "mld", "ipv6_")
	pid += 7
	wq("kstrp")
	pid += 22
	wq("charg")
	pid = max(pid, 288)
	wq("nvme-", "nvme-", "nvme-")
	pid = max(pid, 341)
	plain("jbd2/nvme0n1p2-8", 14_800)
	wq("ext4-")
	pid = 509
	wq("kmpat", "kmpat")
	pid = 548
	plain("nv_queue", 0)
	plain("nv_queue", 0)
	pid++
	plain("nv_open_q", 0)
	plain("nvidia-modeset/kthread_q", 140_000)
	plain("nvidia-modeset/deferred_close_kthread_q", 0)
	plain("jbd2/nvme1n1p1-8", 190_000)
	wq("ext4-")
	pid = 1031 // loaded when the first CUDA client starts
	plain("UVM global queue", 0)
	plain("UVM deferred release queue", 0)
	plain("UVM Tools Event Queue", 0)
	return rows
}

// kworkerNames are the pooled workers alive at any moment.
var kworkerNames = []string{
	"kworker/0:1-events", "kworker/1:2-events", "kworker/2:0-mm_percpu_wq", "kworker/3:1-events",
	"kworker/4:2-events", "kworker/5:0-cgroup_destroy", "kworker/6:1-events", "kworker/7:2-mm_percpu_wq",
	"kworker/8:0-events", "kworker/9:1-events", "kworker/10:2-cgroup_destroy", "kworker/11:0-events",
	"kworker/12:1-events", "kworker/13:2-mm_percpu_wq", "kworker/14:0-events", "kworker/15:1-events",
	"kworker/u32:1-events_unbound", "kworker/u32:3-flush-259:0", "kworker/u32:0-events_power_efficient",
	"kworker/0:0-events", "kworker/6:2", "kworker/11:1", "kworker/u32:4-ext4-rsv-conversion", "kworker/3:2",
}

// kworkers returns the pooled kernel workers. Each lives from a few minutes
// to an hour before another takes its place, so they change slowly from one
// ps to the next.
func (e *Env) kworkers(now time.Time, used map[int]bool) []unixcmd.Proc {
	rows := make([]unixcmd.Proc, 0, len(kworkerNames))
	for i, name := range kworkerNames {
		period := time.Duration(13+i*17%47) * time.Minute
		phase := time.Duration(i) * 97 * time.Second
		start := e.BootTime.Add((now.Sub(e.BootTime) + phase).Truncate(period) - phase)
		pid := e.pidAt(start) + i%3
		for used[pid] {
			pid--
		}
		used[pid] = true
		rows = append(rows, unixcmd.Proc{
			PID: pid, PPID: 2, User: "root", TTY: "?", Stat: "I", Start: start, Cmd: name, Args: "[" + name + "]",
			CPU: now.Sub(start) / time.Duration(14_000+i*1_900),
		})
	}
	return rows
}

// daemonRows returns every process running since before the visitor came,
// other than pooled kernel workers.
func (e *Env) daemonRows(now time.Time, fsys *vfs.FS) []unixcmd.Proc {
	up := max(now.Sub(e.BootTime), time.Minute)
	rows := append([]unixcmd.Proc{{
		PID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 22_788, RSSKB: 13_696,
		CPU: unixcmd.DaemonCPU(up, 46_000, 0), Cmd: "systemd", Args: "/sbin/init",
	}}, kernelThreads(up)...)
	for i := range services {
		s := &services[i]
		tty := "?"
		if s.comm == "agetty" {
			tty = "tty1"
		}
		rows = append(rows, unixcmd.Proc{
			PID: s.pid, PPID: 1, User: s.user, TTY: tty, Stat: s.stat, PR: s.pr, NI: s.ni, VSZKB: s.vsz, RSSKB: s.rss,
			CPU: unixcmd.DaemonCPU(up, s.cpuDiv, 0), Cmd: s.comm, Args: s.args,
		})
	}
	started := e.BootTime.Add(containerUp)
	rows = append(rows,
		unixcmd.Proc{
			PID: dockerProxyPID, PPID: 944, User: "root", TTY: "?", Stat: "Sl", VSZKB: 1_745_176, RSSKB: 4_224, Start: started,
			Cmd: "docker-proxy", Args: "/usr/bin/docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port 8000 " +
				"-container-ip 172.17.0.2 -container-port 8000",
		},
	)
	daemons := append(webapp.SelectDaemons(e.webDaemons(), fsys), e.vllmHelpers(now)...)
	for i := range daemons {
		d := &daemons[i]
		stat := debianriscv.DaemonStat(*d)
		switch d.PID {
		case vitePID, vllmEnginePID: // not session leaders, as a service is
			stat = "Sl"
		case vllmTrackerPID:
			stat = "S"
		default:
		}
		rows = append(rows, unixcmd.Proc{
			PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: stat, VSZKB: d.VSZKB &^ 3, RSSKB: d.RSSKB &^ 3, // whole pages
			Start: d.Started, CPU: d.CPU, Cmd: d.Comm, Args: d.Args,
		})
	}
	return rows
}

// vllmHelpers returns the processes the vLLM server starts: Python's resource
// tracker, and the engine, which holds the model and the GPU's memory.
func (e *Env) vllmHelpers(now time.Time) []webapp.Daemon {
	started := e.BootTime.Add(containerUp + 8*time.Second)
	return []webapp.Daemon{
		{
			App: "docker", User: "root", Comm: "python3", PID: vllmTrackerPID, PPID: vllmPID, VSZKB: 14_964, RSSKB: 10_240,
			Started: started, CPU: 20 * time.Millisecond,
			Args: containerPy + " -c from multiprocessing.resource_tracker import main;main(37)",
		},
		{
			App: "docker", User: "root", Comm: "python3", PID: vllmEnginePID, PPID: vllmPID, VSZKB: 61_482_904, RSSKB: 5_138_432,
			Started: started, CPU: max(now.Sub(started), 0) / 96,
			Args: containerPy + " -c from multiprocessing.spawn import spawn_main; spawn_main(tracker_fd=38, pipe_handle=40) --multiprocessing-fork",
		},
	}
}

// procEntries returns the same processes for /proc.
func (e *Env) procEntries() []linuxfs.ProcEntry {
	rows := e.daemonRows(time.Now(), nil)
	entries := make([]linuxfs.ProcEntry, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		usr, _ := e.LookupPersonaUser(r.User)
		pe := linuxfs.ProcEntry{
			PID: r.PID, PPID: r.PPID, UID: usr.UID, GID: usr.GID, Comm: r.Cmd, VMSize: r.VSZKB, VMRSS: r.RSSKB, State: "S (sleeping)",
		}
		switch {
		case r.PID == 2 || r.PPID == 2:
			if r.Stat[0] == 'I' {
				pe.State = "I (idle)"
			}
		default:
			pe.Cmdline = strings.ReplaceAll(r.Args, " ", "\x00") + "\x00"
			if exe, _, _ := strings.Cut(r.Args, " "); path.IsAbs(exe) {
				pe.Exe = exe
			}
		}
		entries = append(entries, pe)
	}
	return entries
}

// sshdGap is how many process IDs sshd's process for a session precedes the
// session's shell by: PAM starts a user manager, and for a terminal runs the
// message-of-the-day scripts.
func sshdGap(p *shell.Proc) int {
	if p.Sh.TTY == nil {
		return 12
	}
	return 31
}

// sessionSSHD returns the sshd process holding p's connection.
func sessionSSHD(p *shell.Proc) int {
	login := p.Lineage()[0].PID
	if p.Sh.LoginUser != "root" {
		return login - 1
	}
	return max(login-sshdGap(p), 813)
}

// sessionRows returns the visitor's own processes: sshd's, the user
// manager's, each shell with the su or sudo that started it, and p.
func sessionRows(p *shell.Proc) []unixcmd.Proc {
	chain := p.Lineage()
	login, user := chain[0].PID, p.Sh.LoginUser
	began, now := p.Sh.Login, time.Now()
	tty, at, where := "?", "notty", ""
	if p.Sh.TTY != nil {
		tty, at, where = "pts/0", "pts/0", "+"
	}
	first := max(login-sshdGap(p), 813)
	rows := []unixcmd.Proc{{
		PID: first, PPID: 812, User: "root", TTY: "?", Stat: "Ss", VSZKB: 14_964, RSSKB: 10_112, Start: began,
		CPU: 20 * time.Millisecond, Cmd: "sshd", Args: "sshd: root@" + at,
	}}
	sshd := sessionSSHD(p)
	if user != "root" {
		rows[0].Args = "sshd: " + user + " [priv]"
		rows = append(rows, unixcmd.Proc{
			PID: sshd, PPID: first, User: user, TTY: "?", Stat: "S", VSZKB: 15_096, RSSKB: 7_072, Start: began,
			CPU: 10 * time.Millisecond, Cmd: "sshd", Args: "sshd: " + user + "@" + at,
		})
	}
	rows = append(rows,
		unixcmd.Proc{
			PID: first + 5, PPID: 1, User: user, TTY: "?", Stat: "Ss", VSZKB: 20_300, RSSKB: 11_392, Start: began,
			CPU: 40 * time.Millisecond, Cmd: "systemd", Args: "/usr/lib/systemd/systemd --user",
		},
		unixcmd.Proc{
			PID: first + 6, PPID: first + 5, User: user, TTY: "?", Stat: "S", VSZKB: 21_148, RSSKB: 3_516, Start: began,
			Cmd: "(sd-pam)", Args: "(sd-pam)",
		},
	)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Stat: "Ssl", VSZKB: 65_536, RSSKB: 24_576,
			Start: time.Unix(vp.Started, 0), Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	if p.ExecReplaced() {
		chain = chain[:len(chain)-1]
	}
	parent := sshd
	for i, c := range chain {
		r := unixcmd.Proc{
			PID: c.PID, PPID: parent, User: c.User, TTY: tty, Stat: "S", VSZKB: 8_804, RSSKB: 5_504, Start: began,
			CPU: 20 * time.Millisecond, Cmd: c.Cmd, Args: c.Args,
		}
		switch {
		case i == 0:
			r.Stat, r.User = "Ss", user
			switch raw := p.CommandString(); {
			case tty != "?":
				r.Args = "-" + c.Cmd
			case raw != "" && len(chain) == 1:
				r.Args = c.Cmd + " -c " + raw
			default:
			}
		case c.Cmd == "su":
			r.VSZKB, r.RSSKB, r.Start = 11_716, 5_120, now
		case c.Cmd == "sudo":
			r.VSZKB, r.RSSKB, r.Start = 17_192, 7_168, now
		default:
			r.Start = now
		}
		rows = append(rows, r)
		parent = c.PID
	}
	name := path.Base(p.Path)
	vsz, rss := 10_884, 4_480
	if name == "top" {
		vsz, rss = 11_936, 5_888
	}
	return append(rows, unixcmd.Proc{
		PID: p.PID, PPID: parent, User: p.Sh.FS.User, TTY: tty, Stat: "R" + where, VSZKB: vsz, RSSKB: rss, Start: now,
		Cmd: name, Args: strings.Join(p.Args, " "),
	})
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	rows := append(e.daemonRows(time.Now(), p.Sh.FS), sessionRows(p)...)
	used := make(map[int]bool, len(rows))
	for i := range rows {
		used[rows[i].PID] = true
	}
	rows = append(rows, e.kworkers(time.Now(), used)...)
	slices.SortStableFunc(rows, func(a, b unixcmd.Proc) int { return a.PID - b.PID })
	return rows
}

// priorLogins returns the staff's logins from boot until now, oldest first.
// They depend only on the date, so every visitor sees the same ones.
func (e *Env) priorLogins(now time.Time) []env.LoginRecord {
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.32.4.2")
	var recs []env.LoginRecord
	for day := e.BootTime.Truncate(24 * time.Hour); day.Before(now); day = day.AddDate(0, 0, 1) {
		n := day.Unix() / 86400
		weekend := day.Weekday() == time.Saturday || day.Weekday() == time.Sunday
		for i, who := range []struct {
			user         string
			every, start int64 // one day in every, from this hour
		}{{"mlops", 1, 14}, {"mchen", 3, 17}, {"root", 4, 19}} {
			h := n*2654435761 + int64(i)*40503
			h = (h ^ h>>15) & 0xffffff
			if weekend || h%who.every != 0 {
				continue
			}
			from := day.Add(time.Duration(who.start)*time.Hour + time.Duration(h%6600)*time.Second)
			to := from.Add(4*time.Minute + time.Duration(h/7%5400)*time.Second)
			if from.Before(e.BootTime.Add(time.Hour)) || to.After(now) {
				continue
			}
			rec := env.LoginRecord{User: who.user, From: jump, Start: from, End: to}
			if len(recs) > 0 && recs[len(recs)-1].End.After(from) {
				rec.Line = "pts/1"
			}
			recs = append(recs, rec)
		}
	}
	slices.SortFunc(recs, func(a, b env.LoginRecord) int { return a.Start.Compare(b.Start) })
	return recs
}

// staticUnits are services started by others, which cannot be enabled.
var staticUnits = []string{
	"systemd-journald.service", "systemd-udevd.service", "systemd-logind.service", "dbus.service", "polkit.service",
}

// unitDetail returns what systemctl status shows of u's processes, whose
// lines are cut to width if it is positive.
func unitDetail(u *debianriscv.Unit, rows []unixcmd.Proc, width int) string {
	var procs []*unixcmd.Proc
	var cpu time.Duration
	rss, tasks := 0, 0
	for i := range rows {
		r := &rows[i]
		// A container's shim outlives containerd, but stays in its group.
		if r.PID != u.MainPID && r.PPID != u.MainPID && (u.Name != "containerd.service" || r.PID != shimPID) {
			continue
		}
		procs = append(procs, r)
		cpu += r.CPU
		rss += r.RSSKB
		tasks++
		if strings.Contains(r.Stat, "l") {
			tasks += 3 + r.RSSKB/30_000
		}
	}
	if len(procs) == 0 {
		return ""
	}
	slices.SortFunc(procs, func(a, b *unixcmd.Proc) int { return a.PID - b.PID })
	var b strings.Builder
	switch u.Name {
	case "docker.service":
		b.WriteString("TriggeredBy: ● docker.socket\n       Docs: https://docs.docker.com\n")
	case "containerd.service":
		b.WriteString("       Docs: https://containerd.io\n")
	case "ssh.service":
		b.WriteString("TriggeredBy: ● ssh.socket\n       Docs: man:sshd(8)\n             man:sshd_config(5)\n")
	case "cron.service":
		b.WriteString("       Docs: man:cron(8)\n")
	default:
	}
	main := procs[0]
	for _, r := range procs {
		if r.PID == u.MainPID {
			main = r
		}
	}
	mem := func(kb int) string {
		if kb >= 1<<20 {
			return fmt.Sprintf("%.1fG", float64(kb)/(1<<20))
		}
		return fmt.Sprintf("%.1fM", float64(kb)/(1<<10))
	}
	used := ""
	if h := int(cpu.Hours()); h > 0 {
		used = fmt.Sprintf("%dh ", h)
	}
	if cpu >= time.Minute {
		used += fmt.Sprintf("%dmin ", int(cpu.Minutes())%60)
	}
	used += strconv.FormatFloat((cpu%time.Minute).Round(time.Millisecond).Seconds(), 'f', -1, 64) + "s"
	fmt.Fprintf(&b, "   Main PID: %d (%s)\n      Tasks: %d (limit: 76996)\n     Memory: %s (peak: %s)\n"+
		"        CPU: %s\n     CGroup: /system.slice/%s\n",
		u.MainPID, main.Cmd, tasks, mem(rss*4/5), mem(rss), used, u.Name)
	pidW := len(strconv.Itoa(procs[len(procs)-1].PID))
	for i, r := range procs {
		branch := "├─"
		if i == len(procs)-1 {
			branch = "└─"
		}
		args := strings.TrimSpace(r.Args)
		if strings.Contains(args, ": ") { // a title the process gave itself
			args = strconv.Quote(args)
		}
		line := fmt.Sprintf("             %s%*d %s", branch, pidW, r.PID, args)
		if text := []rune(line); width > 0 && len(text) > width {
			line = string(text[:width-1]) + "…"
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
