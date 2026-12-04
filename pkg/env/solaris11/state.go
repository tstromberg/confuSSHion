package solaris11

import (
	"fmt"
	"time"
)

const (
	mib = 1024 * 1024
	gib = 1024 * mib
)

func defaultHardware() HardwareInfo {
	// Published SPARC T4-1 characteristics (sun4v, 1x 8-core / 64-strand
	// SPARC-T4 at 2848 MHz, 32 GiB RAM). Marked unverified until checked on
	// physical T-series hardware.
	return HardwareInfo{
		Model:        "Oracle Corporation SPARC T4-1",
		Platform:     "ORCL,SPARC-T4-1",
		Arch:         "sun4v",
		ISA:          "sparcv9",
		CPUModel:     "SPARC-T4",
		HostID:       "85a4c21e",
		ClockMHz:     2848,
		Sockets:      1,
		Cores:        8,
		Strands:      64,
		MemoryMB:     32768,
		PageSizeByte: 8192,
	}
}

func buildInterfaces(cfg Config) []Interface {
	return []Interface{
		{
			Name:    "lo0",
			Link:    "lo0",
			IPv4:    "127.0.0.1",
			Netmask: "255.0.0.0",
			IPv6:    "::1/128",
			Flags:   "1000849<UP,LOOPBACK,RUNNING,MULTICAST,IPv4>",
			MTU:     8232,
		},
		{
			Name:    "net0",
			Link:    "igb0",
			IPv4:    cfg.IPv4,
			Netmask: cfg.Netmask,
			IPv6:    cfg.IPv6,
			MAC:     defaultMAC,
			Flags:   "1000843<UP,BROADCAST,RUNNING,MULTICAST,IPv4>",
			MTU:     1500,
		},
	}
}

func buildZones() []Zone {
	return []Zone{
		{
			ID:     0,
			Name:   "global",
			Status: "running",
			Path:   "/",
			Brand:  "solaris",
			IPType: "shared",
		},
		{
			ID:     1,
			Name:   "app01",
			Status: "running",
			Path:   "/zones/app01",
			UUID:   "7b4e1a2c-93d4-4c6e-8f12-5a8d2c1b4e90",
			Brand:  "solaris",
			IPType: "excl",
		},
	}
}

func buildZPools(boot time.Time) []ZPool {
	scrub := boot.Add(14 * 24 * time.Hour)
	return []ZPool{
		{
			Name:      "rpool",
			State:     "ONLINE",
			Device:    "c0t5000CCA0163B2D14d0s0",
			SizeBytes: 278 * gib,
			UsedBytes: 42*gib + 400*mib,
			FreeBytes: 235*gib + 624*mib,
			CapPct:    15,
			Dedup:     1.00,
			ScrubTime: scrub,
			Scan:      "scrub repaired 0 in 0h18m with 0 errors on " + scrub.Format(time.ANSIC),
		},
	}
}

func buildDatasets() []Dataset {
	ds := func(name, mount, kind string, used, avail, refer uint64) Dataset {
		return Dataset{
			Name:       name,
			Mountpoint: mount,
			Type:       kind,
			UsedBytes:  used,
			AvailBytes: avail,
			ReferBytes: refer,
		}
	}
	return []Dataset{
		ds("rpool", "/rpool", "filesystem", 42*gib+400*mib, 231*gib, 73*1024),
		ds("rpool/ROOT", "legacy", "filesystem", 11*gib+800*mib, 231*gib, 31*1024),
		ds("rpool/ROOT/solaris", "/", "filesystem", 10*gib+200*mib, 231*gib, 9*gib+400*mib),
		ds("rpool/ROOT/solaris/var", "/var", "filesystem", 1*gib+600*mib, 231*gib, 1*gib+480*mib),
		ds("rpool/VARSHARE", "/var/share", "filesystem", 12*mib, 231*gib, 12*mib),
		ds("rpool/dump", "-", "volume", 4*gib, 231*gib, 4*gib),
		ds("rpool/export", "/export", "filesystem", 486*mib, 231*gib, 32*1024),
		ds("rpool/export/home", "/export/home", "filesystem", 485*mib, 231*gib, 32*1024),
		ds("rpool/export/home/jwalsh", "/export/home/jwalsh", "filesystem", 312*mib, 231*gib, 312*mib),
		ds("rpool/export/home/ops", "/export/home/ops", "filesystem", 173*mib, 231*gib, 173*mib),
		ds("rpool/swap", "-", "volume", 8*gib+256*mib, 239*gib, 8*gib),
		ds("rpool/zones", "/zones", "filesystem", 17*gib+900*mib, 231*gib, 34*1024),
		ds("rpool/zones/app01", "/zones/app01", "filesystem", 17*gib+899*mib, 231*gib, 17*gib+899*mib),
	}
}

func buildProcesses(boot time.Time, hostname string) []Process {
	proc := func(pid, ppid, uid int, user, tty, state, zone string, startSec int, cpu time.Duration, vsz, rss int, cmd, args string) Process {
		return Process{
			PID:     pid,
			PPID:    ppid,
			UID:     uid,
			User:    user,
			TTY:     tty,
			State:   state,
			Zone:    zone,
			Start:   boot.Add(time.Duration(startSec) * time.Second),
			CPUTime: cpu,
			VSZKB:   vsz,
			RSSKB:   rss,
			Cmd:     cmd,
			Args:    args,
		}
	}
	ttymonArgs := fmt.Sprintf("/usr/lib/saf/ttymon -g -d /dev/console -l console -m ldterm,ttcompat -h -p %s console login: ", hostname)
	return []Process{
		proc(0, 0, 0, "root", "?", "T", "global", 0, 14*time.Minute+22*time.Second, 0, 0, "sched", "sched"),
		proc(1, 0, 0, "root", "?", "S", "global", 1, 8*time.Second, 3240, 2112, "init", "/usr/sbin/init"),
		proc(2, 0, 0, "root", "?", "S", "global", 1, 0, 0, 0, "pageout", "pageout"),
		proc(3, 0, 0, "root", "?", "S", "global", 1, 6*time.Minute+41*time.Second, 0, 0, "fsflush", "fsflush"),
		proc(5, 0, 0, "root", "?", "S", "global", 1, 4*time.Minute+15*time.Second, 0, 0, "zpool-rpool", "zpool-rpool"),
		proc(11, 1, 0, "root", "?", "S", "global", 2, 29*time.Second, 18424, 14920, "svc.startd", "/lib/svc/bin/svc.startd"),
		proc(13, 1, 0, "root", "?", "S", "global", 2, 42*time.Second, 26840, 22160, "svc.configd", "/lib/svc/bin/svc.configd"),
		proc(64, 1, 15, "dladm", "?", "S", "global", 4, 3*time.Second, 6184, 3840, "dlmgmtd", "/sbin/dlmgmtd"),
		proc(82, 1, 16, "netadm", "?", "S", "global", 5, 2*time.Second, 5920, 3488, "ipmgmtd", "/lib/inet/ipmgmtd"),
		proc(114, 1, 0, "root", "?", "S", "global", 6, time.Second, 9120, 4864, "syseventd", "/usr/lib/sysevent/syseventd"),
		proc(142, 1, 0, "root", "?", "S", "global", 7, 4*time.Second, 7424, 4160, "devfsadm", "/usr/sbin/devfsadm"),
		proc(198, 1, 0, "root", "?", "S", "global", 9, 12*time.Second, 12480, 7840, "nscd", "/usr/sbin/nscd"),
		proc(245, 1, 0, "root", "?", "S", "global", 11, 19*time.Second, 10944, 6432, "picld", "/usr/lib/picl/picld"),
		proc(312, 1, 1, "daemon", "?", "S", "global", 14, 2*time.Second, 5648, 3200, "rpcbind", "/usr/sbin/rpcbind"),
		proc(408, 1, 0, "root", "?", "S", "global", 16, 6*time.Second, 6400, 3840, "cron", "/usr/sbin/cron"),
		proc(462, 1, 0, "root", "?", "S", "global", 18, 11*time.Second, 8192, 4608, "syslogd", "/usr/sbin/syslogd"),
		proc(519, 1, 0, "root", "?", "S", "global", 21, 5*time.Second, 9856, 5376, "sshd", "/usr/lib/ssh/sshd"),
		proc(544, 1, 0, "root", "?", "S", "global", 24, 21*time.Second, 34816, 19456, "fmd", "/usr/lib/fm/fmd/fmd"),
		proc(612, 1, 0, "root", "?", "S", "global", 27, 3*time.Second, 11264, 6144, "sendmail", "/usr/lib/sendmail -bd -q15m"),
		proc(615, 1, 25, "smmsp", "?", "S", "global", 27, time.Second, 9984, 4864, "sendmail", "/usr/lib/sendmail -Ac -q15m"),
		proc(689, 1, 0, "root", "console", "S", "global", 30, 0, 4352, 2560, "ttymon", ttymonArgs),
		proc(740, 1, 0, "root", "?", "S", "global", 35, time.Second, 10240, 5120, "zoneadmd", "zoneadmd -z app01"),
		proc(742, 0, 0, "root", "?", "S", "app01", 36, 18*time.Second, 0, 0, "zsched", "zsched"),
	}
}

func buildServices(boot time.Time) []Service {
	at := func(sec int) time.Time { return boot.Add(time.Duration(sec) * time.Second) }
	return []Service{
		{State: "online", Since: at(3), FMRI: "svc:/system/early-manifest-import:default"},
		{State: "online", Since: at(4), FMRI: "svc:/system/svc/restarter:default"},
		{State: "online", Since: at(5), FMRI: "svc:/network/loopback:default"},
		{State: "online", Since: at(6), FMRI: "svc:/network/datalink-management:default"},
		{State: "online", Since: at(7), FMRI: "svc:/network/ip-interface-management:default"},
		{State: "online", Since: at(8), FMRI: "svc:/network/physical:default"},
		{State: "online", Since: at(9), FMRI: "svc:/system/filesystem/root:default"},
		{State: "online", Since: at(10), FMRI: "svc:/system/filesystem/usr:default"},
		{State: "online", Since: at(11), FMRI: "svc:/system/filesystem/minimal:default"},
		{State: "online", Since: at(12), FMRI: "svc:/system/name-service/switch:default"},
		{State: "online", Since: at(13), FMRI: "svc:/system/name-service/cache:default"},
		{State: "online", Since: at(14), FMRI: "svc:/system/filesystem/local:default"},
		{State: "online", Since: at(16), FMRI: "svc:/system/cron:default"},
		{State: "online", Since: at(18), FMRI: "svc:/system/system-log:default"},
		{State: "online", Since: at(20), FMRI: "svc:/network/dns/client:default"},
		{State: "online", Since: at(21), FMRI: "svc:/network/ssh:default"},
		{State: "online", Since: at(22), FMRI: "svc:/network/ipfilter:default"},
		{State: "online", Since: at(24), FMRI: "svc:/system/fmd:default"},
		{State: "online", Since: at(26), FMRI: "svc:/network/smtp:sendmail"},
		{State: "online", Since: at(28), FMRI: "svc:/milestone/multi-user:default"},
		{State: "online", Since: at(30), FMRI: "svc:/milestone/multi-user-server:default"},
		{State: "online", Since: at(36), FMRI: "svc:/system/zones:default"},
	}
}
