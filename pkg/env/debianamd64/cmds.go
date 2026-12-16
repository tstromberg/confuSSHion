package debianamd64

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Commands returns the map of native Debian forky/sid x86_64 (gandalf) commands,
// sharing standard Linux implementations across solaris11, unixcmd, debianriscv,
// and shell wherever behavior is identical across distros.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}
	host := e.host()
	mem := unixcmd.Memory{
		TotalKB:        memTotalKB,
		FreeKB:         40141028,
		SharedKB:       3289848,
		BuffersKB:      132772,
		CachedKB:       7900276,
		SReclaimableKB: 13163864,
		AvailableKB:    64230292,
		SwapTotalKB:    swapTotalKB,
		SwapFreeKB:     swapFreeKB,
	}

	// Shared portable POSIX/GNU commands.
	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 546})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk", "/usr/bin/mawk")
	}
	reg(debianriscv.CmdWhich, "/usr/bin/which")
	reg(shell.Bash, "/usr/bin/bash", "/usr/bin/rbash")
	reg(shell.AshSh, "/usr/bin/dash", "/usr/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar")
	reg(solaris11.CmdGNUChmod, "/usr/bin/chmod")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd")
	reg(solaris11.CmdGNUCat, "/usr/bin/cat")
	reg(solaris11.CmdGNUEgrep, "/usr/bin/egrep")
	reg(solaris11.CmdGNUFgrep, "/usr/bin/fgrep")

	// Shared Linux coreutils / procps-ng 4.0.7 / util-linux / pciutils / dmidecode.
	reg(unixcmd.Uname(host), "/usr/bin/uname")
	reg(unixcmd.Hostname(host), "/usr/bin/hostname")
	reg(unixcmd.Arch(host), "/usr/bin/arch")
	reg(unixcmd.Nproc(host, cpuThreads), "/usr/bin/nproc")
	reg(unixcmd.Uptime(host), "/usr/bin/uptime")
	reg(unixcmd.W(host), "/usr/bin/w")
	reg(unixcmd.Who(host), "/usr/bin/who")
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id")
	reg(unixcmd.Free(host, mem), "/usr/bin/free")
	reg(unixcmd.Vmstat(host, mem), "/usr/bin/vmstat")
	reg(unixcmd.Lscpu(lscpuLines), "/usr/bin/lscpu")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci")
	reg(unixcmd.Dmidecode(unixcmd.DMI{
		Version:       "3.7",
		SMBIOSVersion: "3.0.0",
		Manufacturer:  "System manufacturer",
		Product:       "System Product Name",
		Extra: []string{
			"Version: System Version",
			"Serial Number: System Serial Number",
			"UUID: 317348c0-79fe-11e7-82cc-107b4491394e",
			"Wake-up Type: Power Switch",
			"SKU Number: SKU",
			"Family: To be filled by O.E.M.",
		},
		BIOSVendor:       "American Megatrends Inc.",
		BIOSVersion:      "1901",
		BIOSDate:         "05/10/2019",
		BaseboardVendor:  "ASUSTeK COMPUTER INC.",
		BaseboardProduct: "ROG ZENITH EXTREME",
		BaseboardExtra: []string{
			"Version: Rev 1.xx",
			"Serial Number: 170706735801086",
			"Asset Tag: Default string",
			"Type: Motherboard",
		},
	}), "/usr/sbin/dmidecode")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg")

	// Shared Linux process table (ps, top, pgrep, pkill, killall, pidof).
	reg(unixcmd.PS(host, mem, e.procList), "/usr/bin/ps")
	reg(unixcmd.Top(host, mem, e.procList), "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view")
	reg(solaris11.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")

	// Shared systemd recon commands.
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:        e.Config.Hostname,
		OSPrettyName:    "Debian GNU/Linux forky/sid",
		Kernel:          kernelRelease,
		Arch:            "x86-64",
		Chassis:         "desktop",
		Vendor:          "ASUSTeK COMPUTER INC.",
		Model:           "ROG ZENITH EXTREME",
		HardwareSKU:     "SKU",
		HardwareVersion: "System Version",
		FirmwareVersion: "1901",
		FirmwareDate:    "Fri 2019-05-10",
		FirmwareAge:     "7y 6month 4w 1d",
	}), "/usr/bin/hostnamectl")
	reg(debianriscv.CmdTimedatectl, "/usr/bin/timedatectl")
	reg(debianriscv.CmdLoginctl, "/usr/bin/loginctl")
	reg(debianriscv.NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr")
	reg(debianriscv.CmdChroot, "/usr/sbin/chroot")
	reg(debianriscv.CmdInitStub, "/usr/sbin/init")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron")
	reg(e.cmdSystemctl, "/usr/bin/systemctl")

	// Shared privilege escalation, user management, and password handling.
	reg(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "doas") }, "/usr/bin/doas")
	reg(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }, "/usr/bin/sudo")
	reg(unixcmd.Su("su: Authentication failure"), "/usr/bin/su")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, false), "/usr/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$y$j9T$", ShadowGroup: "shadow", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd")

	// Shared transfer, networking & outbound commands.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 1276},
		{Command: "dockerd", User: "root", Proto: "TCP", Addr: "*:2375", Port: 2375, PID: dockerdPID},
		{Command: "zrepl", User: "root", Proto: "TCP", Addr: "127.0.0.1:9811", Port: 9811, PID: 8350},
		{Command: "alloy", User: "root", Proto: "TCP", Addr: "127.0.0.1:12346", Port: 12346, PID: 18494},
		{Command: "smartctl_export", User: "root", Proto: "TCP", Addr: "*:9633", Port: 9633, PID: 17967},
		{Command: "redis-server", User: "root", Proto: "TCP", Addr: "*:6379", Port: redis.Port, PID: redisPID},
	}
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/usr/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/usr/sbin/traceroute", "/usr/bin/traceroute6", "/usr/sbin/traceroute6")
	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.25.0", CurlUA: "curl/8.23.0",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.docker.Command(), "/usr/bin/docker")
	reg(e.cmdSSH, "/usr/bin/ssh")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/telnet", "/usr/bin/nc")

	// Storage, ZFS, USB, network, firewall, kernel modules, sysctl, and Debian APT/dpkg.
	reg(cmdLsblk, "/usr/bin/lsblk")
	reg(cmdDf, "/usr/bin/df")
	reg(cmdMount, "/usr/bin/mount")
	reg(cmdFindmnt, "/usr/bin/findmnt")
	reg(cmdBlkid, "/usr/sbin/blkid")
	reg(cmdFdisk, "/usr/sbin/fdisk")
	reg(cmdSwapon, "/usr/sbin/swapon")
	reg(cmdZpool, "/usr/bin/zpool", "/usr/sbin/zpool")
	reg(cmdZfs, "/usr/bin/zfs", "/usr/sbin/zfs")
	reg(cmdLsusb, "/usr/bin/lsusb")
	reg(e.cmdIP, "/usr/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss")
	reg(cmdNft, "/usr/sbin/nft")
	reg(debianriscv.CmdSysctl, "/usr/sbin/sysctl")
	reg(debianriscv.CmdLsmod, "/usr/sbin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/sbin/modprobe")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdDpkg, "/usr/bin/dpkg")
	reg(e.cmdDpkgQuery, "/usr/bin/dpkg-query")
	reg(e.cmdApt, "/usr/bin/apt", "/usr/bin/apt-get")
	reg(e.cmdAptCache, "/usr/bin/apt-cache")
	reg(debianriscv.NewPython3Cmd("3.14.10"), "/usr/bin/python3")
	reg(debianriscv.NewPerlCmd("5.40.2"), "/usr/bin/perl")
	reg(cmdToolchain, "/usr/bin/gcc", "/usr/bin/clang", "/usr/bin/go", "/usr/bin/git")

	return cmds
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:      e.BootTime,
		Zone:      time.UTC,
		Hostname:  e.Config.Hostname,
		Domain:    e.Config.Domain,
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.9.8.5"),
		Procps:    "4.0.7",
		Coreutils: "9.12",
		Addrs:     []string{e.Config.IPv4},
		Load:      [3]float64{12.33, 13.36, 14.32},
		Style:     unixcmd.Linux,
		Kernel: unixcmd.Kernel{
			Name:    "Linux",
			Release: kernelRelease,
			Version: kernelVersion,
			Machine: "x86_64",
			OS:      "GNU/Linux",
		},
	}
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), 0)
	boot := e.BootTime
	procs := []unixcmd.Proc{
		{PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd", Args: "/sbin/init", VSZKB: 28840, RSSKB: 13716, CPU: up / 4500, Start: boot},
		{PID: 2, PPID: 0, User: "root", TTY: "?", Stat: "S", Cmd: "kthreadd", Args: "[kthreadd]", VSZKB: 0, RSSKB: 0, CPU: up / 50000, Start: boot},
		{PID: 598, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd-journal", Args: "/usr/lib/systemd/systemd-journald", VSZKB: 414452, RSSKB: 300304, CPU: up / 3200, Start: boot},
		{PID: 618, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd-udevd", Args: "/usr/lib/systemd/systemd-udevd", VSZKB: 39224, RSSKB: 8356, CPU: up / 9000, Start: boot},
		{PID: 620, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd-userdbd", Args: "/usr/lib/systemd/systemd-userdbd", VSZKB: 9848, RSSKB: 5576, CPU: up / 60000, Start: boot},
		{PID: 742, PPID: 1, User: "systemd-timesync", TTY: "?", Stat: "Ssl", Cmd: "systemd-timesyn", Args: "/usr/lib/systemd/systemd-timesyncd", VSZKB: 91240, RSSKB: 6420, CPU: up / 25000, Start: boot},
		{PID: 1089, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "cron", Args: "/usr/sbin/cron -f", VSZKB: 6920, RSSKB: 4200, CPU: up / 30000, Start: boot},
		{PID: 1090, PPID: 1, User: "messagebus", TTY: "?", Stat: "Ss", Cmd: "dbus-daemon", Args: "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", VSZKB: 8956, RSSKB: 3856, CPU: up / 15000, Start: boot},
		{PID: 1095, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd-logind", Args: "/usr/lib/systemd/systemd-logind", VSZKB: 11768, RSSKB: 7156, CPU: up / 20000, Start: boot},
		{PID: 1104, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", Cmd: "zed", Args: "/usr/sbin/zed -F", VSZKB: 244092, RSSKB: 3540, CPU: up / 40000, Start: boot},
		{PID: 1122, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "smartd", Args: "/usr/sbin/smartd -n -q never", VSZKB: 14220, RSSKB: 4880, CPU: up / 22000, Start: boot},
		{PID: 1276, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", VSZKB: 18420, RSSKB: 9640, CPU: up / 12000, Start: boot},
		{PID: 1487, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "dhcpcd", Args: "dhcpcd: enp8s0 [ip4] [ip6]", VSZKB: 5120, RSSKB: 2640, CPU: up / 28000, Start: boot},
		{PID: 8350, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", Cmd: "zrepl", Args: "/usr/sbin/zrepl daemon", VSZKB: 1298420, RSSKB: 64820, CPU: up / 750, Start: boot.Add(8 * time.Second)},
		{PID: 17967, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", Cmd: "smartctl_export", Args: "/usr/local/bin/smartctl_exporter --web.listen-address=:9633", VSZKB: 1244800, RSSKB: 28410, CPU: up / 6000, Start: boot.Add(11 * time.Second)},
		{PID: 18494, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", Cmd: "alloy", Args: "/usr/bin/alloy run --server.http.listen-addr=127.0.0.1:12346 /etc/alloy/config.alloy", VSZKB: 2148200, RSSKB: 182440, CPU: up / 350, Start: boot.Add(14 * time.Second)},
	}
	if e.docker != nil {
		daemons := slices.Concat(e.docker.Daemons(), e.redis.Daemons())
		for i := range daemons {
			d := &daemons[i]
			procs = append(procs, unixcmd.Proc{
				PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: "Ssl",
				Cmd: d.Comm, Args: d.Args, VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPU: d.CPU, Start: d.Started,
			})
		}
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		procs = append(procs, unixcmd.Proc{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Stat: "Sl",
			Cmd: vp.Cmd, Args: vp.Args, VSZKB: 42180, RSSKB: 14210, Start: time.Now().UTC(),
		})
	}
	return append(procs, unixcmd.SessionProcs(p, 1276, "sshd-session", 12840, 5120, 7210, 3180)...)
}

func (e *Env) cmdSystemctl(ctx context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if arg == "--version" {
			p.Printf("systemd 262 (262.2-1)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +IPE +SMACK +SECCOMP -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 +KMOD +LIBCRYPTSETUP +LIBCRYPTSETUP_PLUGINS +LIBFDISK +PCRE2 +PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAMEWORK +BTF -XKBCOMMON -UTMP +LIBARCHIVE\n")
			return 0
		}
		if arg == "list-timers" {
			now := time.Now().In(env.LocalZone(p))
			p.Printf("NEXT                            LEFT LAST                              PASSED UNIT                         ACTIVATES\n")
			p.Printf("%s     8min %s       7h ago apt-daily.timer              apt-daily.service\n",
				now.Add(8*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-7*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("%s    17min %s    42min ago rsync-pull@sauron.timer      rsync-pull@sauron.service\n",
				now.Add(17*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-42*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("%s    30min %s    29min ago rsync-pull@galadriel.timer   rsync-pull@galadriel.service\n",
				now.Add(30*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-29*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("%s 3h 28min %s      20h ago systemd-tmpfiles-clean.timer systemd-tmpfiles-clean.service\n",
				now.Add(3*time.Hour+28*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-20*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("%s      14h %s       9h ago dpkg-db-backup.timer         dpkg-db-backup.service\n",
				now.Add(14*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-9*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("%s      14h %s       8h ago logrotate.timer              logrotate.service\n",
				now.Add(14*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-8*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("%s      21h %s 3h 27min ago apt-daily-upgrade.timer      apt-daily-upgrade.service\n",
				now.Add(21*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"),
				now.Add(-(3*time.Hour + 27*time.Minute)).Format("Mon 2006-01-02 15:04:05 MST"))
			p.Printf("\n7 timers listed.\nPass --all to see loaded but inactive timers, too.\n")
			return 0
		}
	}
	return debianriscv.RunSystemctl(ctx, p, e.Config.Hostname, e.Units)
}

func (e *Env) cmdSSH(ctx context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if arg == "-V" {
			p.Errorf("OpenSSH_10.6p2 Debian-1, OpenSSL 3.6.5 29 Sep 2026")
			return 0
		}
	}
	return unixcmd.Outbound(e.OnOutbound)(ctx, p)
}

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if arg == "-f" || arg == "--fs" {
			p.Printf(`NAME        FSTYPE     FSVER LABEL  UUID                                 FSAVAIL FSUSE%s MOUNTPOINTS
sda                                                                                     
├─sda1      zfs_member 5000  backup 5128613187096371049                                 
└─sda9                                                                                  
sdb                                                                                     
├─sdb1                                                                                  
└─sdb9                                                                                  
sdc                                                                                     
├─sdc1                                                                                  
└─sdc9                                                                                  
nvme0n1                                                                                 
├─nvme0n1p1 vfat       FAT32        7AF6-333D                             965.4M     1%s /boot/efi
├─nvme0n1p2 ext4       1.0          588e5ae2-3579-4a0b-911b-11440187dcf3   65.9G    24%s /
├─nvme0n1p3 ext4       1.0          612f73b4-1c25-464a-9f21-ee5747358768   13.9G    60%s /var
├─nvme0n1p4 swap       1            c8ae8eed-fb1d-41ca-a587-8af8914cf2fd                [SWAP]
└─nvme0n1p5 ext4       1.0          abcc86c0-5167-4c05-929c-caf772dc02e9    3.2T     4%s /srv
`, "%", "%", "%", "%", "%")
			return 0
		}
	}
	p.Printf(`NAME        MAJ:MIN RM   SIZE RO TYPE FSTYPE     MOUNTPOINTS
sda           8:0    0  25.5T  0 disk            
├─sda1        8:1    0  25.5T  0 part zfs_member 
└─sda9        8:9    0     8M  0 part            
sdb           8:16   0 931.5G  0 disk            
├─sdb1        8:17   0 931.5G  0 part            
└─sdb9        8:25   0     8M  0 part            
sdc           8:32   0   5.5T  0 disk            
├─sdc1        8:33   0   5.5T  0 part            
└─sdc9        8:41   0     8M  0 part            
nvme0n1     259:0    0   3.6T  0 disk            
├─nvme0n1p1 259:1    0   976M  0 part vfat       /boot/efi
├─nvme0n1p2 259:2    0  93.1G  0 part ext4       /
├─nvme0n1p3 259:3    0  37.3G  0 part ext4       /var
├─nvme0n1p4 259:4    0   977M  0 part swap       [SWAP]
└─nvme0n1p5 259:5    0   3.5T  0 part ext4       /srv
`)
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	human, showType, posix := false, false, false
	var targets []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			switch arg {
			case "--human-readable":
				human = true
			case "--print-type":
				showType = true
			case "--portability":
				posix = true
			default:
			}
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
				case 'T':
					showType = true
				case 'k':
					human = false
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	type row struct {
		fs, typ, hSize, hUsed, hAvail, kSize, kUsed, kAvail, pct, mount string
	}
	rows := []row{
		{"udev", "devtmpfs", "63G", "0", "63G", "65823572", "0", "65823572", "0%", "/dev"},
		{"tmpfs", "tmpfs", "13G", "1.3M", "13G", "13177372", "1324", "13176048", "1%", "/run"},
		{"/dev/nvme0n1p2", "ext4", "92G", "21G", "66G", "95535524", "21565276", "69071076", "24%", "/"},
		{"tmpfs", "tmpfs", "63G", "0", "63G", "65886856", "0", "65886856", "0%", "/dev/shm"},
		{"efivarfs", "efivarfs", "128K", "37K", "87K", "128", "37", "87", "30%", "/sys/firmware/efi/efivars"},
		{"tmpfs", "tmpfs", "63G", "3.2G", "60G", "65886860", "3289748", "62597112", "5%", "/tmp"},
		{"/dev/nvme0n1p3", "ext4", "37G", "21G", "14G", "38137396", "21582864", "14585024", "60%", "/var"},
		{"/dev/nvme0n1p5", "ext4", "3.5T", "116G", "3.2T", "3708010120", "121266632", "3398312180", "4%", "/srv"},
		{"/dev/nvme0n1p1", "vfat", "975M", "9.7M", "965M", "997456", "9864", "987592", "1%", "/boot/efi"},
		{"backup/rsync", "zfs", "15T", "1.0M", "15T", "15082428416", "1024", "15082427392", "1%", "/backup/rsync"},
		{"backup/rsync/sauron", "zfs", "15T", "2.0G", "15T", "15084463104", "2035712", "15082427392", "1%", "/backup/rsync/sauron"},
		{"backup/rsync/galadriel", "zfs", "15T", "585G", "15T", "15695040512", "612613120", "15082427392", "4%", "/backup/rsync/galadriel"},
		{"tmpfs", "tmpfs", "13G", "4.0K", "13G", "13177368", "4", "13177364", "1%", "/run/user/1000"},
	}

	var selected []row
	exitCode := 0
	if len(targets) > 0 {
		for _, tgt := range targets {
			absPath := p.Abs(tgt)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: No such file or directory", tgt)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range rows {
				mp := rows[idx].mount
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, rows[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = rows
	}

	sizeHdr, useHdr := "1K-blocks", "Use%"
	if posix {
		sizeHdr, useHdr = "1024-blocks", "Capacity"
	}
	if showType {
		if human {
			p.Printf("%-23s %-10s %6s %6s %6s %4s %s\n", "Filesystem", "Type", "Size", "Used", "Avail", useHdr, "Mounted on")
		} else {
			p.Printf("%-23s %-10s %11s %10s %11s %4s %s\n", "Filesystem", "Type", sizeHdr, "Used", "Available", useHdr, "Mounted on")
		}
	} else if human {
		p.Printf("%-23s %6s %6s %6s %4s %s\n", "Filesystem", "Size", "Used", "Avail", useHdr, "Mounted on")
	} else {
		p.Printf("%-23s %11s %10s %11s %4s %s\n", "Filesystem", sizeHdr, "Used", "Available", useHdr, "Mounted on")
	}
	for _, r := range selected {
		switch {
		case showType && human:
			p.Printf("%-23s %-10s %6s %6s %6s %4s %s\n", r.fs, r.typ, r.hSize, r.hUsed, r.hAvail, r.pct, r.mount)
		case showType:
			p.Printf("%-23s %-10s %11s %10s %11s %4s %s\n", r.fs, r.typ, r.kSize, r.kUsed, r.kAvail, r.pct, r.mount)
		case human:
			p.Printf("%-23s %6s %6s %6s %4s %s\n", r.fs, r.hSize, r.hUsed, r.hAvail, r.pct, r.mount)
		default:
			p.Printf("%-23s %11s %10s %11s %4s %s\n", r.fs, r.kSize, r.kUsed, r.kAvail, r.pct, r.mount)
		}
	}
	return exitCode
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf(`sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
udev on /dev type devtmpfs (rw,nosuid,relatime,size=65823572k,nr_inodes=16455893,mode=755,inode64)
devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=600,ptmxmode=000)
tmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=13177372k,mode=755,inode64)
/dev/nvme0n1p2 on / type ext4 (rw,relatime,errors=remount-ro)
tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,inode64)
cgroup2 on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot,memory_hugetlb_accounting)
efivarfs on /sys/firmware/efi/efivars type efivarfs (rw,nosuid,nodev,noexec,relatime)
tmpfs on /tmp type tmpfs (rw,nosuid,nodev,size=65886860k,nr_inodes=1048576,inode64)
/dev/nvme0n1p3 on /var type ext4 (rw,relatime)
/dev/nvme0n1p5 on /srv type ext4 (rw,relatime)
/dev/nvme0n1p1 on /boot/efi type vfat (rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=mixed,utf8,errors=remount-ro)
backup/rsync on /backup/rsync type zfs (rw,noatime,xattr,noacl,casesensitive)
backup/rsync/sauron on /backup/rsync/sauron type zfs (rw,noatime,xattr,noacl,casesensitive)
backup/rsync/galadriel on /backup/rsync/galadriel type zfs (rw,noatime,xattr,noacl,casesensitive)
tmpfs on /run/user/1000 type tmpfs (rw,nosuid,nodev,relatime,size=13177368k,nr_inodes=3294342,mode=700,uid=1000,gid=1000,inode64)
`)
	return 0
}

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	p.Printf(`TARGET                 SOURCE                 FSTYPE   OPTIONS
/                      /dev/nvme0n1p2         ext4     rw,relatime,errors=remount-ro
/dev                   udev                   devtmpfs rw,nosuid,relatime,size=65823572k,mode=755,inode64
/run                   tmpfs                  tmpfs    rw,nosuid,nodev,noexec,relatime,size=13177372k,mode=755,inode64
/tmp                   tmpfs                  tmpfs    rw,nosuid,nodev,size=65886860k,inode64
/var                   /dev/nvme0n1p3         ext4     rw,relatime
/srv                   /dev/nvme0n1p5         ext4     rw,relatime
/boot/efi              /dev/nvme0n1p1         vfat     rw,relatime,fmask=0077,dmask=0077
/backup/rsync          backup/rsync           zfs      rw,noatime,xattr,noacl,casesensitive
/backup/rsync/sauron   backup/rsync/sauron    zfs      rw,noatime,xattr,noacl,casesensitive
/backup/rsync/galadriel backup/rsync/galadriel zfs     rw,noatime,xattr,noacl,casesensitive
`)
	return 0
}

func cmdBlkid(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		return 2
	}
	p.Printf(`/dev/nvme0n1p5: UUID="abcc86c0-5167-4c05-929c-caf772dc02e9" BLOCK_SIZE="4096" TYPE="ext4" PARTUUID="0b4a1278-064d-41f2-8c71-2c67b34a5786"
/dev/nvme0n1p3: UUID="612f73b4-1c25-464a-9f21-ee5747358768" BLOCK_SIZE="4096" TYPE="ext4" PARTUUID="620b78d0-a80a-4841-8647-6345e13be9d8"
/dev/nvme0n1p1: UUID="7AF6-333D" BLOCK_SIZE="512" TYPE="vfat" PARTUUID="f325d91e-130d-42a3-a6ba-51e847a9dd78"
/dev/nvme0n1p4: UUID="c8ae8eed-fb1d-41ca-a587-8af8914cf2fd" TYPE="swap" PARTUUID="df2a0565-df94-4f5e-b45a-54ff332f3710"
/dev/nvme0n1p2: UUID="588e5ae2-3579-4a0b-911b-11440187dcf3" BLOCK_SIZE="4096" TYPE="ext4" PARTUUID="9c319121-bd81-4a89-91ac-8ae4ac42c69e"
/dev/sda1: LABEL="backup" UUID="5128613187096371049" UUID_SUB="1178146839321825241" BLOCK_SIZE="4096" TYPE="zfs_member" PARTLABEL="zfs-01e34a4e4ad13ea5" PARTUUID="822856f6-5199-374f-941a-0300b32af5b5"
`)
	return 0
}

func cmdFdisk(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("fdisk: cannot open /dev/nvme0n1: Permission denied")
		return 1
	}
	p.Printf(`Disk /dev/nvme0n1: 3.64 TiB, 4000787030016 bytes, 7814037168 sectors
Disk model: WD_BLACK SN850X 4000GB                  
Units: sectors of 1 * 512 = 512 bytes
Sector size (logical/physical): 512 bytes / 512 bytes
I/O size (minimum/optimal): 512 bytes / 512 bytes
Disklabel type: gpt
Disk identifier: 123779F6-CDBD-4CE4-A9A9-FDEA71AC6A10

Device             Start        End    Sectors  Size Type
/dev/nvme0n1p1      2048    2000895    1998848  976M EFI System
/dev/nvme0n1p2   2000896  197312511  195311616 93.1G Linux filesystem
/dev/nvme0n1p3 197312512  275437567   78125056 37.3G Linux filesystem
/dev/nvme0n1p4 275437568  277438463    2000896  977M Linux swap
/dev/nvme0n1p5 277438464 7814035455 7536596992  3.5T Linux filesystem
`)
	return 0
}

func cmdSwapon(_ context.Context, p *shell.Proc) int {
	p.Printf("NAME           TYPE      SIZE USED PRIO\n/dev/nvme0n1p4 partition 977M  54M   -1\n")
	return 0
}

func cmdZpool(_ context.Context, p *shell.Proc) int {
	sub := "status"
	if len(p.Args) > 1 {
		sub = p.Args[1]
	}
	switch sub {
	case "status":
		if slices.Contains(p.Args[1:], "-x") {
			p.Printf("all pools are healthy\n")
			return 0
		}
		p.Printf(`  pool: backup
 state: ONLINE
config:

	NAME                                 STATE     READ WRITE CKSUM
	backup                               ONLINE       0     0     0
	  ata-ST28000NM001C-4CA103_K1S0V7SA  ONLINE       0     0     0

errors: No known data errors
`)
	case "list":
		p.Printf("NAME     SIZE  ALLOC   FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT\n")
		p.Printf("backup  25.5T  11.3T  14.2T        -         -    40%%    44%%  1.00x    ONLINE  -\n")
	case "--version", "version":
		p.Printf("zfs-2.4.4-1\nzfs-kmod-2.4.4-1\n")
	default:
		if p.Sh.FS.User != "root" {
			p.Errorf("cannot %s: permission denied", sub)
			return 1
		}
	}
	return 0
}

func cmdZfs(_ context.Context, p *shell.Proc) int {
	sub := "list"
	if len(p.Args) > 1 {
		sub = p.Args[1]
	}
	switch sub {
	case "--version", "version":
		p.Printf("zfs-2.4.4-1\nzfs-kmod-2.4.4-1\n")
	case "list":
		p.Printf(`NAME                                    USED  AVAIL  REFER  MOUNTPOINT
backup                                 11.3T  14.0T    96K  none
backup/bilbo                            581G  14.0T    96K  none
backup/bilbo/zroot                      581G  14.0T    96K  none
backup/galadriel                        192K  14.0T    96K  none
backup/galadriel/tank                    96K  14.0T    96K  none
backup/minas-tirith                    9.64T  14.0T    96K  none
backup/minas-tirith/tank/pgdata        9.52T  14.0T  7.18T  none
backup/minas-tirith/tank/pgwal          127G  14.0T  1.25G  none
backup/nazgul                          6.64G  14.0T    96K  none
backup/rsync                           1.05T  14.0T   104K  /backup/rsync
backup/rsync/galadriel                 1.03T  14.0T   584G  /backup/rsync/galadriel
backup/rsync/sauron                    19.0G  14.0T  1.94G  /backup/rsync/sauron
`)
	default:
		if p.Sh.FS.User != "root" {
			p.Errorf("cannot %s: permission denied", sub)
			return 1
		}
	}
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	p.Printf(`Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 001 Device 003: ID 0b05:1867 ASUSTek Computer, Inc. AURA Custom Human interface
Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
Bus 003 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 004 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
Bus 005 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 006 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
Bus 007 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 008 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
`)
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	brief := false
	sub := "a"
	for _, arg := range p.Args[1:] {
		if arg == "-br" || arg == "-brief" {
			brief = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		sub = arg
		break
	}
	switch {
	case strings.HasPrefix(sub, "r"):
		p.Printf("default via %s dev enp8s0 onlink \n", e.Config.Gateway)
		p.Printf("10.9.8.0/24 dev enp8s0 proto kernel scope link src %s \n", e.Config.IPv4)
		p.Printf("172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 \n")
	case brief:
		p.Printf("lo               UNKNOWN        127.0.0.1/8 ::1/128 \n")
		p.Printf("enp3s0           DOWN           \n")
		p.Printf("enp8s0           UP             %s/24 %s \n", e.Config.IPv4, defaultIPv6)
		p.Printf("docker0          UP             172.17.0.1/16 \n")
	default:
		p.Printf(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host noprefixroute 
       valid_lft forever preferred_lft forever
2: enp3s0: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN group default qlen 1000
    link/ether %s brd ff:ff:ff:ff:ff:ff
    altname enx107b4491394e
3: enp8s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000
    link/ether %s brd ff:ff:ff:ff:ff:ff
    altname enx1a4b24a1e1a8
    inet %s/24 brd 10.9.8.255 scope global enp8s0
       valid_lft forever preferred_lft forever
    inet6 %s scope link 
       valid_lft forever preferred_lft forever
4: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default
    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff
    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
       valid_lft forever preferred_lft forever
`, enp3s0MAC, defaultMAC, e.Config.IPv4, defaultIPv6)
	}
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	showProc := false
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "p") {
			showProc = true
		}
	}
	isRoot := p.Sh.FS.User == "root"
	procCol := func(info string) string {
		if showProc && isRoot {
			return " " + info
		}
		return ""
	}
	p.Printf("Netid State  Recv-Q Send-Q           Local Address:Port  Peer Address:PortProcess\n")
	p.Printf("udp   UNCONN 0      0               %14s:68         0.0.0.0:*   %s\n", e.Config.IPv4, procCol(`users:(("dhcpcd",pid=1487,fd=4))`))
	p.Printf("tcp   LISTEN 0      128                    0.0.0.0:22         0.0.0.0:*   %s\n", procCol(`users:(("sshd",pid=1276,fd=6))`))
	dockerProc := fmt.Sprintf(`users:(("dockerd",pid=%d,fd=5))`, dockerdPID)
	p.Printf("tcp   LISTEN 0      4096                   0.0.0.0:2375       0.0.0.0:*   %s\n", procCol(dockerProc))
	p.Printf("tcp   LISTEN 0      4096                 127.0.0.1:12346      0.0.0.0:*   %s\n", procCol(`users:(("alloy",pid=18494,fd=4))`))
	p.Printf("tcp   LISTEN 0      4096                 127.0.0.1:9811       0.0.0.0:*   %s\n", procCol(`users:(("zrepl",pid=8350,fd=6))`))
	redisProc := `users:(("redis-server",pid=` + strconv.Itoa(redisPID) + `,fd=`
	p.Printf("tcp   LISTEN 0      511                    0.0.0.0:6379       0.0.0.0:*   %s\n", procCol(redisProc+"7))"))
	p.Printf("tcp   LISTEN 0      128                       [::]:22            [::]:*   %s\n", procCol(`users:(("sshd",pid=1276,fd=7))`))
	p.Printf("tcp   LISTEN 0      511                       [::]:6379          [::]:*   %s\n", procCol(redisProc+"6))"))
	p.Printf("tcp   LISTEN 0      4096                         *:9633             *:*   %s\n", procCol(`users:(("smartctl_export",pid=17967,fd=3))`))
	return 0
}

func cmdNft(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("netlink: Error: cache initialization failed: Operation not permitted")
		return 1
	}
	for _, arg := range p.Args[1:] {
		if arg == "-v" || arg == "--version" {
			p.Printf("nftables v1.1.7 (Debian)\n")
			return 0
		}
	}
	// Empty nftables ruleset matches gandalf.
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	boot := e.BootTime.In(env.LocalZone(p))
	prev := time.Now().In(env.LocalZone(p)).Add(-3 * time.Hour)
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.9.8.5")
	p.Printf("ops      pts/0        %-16s %s - %s  (00:21)\n", jump, prev.Format("Mon Jan _2 15:04"), prev.Add(21*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s - still running\n", kernelRelease[:16], boot.Format("Mon Jan _2 15:04"))
	p.Printf("\nwtmpdb begins %s\n", boot.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (*Env) cmdDpkg(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		switch arg {
		case "--print-architecture":
			p.Printf("amd64\n")
			return 0
		case "--version":
			p.Printf("Debian 'dpkg' package management program version 1.23.12 (amd64).\n")
			p.Printf("This is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n")
			return 0
		default:
		}
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n")
	p.Printf("| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
	p.Printf("|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n")
	p.Printf("||/ Name                           Version                        Architecture Description\n")
	p.Printf("+++-==============================-==============================-============-=========================================\n")
	for _, pkg := range installedPackages {
		st := "ii"
		if pkg.hold {
			st = "hi"
		}
		p.Printf("%s  %-30s %-30s %-12s %s\n", st, pkg.name, pkg.version, pkg.arch, pkg.desc)
	}
	return 0
}

func (*Env) cmdDpkgQuery(_ context.Context, p *shell.Proc) int {
	var patterns []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-f" || arg == "--showformat" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		patterns = append(patterns, arg)
	}
	matched := false
	for _, pkg := range installedPackages {
		if len(patterns) > 0 {
			ok := false
			for _, pat := range patterns {
				if m, _ := path.Match(pat, pkg.name); m {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		matched = true
		p.Printf("%s\t%s\t%s\n", pkg.name, pkg.version, pkg.arch)
	}
	if !matched && len(patterns) > 0 {
		p.Errorf("dpkg-query: no packages found matching %s", patterns[0])
		return 1
	}
	return 0
}

func (*Env) cmdApt(_ context.Context, p *shell.Proc) int {
	sub := ""
	simulate := false
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-v", "--version":
			p.Printf("apt 3.3.7 (amd64)\n")
			return 0
		case "-s", "--simulate", "--just-print", "--dry-run":
			simulate = true
			continue
		default:
		}
		if !strings.HasPrefix(arg, "-") && sub == "" {
			sub = arg
		}
	}
	switch sub {
	case "list":
		p.Printf("Listing...\n")
		for _, pkg := range installedPackages {
			p.Printf("%s/testing,now %s %s [installed]\n", pkg.name, pkg.version, pkg.arch)
		}
		return 0
	case "update":
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)")
			return 100
		}
		p.Printf("Hit:1 http://ftp.us.debian.org/debian forky InRelease\n")
		p.Printf("Hit:2 http://security.debian.org/debian-security forky-security InRelease\n")
		p.Printf("Hit:3 http://ftp.us.debian.org/debian forky-updates InRelease\n")
		p.Printf("All packages are up to date.\n")
		return 0
	case "upgrade", "dist-upgrade", "full-upgrade":
		if simulate {
			p.Printf("NOTE: This is only a simulation!\nReading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nCalculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
			return 0
		}
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)")
			return 100
		}
		p.Printf("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
		return 0
	case "install", "remove", "purge":
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)")
			return 100
		}
		p.Printf("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n")
		p.Errorf("E: Unable to locate package or temporary failure resolving 'ftp.us.debian.org'")
		return 100
	default:
		p.Printf("apt 3.3.7 (amd64)\nUsage: apt [options] command\n")
		return 0
	}
}

func (*Env) cmdAptCache(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if arg == "-v" || arg == "--version" {
			p.Printf("apt 3.3.7 (amd64)\n")
			return 0
		}
	}
	if len(p.Args) >= 3 && p.Args[1] == "policy" {
		for _, want := range p.Args[2:] {
			found := false
			for _, pkg := range installedPackages {
				if pkg.name != want {
					continue
				}
				found = true
				p.Printf("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n *** %s 500\n        500 http://ftp.us.debian.org/debian forky/main %s Packages\n        100 /var/lib/dpkg/status\n",
					pkg.name, pkg.version, pkg.version, pkg.version, pkg.arch)
				break
			}
			if !found {
				p.Errorf("N: Unable to locate package %s", want)
			}
		}
		return 0
	}
	p.Printf("apt 3.3.7 (amd64)\n")
	return 0
}

func cmdToolchain(_ context.Context, p *shell.Proc) int {
	switch path.Base(p.Args[0]) {
	case "gcc":
		p.Printf("gcc (Debian 16.2.0-5) 16.2.0\nCopyright (C) 2026 Free Software Foundation, Inc.\n")
	case "clang":
		p.Printf("Debian clang version 21.1.8 (13)\nTarget: x86_64-pc-linux-gnu\nThread model: posix\n")
	case "go":
		p.Printf("go version go1.27.4 linux/amd64\n")
	case "python3":
		if len(p.Args) > 1 && (p.Args[1] == "--version" || p.Args[1] == "-V") {
			p.Printf("Python 3.14.10\n")
			return 0
		}
		p.Printf("Python 3.14.10\n")
	case "git":
		p.Printf("git version 2.53.0\n")
	default:
	}
	return 0
}

type dpkgPkg struct {
	name, version, arch, desc string
	hold                      bool
}

var installedPackages = []dpkgPkg{
	{"7zip", "26.06+dfsg-1", "amd64", "7-Zip file archiver with a high compression ratio", false},
	{"adduser", "3.159", "all", "add and remove users and groups", false},
	{"alloy", "1.22.0-1", "amd64", "Grafana Alloy OpenTelemetry Collector distribution", true},
	{"amd64-microcode", "3.20261118.1", "amd64", "Platform firmware and microcode for AMD CPUs and SoCs", false},
	{"apparmor", "4.1.8-3+b1", "amd64", "user-space parser utility for AppArmor", false},
	{"apt", "3.3.7", "amd64", "commandline package manager", false},
	{"base-files", "14.2", "amd64", "Debian base system miscellaneous files", false},
	{"bash", "5.3-4+b1", "amd64", "GNU Bourne Again SHell", false},
	{"clang", "1:21.1.8-74", "amd64", "C, C++ and Objective-C compiler (LLVM based)", false},
	{"containerd.io", "1.7.28-1~debian.14~forky", "amd64", "An open and reliable container runtime", false},
	{"coreutils", "9.12-0.3", "amd64", "GNU core utilities", false},
	{"curl", "8.23.0-2", "amd64", "command line tool for transferring data with URL syntax", false},
	{"dmidecode", "3.7-1", "amd64", "SMBIOS/DMI table decoder", false},
	{"doas", "6.8.2-1+b1", "amd64", "minimal replacement for sudo (transitional package)", false},
	{"docker-buildx-plugin", "0.27.0-1~debian.14~forky", "amd64", "Docker Buildx cli plugin.", false},
	{"docker-ce", "5:28.5.1-1~debian.14~forky", "amd64", "Docker: the open-source application container engine", false},
	{"docker-ce-cli", "5:28.5.1-1~debian.14~forky", "amd64", "Docker CLI: the open-source application container engine", false},
	{"docker-compose-plugin", "2.39.2-1~debian.14~forky", "amd64", "Docker Compose (V2) plugin for the Docker CLI.", false},
	{"dpkg", "1.23.12", "amd64", "Debian package management system", false},
	{"gcc", "4:16.2.0-1", "amd64", "GNU C compiler", false},
	{"git", "1:2.53.0-1", "amd64", "fast, scalable, distributed revision control system", false},
	{"golang-go", "2:1.27~1", "amd64", "Go programming language compiler, linker, compiled stdlib", false},
	{"linux-image-7.2.12+deb14-amd64", "7.2.12-1", "amd64", "Linux 7.2 for 64-bit PCs", false},
	{"linux-image-7.3.5+deb14-amd64", "7.3.5-1", "amd64", "Linux 7.3 for 64-bit PCs", false},
	{"linux-image-amd64", "7.3.5-1", "amd64", "Linux for 64-bit PCs (meta-package)", false},
	{"nftables", "1.1.7-3", "amd64", "Program to control packet filtering rules by Netfilter project", false},
	{"opendoas", "6.8.2-1+b1", "amd64", "portable version of OpenBSD's doas command", false},
	{"openssh-server", "1:10.6p2-1", "amd64", "secure shell (SSH) server, for secure access from remote machines", false},
	{"procps", "2:4.0.7-1.1", "amd64", "/proc file system utilities", false},
	{"python3", "3.14.7-3", "amd64", "interactive high-level object-oriented language (default python3 version)", false},
	{"smartmontools", "7.5-1", "amd64", "control and monitor storage systems using S.M.A.R.T.", false},
	{"sudo", "1.9.17p2-1", "amd64", "Provide limited super user privileges to specific users", false},
	{"systemd", "262.2-1", "amd64", "system and service manager", false},
	{"wget", "1.25.0-2", "amd64", "retrieves files from the web", false},
	{"zfsutils-linux", "2.4.4-1", "amd64", "command-line tools to manage OpenZFS filesystems", false},
	{"zrepl", "0.6.1-1", "amd64", "one-stop, integrated solution for ZFS replication", false},
}

var lscpuLines = []string{
	"Architecture:                            x86_64",
	"  CPU op-mode(s):                        32-bit, 64-bit",
	"  Address sizes:                         43 bits physical, 48 bits virtual",
	"  Byte Order:                            Little Endian",
	"CPU(s):                                  32",
	"  On-line CPU(s) list:                   0-31",
	"Vendor ID:                               AuthenticAMD",
	"  Model name:                            AMD Ryzen Threadripper 1950X 16-Core Processor",
	"    CPU family:                          23",
	"    Model:                               1",
	"    Thread(s) per core:                  2",
	"    Core(s) per socket:                  16",
	"    Socket(s):                           1",
	"    Stepping:                            1",
	"    Frequency boost:                     disabled",
	"    CPU(s) scaling MHz:                  87%",
	"    CPU max MHz:                         4200.0000",
	"    CPU min MHz:                         2200.0000",
	"    BogoMIPS:                            7398.89",
	"    Flags:                               fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid amd_dcm aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb hw_pstate ssbd ibpb vmmcall fsgsbase bmi1 avx2 smep bmi2 rdseed adx smap clflushopt sha_ni xsaveopt xsavec xgetbv1 clzero xsaveerptr arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold avic v_vmsave_vmload vgif overflow_recov succor smca sev",
	"Virtualization features:",
	"  Virtualization:                        AMD-V",
	"Caches (sum of all):",
	"  L1d:                                   512 KiB (16 instances)",
	"  L1i:                                   1 MiB (16 instances)",
	"  L2:                                    8 MiB (16 instances)",
	"  L3:                                    32 MiB (4 instances)",
	"NUMA:",
	"  NUMA node(s):                          1",
	"  NUMA node0 CPU(s):                     0-31",
	"Vulnerabilities:",
	"  Gather data sampling:                  Not affected",
	"  Itlb multihit:                         Not affected",
	"  L1tf:                                  Not affected",
	"  Mds:                                   Not affected",
	"  Meltdown:                              Not affected",
	"  Retbleed:                              Mitigation; untrained return thunk; SMT vulnerable",
	"  Spec rstack overflow:                  Mitigation; Safe RET",
	"  Spec store bypass:                     Mitigation; Speculative Store Bypass disabled via prctl",
	"  Spectre v1:                            Mitigation; usercopy/swapgs barriers and __user pointer sanitization",
	"  Spectre v2:                            Mitigation; Retpolines; IBPB conditional; STIBP disabled; RSB filling; PBRSB-eIBRS Not affected; BHI Not affected",
	"  Vmscape:                               Mitigation; IBPB before exit to userspace",
}

var pciDevices = []unixcmd.PCIDevice{
	{Slot: "00:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Advanced Micro Devices, Inc. [AMD] Family 17h (Models 00h-0fh) Root Complex", ID: "1022:1450"},
	{Slot: "00:00.2", Class: "IOMMU", ClassID: "0806", Desc: "Advanced Micro Devices, Inc. [AMD] Family 17h (Models 00h-0fh) I/O Memory Management Unit", ID: "1022:1451"},
	{Slot: "00:14.0", Class: "SMBus", ClassID: "0c05", Desc: "Advanced Micro Devices, Inc. [AMD] FCH SMBus Controller (rev 59)", ID: "1022:790b", Driver: "piix4_smbus"},
	{Slot: "00:14.3", Class: "ISA bridge", ClassID: "0601", Desc: "Advanced Micro Devices, Inc. [AMD] FCH LPC Bridge (rev 51)", ID: "1022:790e"},
	{Slot: "01:00.0", Class: "USB controller", ClassID: "0c03", Desc: "Advanced Micro Devices, Inc. [AMD] X399 Series Chipset USB 3.1 xHCI Controller (rev 02)", ID: "1022:43ba", Driver: "xhci_hcd"},
	{Slot: "01:00.1", Class: "SATA controller", ClassID: "0106", Desc: "Advanced Micro Devices, Inc. [AMD] X399 Series Chipset SATA Controller (rev 02)", ID: "1022:43b6", Driver: "ahci"},
	{Slot: "03:00.0", Class: "Ethernet controller", ClassID: "0200", Desc: "Intel Corporation I211 Gigabit Network Connection (rev 03)", ID: "8086:1539", Driver: "igb"},
	{Slot: "06:00.0", Class: "USB controller", ClassID: "0c03", Desc: "ASMedia Technology Inc. ASM2142/ASM3142 USB 3.1 Host Controller", ID: "1b21:2142", Driver: "xhci_hcd"},
	{Slot: "07:00.0", Class: "Non-Volatile memory controller", ClassID: "0108", Desc: "Sandisk Corp WD Black SN850X NVMe SSD (rev 01)", ID: "15b7:5030", Driver: "nvme"},
	{Slot: "08:00.0", Class: "Ethernet controller", ClassID: "0200", Desc: "Intel Corporation Ethernet Controller 10-Gigabit X540-AT2 (rev 01)", ID: "8086:1528", Driver: "ixgbe"},
	{Slot: "09:00.2", Class: "Encryption controller", ClassID: "1080", Desc: "Advanced Micro Devices, Inc. [AMD] Family 17h (Models 00h-0fh) Platform Security Processor (PSP) 3.0 Device", ID: "1022:1456", Driver: "ccp"},
	{Slot: "0a:00.2", Class: "SATA controller", ClassID: "0106", Desc: "Advanced Micro Devices, Inc. [AMD] FCH SATA Controller [AHCI mode] (rev 51)", ID: "1022:7901", Driver: "ahci"},
	{Slot: "0a:00.3", Class: "Audio device", ClassID: "0403", Desc: "Advanced Micro Devices, Inc. [AMD] Family 17h (Models 00h-0fh) HD Audio Controller", ID: "1022:1457", Driver: "snd_hda_intel"},
	{Slot: "40:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Advanced Micro Devices, Inc. [AMD] Family 17h (Models 00h-0fh) Root Complex", ID: "1022:1450"},
	{Slot: "41:00.0", Class: "VGA compatible controller", ClassID: "0300", Desc: "NVIDIA Corporation GM204 [GeForce GTX 970] (rev a1)", ID: "10de:13c2", Driver: "nouveau"},
	{Slot: "41:00.1", Class: "Audio device", ClassID: "0403", Desc: "NVIDIA Corporation GM204 High Definition Audio Controller (rev a1)", ID: "10de:0fbb", Driver: "snd_hda_intel"},
	{Slot: "43:00.2", Class: "SATA controller", ClassID: "0106", Desc: "Advanced Micro Devices, Inc. [AMD] FCH SATA Controller [AHCI mode] (rev 51)", ID: "1022:7901", Driver: "ahci"},
}

var dmesgLines = []string{
	"[    0.000000] Linux version 7.2.12+deb14-amd64 (debian-kernel@lists.debian.org) (x86_64-linux-gnu-gcc-16 (Debian 16.2.0-3) 16.2.0, GNU ld (GNU Binutils for Debian) 2.47.50.20261021) #1 SMP PREEMPT_DYNAMIC Debian 7.2.12-1 (2026-10-22)",
	"[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-7.2.12+deb14-amd64 root=UUID=588e5ae2-3579-4a0b-911b-11440187dcf3 ro quiet",
	"[    0.000000] DMI: System manufacturer System Product Name/ROG ZENITH EXTREME, BIOS 1901 05/10/2019",
	"[    0.214102] smpboot: CPU0: AMD Ryzen Threadripper 1950X 16-Core Processor (family: 0x17, model: 0x1, stepping: 0x1)",
	"[    1.184210] nvme nvme0: pci function 0000:07:00.0",
	"[    1.198442] nvme nvme0: allocated 64 MiB host memory buffer.",
	"[    2.310884] ixgbe 0000:08:00.0: Intel(R) 10 Gigabit Network Connection",
	"[    2.842119] nouveau 0000:41:00.0: NVIDIA GM204 (124020a1)",
	"[    4.112004] ZFS: Loaded module v2.4.4-1, ZFS pool version 5000, ZFS filesystem version 5",
	"[    5.004918] EXT4-fs (nvme0n1p2): mounted filesystem 588e5ae2-3579-4a0b-911b-11440187dcf3 r/w with ordered data mode.",
	"[    6.918201] ixgbe 0000:08:00.0 enp8s0: NIC Link is Up 10 Gbps, Flow Control: RX/TX",
}
