package nixos

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Commands returns the map of native NixOS 26.05 (minas-tirith) commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 192)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}
	regSw := func(fn shell.Command, names ...string) {
		for _, n := range names {
			cmds["/run/current-system/sw/bin/"+n] = fn
			cmds[currentSystemDrv+"/sw/bin/"+n] = fn
		}
	}
	regWrap := func(fn shell.Command, names ...string) {
		regSw(fn, names...)
		for _, n := range names {
			cmds["/run/wrappers/bin/"+n] = fn
			cmds["/run/wrappers/wrappers.YIwUzLC98E/"+n] = fn
		}
	}

	host := e.host()
	mem := unixcmd.Memory{
		TotalKB:        memTotalKB,
		FreeKB:         40366480,
		SharedKB:       36400,
		BuffersKB:      260188,
		CachedKB:       628888,
		SReclaimableKB: 11975716,
		AvailableKB:    42601048,
		SwapTotalKB:    swapTotalKB,
		SwapFreeKB:     swapFreeKB,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{
		Release: 546,
		Magic:   "/nix/store/7ch8fr2fnwqaapa1k2c9pzm0d5n5i9w4-file-5.46/share/misc/magic",
		Loader:  "/nix/store/0bxwvycymkb9jxjgn5n4aq0w5gic42cn-glibc-2.42/lib/ld-linux-x86-64.so.2",
	})
	for name, fn := range portable {
		regSw(fn, name)
	}
	if fn := portable["awk"]; fn != nil {
		regSw(fn, "gawk")
	}
	if fn := portable["env"]; fn != nil {
		reg(fn, "/usr/bin/env", coreutilsDir+"/bin/env")
	}
	regSw(debianriscv.CmdWhich, "which")
	regSw(shell.Bash, "bash", "sh")
	reg(shell.Bash, "/bin/sh", bashStoreDir+"/bin/bash", bashStoreDir+"/bin/sh")
	regSw(debianriscv.CmdLs, "ls")
	regSw(debianriscv.CmdStat, "stat")
	regSw(debianriscv.CmdGNUTar, "tar")
	regSw(solaris11.CmdGNUChmod, "chmod")
	regSw(solaris11.CmdGNUDD, "dd")
	regSw(solaris11.CmdGNUCat, "cat")
	regSw(solaris11.CmdGNUEgrep, "egrep")
	regSw(solaris11.CmdGNUFgrep, "fgrep")

	// Coreutils / procps-ng 4.0.6 / util-linux / pciutils / dmidecode.
	regSw(unixcmd.Uname(host), "uname")
	regSw(unixcmd.Hostname(host), "hostname")
	regSw(unixcmd.Arch(host), "arch")
	regSw(unixcmd.Nproc(host, cpuThreads), "nproc")
	regSw(unixcmd.Uptime(host), "uptime")
	regSw(unixcmd.W(host), "w")
	regSw(unixcmd.Who(host), "who")
	regSw(unixcmd.ID(e.LookupPersonaUser, ""), "id")
	regSw(unixcmd.Free(host, mem), "free")
	regSw(unixcmd.Vmstat(host, mem), "vmstat")
	regSw(unixcmd.Lscpu(lscpuLines), "lscpu")
	regSw(unixcmd.Lspci(pciDevices), "lspci")
	regSw(unixcmd.Dmidecode(unixcmd.DMI{
		Version:       "3.7",
		SMBIOSVersion: "3.7.0",
		Manufacturer:  "ASUS",
		Product:       "System Product Name",
		Extra: []string{
			"Version: System Version",
			"Serial Number: System Serial Number",
			"UUID: 3e27d4cb-e35a-4b7c-a379-ce05aa28bacb",
			"Wake-up Type: Power Switch",
			"SKU Number: SKU",
			"Family: To be filled by O.E.M.",
		},
		BIOSVendor:       "American Megatrends Inc.",
		BIOSVersion:      "2402",
		BIOSDate:         "07/13/2026",
		BaseboardVendor:  "ASUSTeK COMPUTER INC.",
		BaseboardProduct: "ProArt X870E-CREATOR WIFI",
		BaseboardExtra: []string{
			"Version: Rev 1.xx",
			"Asset Tag: Default string",
			"Type: Motherboard",
		},
	}), "dmidecode")
	regSw(unixcmd.Dmesg(dmesgLines), "dmesg")

	// Process monitors.
	regSw(unixcmd.PS(host, mem, e.procList), "ps")
	regSw(unixcmd.Top(host, mem, e.procList), "top")
	regSw(unixcmd.Vi(unixcmd.ViVim), "vi", "vim", "view")
	regSw(solaris11.NewPgrepCommand(e.procList), "pgrep", "pkill", "killall", "pidof")
	regSw(solaris11.CmdLastlog, "lastlog")

	// Systemd 260.5 tools.
	regSw(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:        e.Config.Hostname,
		OSPrettyName:    "NixOS 26.05 (Yarara)",
		Kernel:          kernelRelease,
		Arch:            "x86-64",
		Chassis:         "desktop",
		Vendor:          "ASUS",
		Model:           "ProArt X870E-CREATOR WIFI",
		HardwareSKU:     "SKU",
		HardwareVersion: "System Version",
		FirmwareVersion: "2402",
		FirmwareDate:    "Mon 2026-07-13",
		FirmwareAge:     "4month 3w 4d",
	}), "hostnamectl")
	regSw(debianriscv.CmdTimedatectl, "timedatectl")
	regSw(debianriscv.CmdLoginctl, "loginctl")
	regSw(debianriscv.NewJournalctlCmd("/var/log/zrepl.log"), "journalctl")
	regSw(debianriscv.CmdSystemdDetectVirt, "systemd-detect-virt")
	regSw(debianriscv.CmdChattr, "chattr")
	regSw(debianriscv.CmdLsattr, "lsattr")
	regSw(debianriscv.CmdChroot, "chroot")
	regSw(debianriscv.CmdInitStub, "init")
	regSw(debianriscv.NewPerlCmd("5.42.3"), "perl")
	regSw(e.cmdSystemctl, "systemctl")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/run/current-system/sw/bin/sshd", currentSystemDrv+"/sw/bin/sshd", opensshStoreDir+"/bin/sshd")

	// Privilege escalation & user management.
	regWrap(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "doas") }, "doas")
	regWrap(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }, "sudo")
	regWrap(unixcmd.Su("su: Authentication failure"), "su")
	regSw(unixcmd.RootPower("%s: Operation not permitted", ""), "shutdown", "reboot", "halt", "poweroff")
	regWrap(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, false), "passwd")
	regSw(debianriscv.CmdChpasswd, "chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/run/current-system/sw/bin/bash",
		HashPrefix: "$y$j9T$", MinUID: 1000,
	}
	regSw(shell.NewUseraddCmd(uadm), "useradd")
	regSw(shell.NewUsermodCmd(uadm), "usermod")
	regSw(shell.NewUserdelCmd(uadm), "userdel")
	regSw(shell.NewGroupaddCmd(uadm), "groupadd", "groupdel")
	regSw(shell.NewGpasswdCmd(uadm), "gpasswd")

	// Transfer, networking, storage, ZFS, PostgreSQL, and NixOS commands.
	e.registerNetAndStorageCommands(reg, regSw, regWrap)

	return cmds
}

func (e *Env) registerNetAndStorageCommands(
	reg func(shell.Command, ...string),
	regSw func(shell.Command, ...string),
	regWrap func(shell.Command, ...string),
) {
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 2566},
		{Command: "dockerd", User: "root", Proto: "TCP", Addr: "*:2375", Port: 2375, PID: dockerdPID},
		{Command: "postgres", User: "postgres", Proto: "TCP", Addr: "*:5432", Port: 5432, PID: pgPID},
		{Command: "redis-server", User: "redis", Proto: "TCP", Addr: "*:6379", Port: 6379, PID: redisPID},
		{Command: "zrepl", User: "root", Proto: "TCP", Addr: "*:8888", Port: 8888, PID: 518582},
		{Command: "zrepl", User: "root", Proto: "TCP", Addr: "127.0.0.1:9811", Port: 9811, PID: 518582},
		{Command: "smartctl_export", User: "smartctl-exporter", Proto: "TCP", Addr: "127.0.0.1:9633", Port: 9633, PID: 2565},
		{Command: "alloy", User: "alloy", Proto: "TCP", Addr: "127.0.0.1:12345", Port: 12345, PID: 2559},
	}
	regSw(solaris11.NewLsofCommand(listeners), "lsof")
	regSw(solaris11.NewFuserCommand(listeners), "fuser")
	regWrap(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "ping", "ping6")
	regSw(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"), "traceroute", "traceroute6")
	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.25.0", CurlUA: "curl/8.23.0",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
	}
	regSw(solaris11.NewWgetCommand(xferCfg), "wget")
	regSw(solaris11.NewCurlCommand(xferCfg), "curl")
	e.dockerCommands(reg)
	regSw(e.cmdSSH, "ssh")
	reg(e.cmdSSH, opensshStoreDir+"/bin/ssh")
	regSw(unixcmd.Outbound(e.OnOutbound), "scp", "sftp", "telnet", "nc")

	// Storage (shared debianriscv storage helpers), ZFS, PostgreSQL, hardware, networking.
	e.pgCommands(reg)
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.FQDN(), e.Config.IPv4), currentSystemDrv+"/sw/bin/psql")
	regSw(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunLsblk(p, nixosDisks()) }, "lsblk")
	regSw(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunDf(p, nixosMounts()) }, "df")
	regWrap(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunMount(p, nixosMounts()) }, "mount")
	regWrap(func(_ context.Context, p *shell.Proc) int {
		if p.Sh.FS.User != "root" {
			p.Errorf("umount: only root can use \"umount\"")
			return 1
		}
		p.Errorf("umount: target is busy.")
		return 32
	}, "umount")
	regSw(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunFindmnt(p, nixosMounts()) }, "findmnt")
	regSw(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunBlkid(p, nixosDisks()) }, "blkid")
	regSw(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunFdisk(p, nixosDisks()) }, "fdisk")
	regSw(func(_ context.Context, p *shell.Proc) int { return debianriscv.RunSwapon(p) }, "swapon")
	regSw(cmdZpool, "zpool")
	reg(cmdZpool, zfsStoreDir+"/bin/zpool")
	regSw(cmdZfs, "zfs")
	reg(cmdZfs, zfsStoreDir+"/bin/zfs")
	regSw(cmdZrepl, "zrepl")
	reg(cmdZrepl, zreplStoreDir+"/bin/zrepl")
	regSw(cmdSmartctl, "smartctl")
	regSw(cmdNvme, "nvme")
	regSw(cmdSensors, "sensors")
	regSw(cmdChronyc, "chronyc")
	regSw(e.cmdIP, "ip")
	regSw(e.cmdIfconfig, "ifconfig")
	regSw(e.cmdSS, "ss")
	regSw(e.cmdNetstat, "netstat")
	regSw(debianriscv.CmdNft, "nft")
	regSw(debianriscv.CmdIptables, "iptables", "ip6tables")
	regSw(debianriscv.CmdIptablesSave, "iptables-save", "ip6tables-save")
	regSw(debianriscv.CmdIptablesRestore, "iptables-restore", "ip6tables-restore")
	regSw(debianriscv.CmdSysctl, "sysctl")
	regSw(debianriscv.CmdLsmod, "lsmod")
	regSw(debianriscv.CmdModprobe, "modprobe")
	regSw(e.cmdLast, "last")

	// Nix & NixOS-specific commands.
	regSw(cmdNixosVersion, "nixos-version")
	regSw(cmdNix, "nix")
	regSw(e.cmdNixosRebuild, "nixos-rebuild")
	regSw(cmdNixEnv, "nix-env")
	regSw(cmdNixStore, "nix-store")
	regSw(cmdNixChannel, "nix-channel")
	regSw(cmdNixCollectGarbage, "nix-collect-garbage")
	regSw(cmdNixosHelp, "nixos-help")
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:      e.BootTime,
		Zone:      estZone,
		Hostname:  e.Config.Hostname,
		Domain:    e.Config.Domain,
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.9.8.5"),
		Procps:    "4.0.6",
		Coreutils: "9.11",
		Addrs:     []string{e.Config.IPv4},
		Load:      [3]float64{10.47, 11.45, 10.40},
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

func (e *Env) procList(proc *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), 0)
	list := []unixcmd.Proc{
		{
			PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss", VSZKB: 25700, RSSKB: 15672, CPU: up / 4000,
			Cmd: "systemd", Args: "/run/current-system/systemd/lib/systemd/systemd --switched-root --system --deserialize=41",
		},
		{PID: 2, PPID: 0, User: "root", TTY: "?", Stat: "S", VSZKB: 0, RSSKB: 0, CPU: 2 * time.Second, Cmd: "kthreadd", Args: "[kthreadd]"},
		{
			PID: 672, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 136664, RSSKB: 95640, CPU: 42 * time.Second,
			Cmd: "systemd-journal", Args: systemdStoreDir + "/lib/systemd/systemd-journald",
		},
		{
			PID: 704, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 44412, RSSKB: 14012, CPU: 4 * time.Second,
			Cmd: "systemd-udevd", Args: systemdStoreDir + "/lib/systemd/systemd-udevd",
		},
		{
			PID: 932, PPID: 1, User: "systemd-oom", TTY: "?", Stat: "Ss", VSZKB: 16580, RSSKB: 6728, CPU: 11 * time.Second,
			Cmd: "systemd-oomd", Args: systemdStoreDir + "/lib/systemd/systemd-oomd",
		},
		{
			PID: 2318, PPID: 1, User: "messagebus", TTY: "?", Stat: "Ss", VSZKB: 18816, RSSKB: 7056, CPU: 8 * time.Second,
			Cmd: "dbus-broker-lau", Args: "/nix/store/2pc66jgygz9gs9c8ymkz619qyrrqm1an-dbus-broker-37/bin/dbus-broker-launch --scope system",
		},
		{
			PID: 2328, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 10212, RSSKB: 5264, CPU: 2 * time.Second,
			Cmd: "smartd", Args: "/nix/store/8ha3amlpc0jxzhmhn7ccpdidfqgxby13-smartmontools-7.5/sbin/smartd --no-fork",
		},
		{
			PID: 2332, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", VSZKB: 110768, RSSKB: 7392, CPU: 3 * time.Second,
			Cmd: "zed", Args: zfsStoreDir + "/sbin/zed -F",
		},
		{
			PID: 2348, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 19852, RSSKB: 8332, CPU: 3 * time.Second,
			Cmd: "systemd-logind", Args: systemdStoreDir + "/lib/systemd/systemd-logind",
		},
		{
			PID: 2481, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", VSZKB: 339928, RSSKB: 22508, CPU: 18 * time.Second,
			Cmd: "NetworkManager", Args: "/nix/store/xladwfasc7f3vdivlbr0r7kk8cbgqpsq-networkmanager-1.56.0/sbin/NetworkManager --no-daemon",
		},
		{
			PID: 2559, PPID: 1, User: "alloy", TTY: "?", Stat: "Ssl", VSZKB: 7079296, RSSKB: 235708, CPU: 6 * time.Minute,
			Cmd: "alloy", Args: alloyStoreDir + "/bin/alloy run /etc/alloy/config.alloy",
		},
		{
			PID: 2563, PPID: 1, User: "chrony", TTY: "?", Stat: "SLs", VSZKB: 86544, RSSKB: 16760, CPU: 5 * time.Second,
			Cmd: "chronyd", Args: "/nix/store/l706f88lahl2q2bgdywz8vlwih2n32as-chrony-4.8/bin/chronyd -n -u chrony",
		},
		{
			PID: 2565, PPID: 1, User: "smartctl-exporter", TTY: "?", Stat: "Ssl", VSZKB: 2156440, RSSKB: 24684, CPU: 19 * time.Second,
			Cmd:  "smartctl_export",
			Args: "/nix/store/8hfzsirfg5fqgbnwdjwh1n7ddvsnigy7-smartctl_exporter-0.14.0/bin/smartctl_exporter --web.listen-address=127.0.0.1:9633",
		},
		{
			PID: 2566, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 10856, RSSKB: 7032, CPU: 9 * time.Second,
			Cmd: "sshd", Args: "sshd: " + opensshStoreDir + "/bin/sshd -D -f /etc/ssh/sshd_config [listener] 0 of 10-100 startups",
		},
		{
			PID: pgPID, PPID: 1, User: "postgres", TTY: "?", Stat: "Ss", VSZKB: 68844624, RSSKB: 15920, CPU: 4 * time.Minute,
			Cmd: ".postgres-wrapp", Args: postgresStoreDir + "/bin/postgres",
		},
		{
			PID: 2631, PPID: pgPID, User: "postgres", TTY: "?", Stat: "Ss", VSZKB: 68874720, RSSKB: 37532, CPU: 18 * time.Minute,
			Cmd: ".postgres-wrapp", Args: "postgres: checkpointer",
		},
		{
			PID: 2632, PPID: pgPID, User: "postgres", TTY: "?", Stat: "Ss", VSZKB: 68845580, RSSKB: 7448, CPU: 6 * time.Minute,
			Cmd: ".postgres-wrapp", Args: "postgres: background writer",
		},
		{
			PID: 2688, PPID: 1, User: "nscd", TTY: "?", Stat: "Ssl", VSZKB: 694336, RSSKB: 8428, CPU: 14 * time.Second,
			Cmd: "nsncd", Args: "/nix/store/1h45csjp6rfdaf6card6m36i696axmh5-nsncd-1.5.3/bin/nsncd",
		},
		{
			PID: 4009, PPID: pgPID, User: "postgres", TTY: "?", Stat: "Ss", VSZKB: 68844616, RSSKB: 6172, CPU: 9 * time.Minute,
			Cmd: ".postgres-wrapp", Args: "postgres: walwriter",
		},
		{
			PID: 4010, PPID: pgPID, User: "postgres", TTY: "?", Stat: "Ssl", VSZKB: 68846180, RSSKB: 8388, CPU: 3 * time.Minute,
			Cmd: ".postgres-wrapp", Args: "postgres: autovacuum launcher",
		},
		{
			PID: 517691, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", VSZKB: 636420, RSSKB: 29908, CPU: 25 * time.Second,
			Cmd: "nix-daemon", Args: "nix-daemon --daemon",
		},
		{
			PID: 518582, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", VSZKB: 2297336, RSSKB: 40076, CPU: 51 * time.Minute,
			Cmd: ".zrepl-wrapped", Args: zreplStoreDir + "/bin/zrepl --config /etc/zrepl/zrepl.yml daemon",
		},
	}
	if e.docker != nil {
		daemons := slices.Concat(e.docker.Daemons(), e.redis.Daemons())
		for i := range daemons {
			d := &daemons[i]
			list = append(list, unixcmd.Proc{
				PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: "Ssl",
				Cmd: d.Comm, Args: d.Args, VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPU: d.CPU, Start: d.Started,
			})
		}
	}
	user := proc.Sh.FS.User
	shPID := proc.Sh.PID
	list = append(list,
		unixcmd.Proc{
			PID: shPID - 1, PPID: 2566, User: user, TTY: "?", Stat: "Ss", VSZKB: 17420, RSSKB: 9180,
			Cmd: "sshd-session", Args: fmt.Sprintf("sshd-session: %s@pts/0", user),
		},
		unixcmd.Proc{
			PID: shPID, PPID: shPID - 1, User: user, TTY: "pts/0", Stat: "Ss", VSZKB: 10240, RSSKB: 5120,
			Cmd: "bash", Args: "-bash",
		},
	)
	if base := path.Base(proc.Path); base != "bash" && base != "sh" {
		list = append(list, unixcmd.Proc{
			PID: shPID + 1, PPID: shPID, User: user, TTY: "pts/0", Stat: "R+",
			VSZKB: 8420, RSSKB: 3200, Cmd: base, Args: strings.Join(proc.Args, " "),
		})
	}
	return list
}

func (e *Env) cmdSystemctl(ctx context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if a == "--version" {
			p.Printf("systemd 260 (260.5)\n")
			p.Printf("+PAM +AUDIT -SELINUX +APPARMOR +IMA +IPE +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL " +
				"+BLKID +CURL +ELFUTILS +FIDO2 +IDN2 +KMOD +LIBCRYPTSETUP +LIBCRYPTSETUP_PLUGINS +LIBFDISK " +
				"+PCRE2 +PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAMEWORK -BTF " +
				"-XKBCOMMON +UTMP +LIBARCHIVE\n")
			return 0
		}
		if a == "list-timers" {
			now := time.Now().In(estZone)
			ft := func(t time.Time) string { return t.Format("Mon 2006-01-02 15:04:05 MST") }
			p.Printf("NEXT                                  LEFT LAST                            PASSED UNIT                         ACTIVATES\n")
			p.Printf("%s            37s %s  14min ago zfs-recursive-snap.timer     zfs-recursive-snap.service\n",
				ft(now.Add(37*time.Second)), ft(now.Add(-14*time.Minute)))
			p.Printf("%s       4min 14s %s    45s ago host-mon-zfs.timer           host-mon-zfs.service\n",
				ft(now.Add(4*time.Minute+14*time.Second)), ft(now.Add(-45*time.Second)))
			p.Printf("%s       4min 14s %s    45s ago host-mon-zrepl.timer         host-mon-zrepl.service\n",
				ft(now.Add(4*time.Minute+14*time.Second)), ft(now.Add(-45*time.Second)))
			p.Printf("%s          51min %s   8min ago logrotate.timer              logrotate.service\n",
				ft(now.Add(51*time.Minute)), ft(now.Add(-8*time.Minute)))
			p.Printf("%s            10h %s    13h ago systemd-tmpfiles-clean.timer systemd-tmpfiles-clean.service\n",
				ft(now.Add(10*time.Hour)), ft(now.Add(-13*time.Hour)))
			p.Printf("%s         6 days %s     8h ago fstrim.timer                 fstrim.service\n",
				ft(now.AddDate(0, 0, 6)), ft(now.Add(-8*time.Hour)))
			p.Printf("%s         6 days %s     6h ago zpool-trim.timer             zpool-trim.service\n",
				ft(now.AddDate(0, 0, 6)), ft(now.Add(-6*time.Hour)))
			p.Printf("%s 3 weeks 3 days %s 6 days ago zfs-scrub.timer              zfs-scrub.service\n",
				ft(now.AddDate(0, 0, 24)), ft(now.AddDate(0, 0, -6)))
			p.Printf("\n8 timers listed.\n")
			return 0
		}
	}
	return debianriscv.RunSystemctl(ctx, p, e.Config.Hostname, e.Units)
}

func (e *Env) cmdSSH(ctx context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-V") {
		p.Errorf("OpenSSH_10.6p2, OpenSSL 3.6.5 29 Sep 2026")
		return 0
	}
	return unixcmd.Outbound(e.OnOutbound)(ctx, p)
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "ops"
	}
	boot := e.BootTime.In(estZone)
	login := p.Sh.Login.In(estZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.9.8.5")
	if slices.Contains(p.Args[1:], "-x") {
		p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, login.Format("Mon Jan _2 15:04"))
		p.Printf("runlevel (to lvl 5)   %-16s %s   still running\n", kernelRelease, boot.Format("Mon Jan _2 15:04"))
		p.Printf("reboot   system boot  %-16s %s   still running\n", kernelRelease, boot.Format("Mon Jan _2 15:04"))
		return 0
	}
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, login.Format("Mon Jan _2 15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\n", kernelRelease, boot.Format("Mon Jan _2 15:04"))
	p.Printf("wtmp begins %s\n", boot.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}
