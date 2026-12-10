package nixos

import (
	"context"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func cmdNixosVersion(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		switch a {
		case "--json":
			p.Printf("{\"nixosVersion\":\"%s\",\"nixpkgsRevision\":\"%s\"}\n", nixosVersion, nixpkgsRevision)
			return 0
		case "--hash", "--revision":
			p.Printf("%s\n", nixpkgsRevision)
			return 0
		case "--configuration-revision":
			p.Printf("\n")
			return 0
		case "--help", "-h":
			p.Printf("Usage: nixos-version [--hash | --revision | --configuration-revision | --json]\n")
			return 0
		default:
		}
	}
	p.Printf("%s (%s)\n", nixosVersion, nixosCodename)
	return 0
}

func cmdNix(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 || p.Args[1] == "--help" || p.Args[1] == "-h" {
		p.Printf("Usage: nix <COMMAND> [FLAGS...]\n\nCommon commands:\n  build       build a derivation or fetch a store path\n" +
			"  eval        evaluate a Nix expression\n  flake       manage Nix flakes\n  path-info   query information about store paths\n" +
			"  profile     manage Nix profiles\n  search      search for packages\n" +
			"  shell       run a shell in which the specified packages are available\n" +
			"  store       manipulate a Nix store\n")
		return 0
	}
	switch p.Args[1] {
	case "--version", "-V":
		p.Printf("nix (Nix) %s\n", nixVersion)
		return 0
	case "show-config", "config":
		if raw, err := p.Sh.FS.ReadFile("/etc/nix/nix.conf"); err == nil {
			p.Printf("%s", string(raw))
		}
		return 0
	case "path-info":
		target := currentSystemDrv
		if len(p.Args) > 2 && !strings.HasPrefix(p.Args[2], "-") {
			target = p.Args[2]
		}
		p.Printf("%s\n", target)
		return 0
	case "store":
		if len(p.Args) > 2 && p.Args[2] == "ping" {
			p.Printf("Store URL: daemon\nVersion: %s\nTrusted: 1\n", nixVersion)
			return 0
		}
		p.Printf("%s\n", currentSystemDrv)
		return 0
	default:
		p.Errorf("error: experimental Nix feature 'nix-command' is disabled; add '--extra-experimental-features nix-command' to enable it")
		return 1
	}
}

func (e *Env) cmdNixosRebuild(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Printf("Usage: nixos-rebuild [options] {switch|boot|test|build|dry-build|dry-activate|edit|list-generations}\n")
		return 1
	}
	switch p.Args[1] {
	case "list-generations":
		p.Printf("Generation  Build-date           NixOS version             Kernel   Configuration Revision  Specialisation  Current\n")
		p.Printf("32          2026-11-27 12:48:19  %s  %s  Unknown                 []              True\n", nixosVersion, kernelRelease)
		p.Printf("31          2026-11-19 16:23:53  %s  %s  Unknown                 []              False\n", nixosVersion, kernelRelease)
		p.Printf("30          2026-11-11 17:11:27  26.05.13627.c56a87d8e41c  6.18.60  Unknown                 []              False\n")
		p.Printf("29          2026-11-09 10:30:26  26.05.13627.c56a87d8e41c  6.18.60  Unknown                 []              False\n")
		p.Printf("28          2026-09-17 09:17:46  26.05.8639.c5c4a43b0e80   6.18.48  Unknown                 []              False\n")
		return 0
	case "switch", "boot", "test":
		if p.Sh.FS.User != "root" {
			p.Errorf("nixos-rebuild: must be run as root")
			return 1
		}
		p.Printf("building Nix...\nbuilding the system configuration...\nactivating the configuration...\n")
		p.Printf("reloading user units for %s...\nrestarting sysinit-reactivation.target\n", e.Config.Hostname)
		return 0
	case "build", "dry-build":
		p.Printf("building the system configuration...\n%s\n", currentSystemDrv)
		return 0
	default:
		p.Errorf("nixos-rebuild: unknown operation '%s'", p.Args[1])
		return 1
	}
}

func cmdNixEnv(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if a == "--version" {
			p.Printf("nix-env (Nix) %s\n", nixVersion)
			return 0
		}
		if a == "--list-generations" {
			p.Printf("  30   2026-11-11 17:11:27\n  31   2026-11-19 16:23:53\n  32   2026-11-27 12:48:19   (current)\n")
			return 0
		}
	}
	return 0
}

func cmdNixStore(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if a == "--version" {
			p.Printf("nix-store (Nix) %s\n", nixVersion)
			return 0
		}
		if a == "-q" || a == "--query" {
			p.Printf("%s\n", currentSystemDrv)
			return 0
		}
	}
	return 0
}

func cmdNixChannel(_ context.Context, _ *shell.Proc) int { return 0 }

func cmdNixCollectGarbage(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("error: opening lock file '/nix/var/nix/gc.lock': Permission denied")
		return 1
	}
	p.Printf("finding garbage collector roots...\nremoving stale link from '/nix/var/nix/gcroots/auto'...\ndeleting unused links...\n" +
		"0 store paths deleted, 0.00 MiB freed\n")
	return 0
}

func cmdNixosHelp(_ context.Context, p *shell.Proc) int {
	p.Printf("NixOS %s (%s) Manual: https://nixos.org/manual/nixos/stable/\n", nixosVersion, nixosCodename)
	return 0
}

func cmdZpool(_ context.Context, p *shell.Proc) int {
	sub := "status"
	if len(p.Args) > 1 {
		sub = p.Args[1]
	}
	switch sub {
	case "status":
		if slices.Contains(p.Args[2:], "-x") {
			p.Printf("all pools are healthy\n")
			return 0
		}
		p.Printf(`  pool: scratch
 state: ONLINE
  scan: scrub repaired 0B in 00:00:00 with 0 errors on Tue Dec  1 02:10:04 2026
config:

	NAME                                                 STATE     READ WRITE CKSUM
	scratch                                              ONLINE       0     0     0
	  nvme-WD_BLACK_SN850X_HS_4000GB_25377E800565-part3  ONLINE       0     0     0

errors: No known data errors

  pool: tank
 state: ONLINE
  scan: scrub repaired 0B in 03:15:46 with 0 errors on Tue Dec  1 05:25:50 2026
config:

	NAME                                                 STATE     READ WRITE CKSUM
	tank                                                 ONLINE       0     0     0
	  mirror-0                                           ONLINE       0     0     0
	    nvme-KIOXIA_KCD8XRUG7T68_53U0A00VTM9J            ONLINE       0     0     0
	    nvme-KIOXIA_KCD8XRUG7T68_Y4C0A0GFTM9J            ONLINE       0     0     0
	  mirror-2                                           ONLINE       0     0     0
	    nvme-KIOXIA_KCD8XRUG7T68_14E0A04FTM9J            ONLINE       0     0     0
	    nvme-KIOXIA_KCD8XRUG7T68_53U0A00ETM9J            ONLINE       0     0     0
	logs
	  nvme-INTEL_SSDPED1D280GA_PHMB747200PK280CGN-part1  ONLINE       0     0     0
	cache
	  nvme-INTEL_SSDPED1D280GA_PHMB747200PK280CGN-part2  ONLINE       0     0     0

errors: No known data errors
`)
	case "list":
		p.Printf("NAME      SIZE  ALLOC   FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT\n")
		p.Printf("scratch  3.25T  31.4M  3.25T        -         -     0%%     0%%  1.00x    ONLINE  -\n")
		p.Printf("tank     14.0T  8.46T  5.50T        -         -    76%%    60%%  1.00x    ONLINE  -\n")
	case "iostat":
		p.Printf("              capacity     operations     bandwidth\n")
		p.Printf("pool        alloc   free   read  write   read  write\n")
		p.Printf("----------  -----  -----  -----  -----  -----  -----\n")
		p.Printf("scratch     31.4M  3.25T      0      0    412  2.84K\n")
		p.Printf("tank        8.46T  5.50T  1.42K  2.81K  48.2M  34.6M\n")
		p.Printf("----------  -----  -----  -----  -----  -----  -----\n")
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
		if slices.Contains(p.Args[2:], "snapshot") || slices.Contains(p.Args[2:], "all") {
			p.Printf(`NAME                                    USED  AVAIL  REFER  MOUNTPOINT
tank@pre-backfill                         0B      -    96K  -
tank@zrepl_20261207_150904_000            0B      -    96K  -
tank@zrepl_20261207_152409_000            0B      -    96K  -
tank/pgdata@pre-backfill                934G      -  6.71T  -
tank/pgdata@zrepl_20261207_150904_000  6.32G      -  7.52T  -
tank/pgdata@zrepl_20261207_152409_000  2.43G      -  7.52T  -
tank/pgwal@pre-backfill                 221M      -   221M  -
tank/pgwal@zrepl_20261207_150904_000    392K      -  1.62G  -
tank/pgwal@zrepl_20261207_152409_000    228K      -  2.06G  -
`)
			return 0
		}
		p.Printf(`NAME             USED  AVAIL  REFER  MOUNTPOINT
scratch         31.4M  3.15T  8.86M  /scratch
scratch/pgtemp   160K  3.15T   160K  /scratch/pgtemp
tank            8.46T  5.38T    96K  none
tank/pgdata     8.45T  5.38T  7.52T  /var/lib/postgresql/18
tank/pgwal      3.02G  5.38T  1.56G  /var/lib/postgresql/wal
`)
	case "get":
		p.Printf(`NAME            PROPERTY      VALUE       SOURCE
tank/pgdata     compression   lz4         local
tank/pgdata     recordsize    8K          local
tank/pgdata     atime         off         local
tank/pgdata     sync          standard    default
tank/pgdata     logbias       throughput  local
tank/pgwal      compression   lz4         local
tank/pgwal      recordsize    128K        local
tank/pgwal      atime         off         local
tank/pgwal      logbias       latency     local
scratch/pgtemp  compression   lz4         local
scratch/pgtemp  sync          disabled    local
`)
	default:
		if p.Sh.FS.User != "root" {
			p.Errorf("cannot %s: permission denied", sub)
			return 1
		}
	}
	return 0
}

func cmdZrepl(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && p.Args[1] == "version" {
		p.Printf("client: zrepl version=0.7.0 go=go1.26.10 GOOS=linux GOARCH=amd64 Compiler=gc\n")
		return 0
	}
	p.Printf("Job: push_gandalf\n  Type: push\n  Replication:\n    Attempt #1\n    Status: done\n" +
		"    tank/pgdata STEP (done) 7.52TiB\n    tank/pgwal STEP (done) 1.56GiB\n")
	return 0
}

func cmdSmartctl(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") || slices.Contains(p.Args[1:], "-V") {
		p.Printf("smartctl 7.5 2025-04-30 r5714 [x86_64-linux-6.18.63] (local build)\n")
		return 0
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("Smartctl open device: /dev/nvme0n1 failed: Permission denied")
		return 2
	}
	p.Printf("smartctl 7.5 2025-04-30 r5714 [x86_64-linux-6.18.63] (local build)\n" +
		"SMART overall-health self-assessment test result: PASSED\n" +
		"Temperature:                        36 Celsius\n" +
		"Percentage Used:                    3%%\n")
	return 0
}

func cmdNvme(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("You may not have permission to view NVMe devices.")
		return 1
	}
	p.Printf("Node                  Model                                    Namespace Usage                      Format\n")
	p.Printf("/dev/nvme0n1          INTEL SSDPED1D280GA                      1         280.07 GB / 280.07 GB      512   B +  0 B\n")
	p.Printf("/dev/nvme1n1          KIOXIA KCD8XRUG7T68                      1           7.68 TB /   7.68 TB      4 KiB +  0 B\n")
	p.Printf("/dev/nvme2n1          WD_BLACK SN850X HS 4000GB                1           4.00 TB /   4.00 TB      512   B +  0 B\n")
	p.Printf("/dev/nvme3n1          KIOXIA KCD8XRUG7T68                      1           7.68 TB /   7.68 TB      4 KiB +  0 B\n")
	p.Printf("/dev/nvme4n1          KIOXIA KCD8XRUG7T68                      1           7.68 TB /   7.68 TB      4 KiB +  0 B\n")
	p.Printf("/dev/nvme5n1          KIOXIA KCD8XRUG7T68                      1           7.68 TB /   7.68 TB      4 KiB +  0 B\n")
	return 0
}

func cmdChronyc(_ context.Context, p *shell.Proc) int {
	p.Printf("Reference ID    : A29FC801 (time.cloudflare.com)\nStratum         : 4\n" +
		"System time     : 0.000018241 seconds slow of NTP time\nLeap status     : Normal\n")
	return 0
}

func cmdSensors(_ context.Context, p *shell.Proc) int {
	p.Printf(`k10temp-pci-00c3
Adapter: PCI adapter
Tctl:         +65.1°C
Tccd1:        +57.8°C
Tccd2:        +51.5°C

asusec-isa-000a
Adapter: ISA adapter
CPU_Opt:      875 RPM
CPU:          +53.0°C
CPU Package:  +64.0°C
Motherboard:  +36.0°C
VRM:          +54.0°C

amdgpu-pci-7b00
Adapter: PCI adapter
vddgfx:        1.34 V
edge:         +48.0°C
sclk:         600 MHz

nouveau-pci-0a00
Adapter: PCI adapter
GPU core:    912.00 mV (min =  +0.80 V, max =  +1.19 V)
temp1:        +47.0°C  (high = +95.0°C, hyst =  +3.0°C)
pwm1:             29%%

enp13s0-pci-0d00
Adapter: PCI adapter
PHY Temperature:  +51.0°C
MAC Temperature:  +51.0°C

spd5118-i2c-1-50
Adapter: SMBus PIIX4 adapter port 0 at 0b00
temp1:        +43.2°C  (low  =  +0.0°C, high = +55.0°C)

spd5118-i2c-1-51
Adapter: SMBus PIIX4 adapter port 0 at 0b00
temp1:        +45.0°C  (low  =  +0.0°C, high = +55.0°C)

spd5118-i2c-1-52
Adapter: SMBus PIIX4 adapter port 0 at 0b00
temp1:        +44.0°C  (low  =  +0.0°C, high = +55.0°C)

spd5118-i2c-1-53
Adapter: SMBus PIIX4 adapter port 0 at 0b00
temp1:        +41.2°C  (low  =  +0.0°C, high = +55.0°C)

nvme-pci-0100
Adapter: PCI adapter
Composite:    +43.9°C

nvme-pci-0200
Adapter: PCI adapter
Composite:    +50.9°C  (low  =  -0.1°C, high = +76.8°C)

nvme-pci-0300
Adapter: PCI adapter
Composite:    +34.9°C  (low  =  -5.2°C, high = +89.8°C)

nvme-pci-0400
Adapter: PCI adapter
Composite:    +49.9°C  (low  =  -0.1°C, high = +76.8°C)

nvme-pci-0700
Adapter: PCI adapter
Composite:    +42.9°C  (low  =  -0.1°C, high = +76.8°C)

nvme-pci-0e00
Adapter: PCI adapter
Composite:    +54.9°C  (low  =  -0.1°C, high = +76.8°C)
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
		p.Printf("default via %s dev enp12s0 proto static metric 100 \n", e.Config.Gateway)
		p.Printf("10.9.8.0/24 dev enp12s0 proto kernel scope link src %s metric 100 \n", e.Config.IPv4)
	case brief:
		p.Printf("lo               UNKNOWN        127.0.0.1/8 ::1/128 \n")
		p.Printf("enp13s0          DOWN           \n")
		p.Printf("enp12s0          UP             %s/24 %s \n", e.Config.IPv4, defaultIPv6)
		p.Printf("wlp11s0          DOWN           \n")
	default:
		p.Printf(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host noprefixroute
       valid_lft forever preferred_lft forever
2: enp13s0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc mq state DOWN group default qlen 1000
    link/ether %s brd ff:ff:ff:ff:ff:ff
    altname enxb082e2acd6bf
3: enp12s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000
    link/ether %s brd ff:ff:ff:ff:ff:ff
    altname enxb082e2acd6be
    inet %s/24 brd 10.9.8.255 scope global noprefixroute enp12s0
       valid_lft forever preferred_lft forever
    inet6 %s scope link proto kernel_ll
       valid_lft forever preferred_lft forever
4: wlp11s0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default qlen 1000
    link/ether %s brd ff:ff:ff:ff:ff:ff
5: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default
    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff
    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
       valid_lft forever preferred_lft forever
`, enp13s0MAC, defaultMAC, e.Config.IPv4, defaultIPv6, wlp11s0MAC)
	}
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("enp12s0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        inet %s  netmask %s  broadcast 10.9.8.255\n"+
		"        ether %s  txqueuelen 1000  (Ethernet)\n\n"+
		"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"+
		"        inet 127.0.0.1  netmask 255.0.0.0\n", e.Config.IPv4, defaultNetmask, defaultMAC)
	return 0
}

func (*Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\n")
	p.Printf("LISTEN 0      4096       127.0.0.1:9811       0.0.0.0:*   \n")
	p.Printf("LISTEN 0      128        127.0.0.1:9633       0.0.0.0:*   \n")
	p.Printf("LISTEN 0      4096       127.0.0.1:12345      0.0.0.0:*   \n")
	p.Printf("LISTEN 0      200          0.0.0.0:5432       0.0.0.0:*   \n")
	p.Printf("LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*   \n")
	p.Printf("LISTEN 0      4096         0.0.0.0:2375       0.0.0.0:*   \n")
	p.Printf("LISTEN 0      128          0.0.0.0:22         0.0.0.0:*   \n")
	p.Printf("LISTEN 0      4096               *:8888             *:*   \n")
	p.Printf("LISTEN 0      200             [::]:5432          [::]:*   \n")
	p.Printf("LISTEN 0      511             [::]:6379          [::]:*   \n")
	p.Printf("LISTEN 0      128             [::]:22            [::]:*   \n")
	return 0
}

func (*Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (only servers)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      2566/sshd\n")
	p.Printf("tcp        0      0 0.0.0.0:2375            0.0.0.0:*               LISTEN      %d/dockerd\n", dockerdPID)
	p.Printf("tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      %d/postgres\n", pgPID)
	p.Printf("tcp        0      0 0.0.0.0:6379            0.0.0.0:*               LISTEN      %d/redis-server\n", redisPID)
	p.Printf("tcp        0      0 127.0.0.1:9633          0.0.0.0:*               LISTEN      2565/smartctl_export\n")
	p.Printf("tcp        0      0 127.0.0.1:9811          0.0.0.0:*               LISTEN      518582/zrepl\n")
	p.Printf("tcp        0      0 127.0.0.1:12345         0.0.0.0:*               LISTEN      2559/alloy\n")
	p.Printf("tcp6       0      0 :::8888                 :::*                    LISTEN      518582/zrepl\n")
	return 0
}

var lscpuLines = []string{
	"Architecture:                            x86_64",
	"CPU op-mode(s):                          32-bit, 64-bit",
	"Address sizes:                           48 bits physical, 48 bits virtual",
	"Byte Order:                              Little Endian",
	"CPU(s):                                  32",
	"On-line CPU(s) list:                     0-31",
	"Vendor ID:                               AuthenticAMD",
	"Model name:                              " + cpuModelName,
	"CPU family:                              26",
	"Model:                                   68",
	"Thread(s) per core:                      2",
	"Core(s) per socket:                      16",
	"Socket(s):                               1",
	"Stepping:                                0",
	"Microcode version:                       0xb404038",
	"Frequency boost:                         enabled",
	"CPU max MHz:                             5665.0801",
	"CPU min MHz:                             614.2860",
	"BogoMIPS:                                8583.31",
	"Virtualization:                          AMD-V",
	"L1d cache:                               768 KiB (16 instances)",
	"L1i cache:                               512 KiB (16 instances)",
	"L2 cache:                                16 MiB (16 instances)",
	"L3 cache:                                192 MiB (2 instances)",
	"NUMA node(s):                            1",
	"NUMA node0 CPU(s):                       0-31",
}

var pciDevices = []unixcmd.PCIDevice{
	{
		Slot: "00:00.0", Class: "Host bridge", ClassID: "0600",
		Desc: "Advanced Micro Devices, Inc. [AMD] Raphael/Granite Ridge Root Complex", ID: "1022:14d8",
	},
	{
		Slot: "01:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Intel Corporation Optane SSD 900P Series", ID: "8086:2700", Driver: "nvme",
	},
	{
		Slot: "02:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "KIOXIA Corporation NVMe SSD Controller CD8 (rev 01)", ID: "1e0f:001f", Driver: "nvme",
	},
	{
		Slot: "03:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Sandisk Corp WD Black SN850X NVMe SSD (rev 01)", ID: "15b7:5030", Driver: "nvme",
	},
	{
		Slot: "04:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "KIOXIA Corporation NVMe SSD Controller CD8 (rev 01)", ID: "1e0f:001f", Driver: "nvme",
	},
	{
		Slot: "07:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "KIOXIA Corporation NVMe SSD Controller CD8 (rev 01)", ID: "1e0f:001f", Driver: "nvme",
	},
	{
		Slot: "0a:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "NVIDIA Corporation GK208B [GeForce GT 710] (rev a1)", ID: "10de:128b", Driver: "nouveau",
	},
	{
		Slot: "0b:00.0", Class: "Network controller", ClassID: "0280",
		Desc: "Qualcomm Technologies, Inc WCN785x Wi-Fi 7(802.11be) 320MHz 2x2 [FastConnect 7800] (rev 01)",
		ID:   "17cb:1107", Driver: "ath12k_pci",
	},
	{
		Slot: "0c:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation Ethernet Controller I226-V (rev 06)", ID: "8086:125c", Driver: "igc",
	},
	{
		Slot: "0d:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Aquantia Corp. AQtion AQC113 NBase-T/IEEE 802.3an Ethernet Controller [Antigua 10G] (rev 03)",
		ID:   "1d6a:04c0", Driver: "atlantic",
	},
	{
		Slot: "0e:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "KIOXIA Corporation NVMe SSD Controller CD8 (rev 01)", ID: "1e0f:001f", Driver: "nvme",
	},
	{
		Slot: "7b:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "Advanced Micro Devices, Inc. [AMD/ATI] Granite Ridge [Radeon Graphics] (rev e5)",
		ID:   "1002:13c0", Driver: "amdgpu",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] DMI: ASUS System Product Name/ProArt X870E-CREATOR WIFI, BIOS 2402 07/13/2026",
	"[    0.000000] HugeTLB: registered 2.00 MiB page size, pre-allocated 34000 pages",
	"[    0.812400] smpboot: CPU0: " + cpuModelName + " (family: 0x1a, model: 0x44, stepping: 0x0)",
	"[    1.624110] nvme nvme0: pci function 0000:01:00.0",
	"[    1.628420] nvme nvme2: pci function 0000:03:00.0",
	"[    2.410820] igc 0000:0c:00.0 enp12s0: NIC Link is Up 2500 Mbps Full Duplex, Flow Control: RX/TX",
	"[    3.120415] ZFS: Loaded module v2.4.4-1, ZFS pool version 5000, ZFS filesystem version 5",
	"[    4.892110] systemd[1]: Detected architecture x86-64.",
	"[    4.894200] systemd[1]: Hostname set to <minas-tirith>.",
}
