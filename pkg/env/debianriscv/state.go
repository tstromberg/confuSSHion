package debianriscv

import (
	"fmt"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
)

func (e *Env) defaultInterfaces() []Interface {
	return []Interface{
		{
			Name:    "lo",
			IPv4:    "127.0.0.1",
			IPv6:    "::1/128",
			MAC:     "00:00:00:00:00:00",
			State:   "UNKNOWN",
			Flags:   "LOOPBACK,UP,LOWER_UP",
			CIDR:    8,
			MTU:     65536,
			SpeedMb: 0,
		},
		{
			Name:    "end0",
			IPv4:    e.Config.IPv4,
			IPv6:    e.Config.IPv6,
			MAC:     defaultMAC,
			State:   "UP",
			Flags:   "BROADCAST,MULTICAST,UP,LOWER_UP",
			CIDR:    defaultCIDR,
			MTU:     1500,
			SpeedMb: 1000,
		},
	}
}

func defaultMounts() []linuxcmd.MountInfo {
	return []linuxcmd.MountInfo{
		{
			Device:     "sysfs",
			Mountpoint: "/sys",
			FSType:     "sysfs",
			Options:    "rw,nosuid,nodev,noexec,relatime",
		},
		{
			Device:     "proc",
			Mountpoint: "/proc",
			FSType:     "proc",
			Options:    "rw,nosuid,nodev,noexec,relatime",
		},
		{
			Device:     "/dev/mmcblk0p2",
			Mountpoint: "/",
			FSType:     "ext4",
			Options:    "rw,relatime,errors=remount-ro",
			SizeKB:     59812864,
			UsedKB:     8914320,
			AvailKB:    47821984,
		},
		{
			Device:     "devtmpfs",
			Mountpoint: "/dev",
			FSType:     "devtmpfs",
			Options:    "rw,nosuid,size=4001200k,nr_inodes=1000300,mode=755",
			SizeKB:     4001200,
			UsedKB:     0,
			AvailKB:    4001200,
		},
		{
			Device:     "devpts",
			Mountpoint: "/dev/pts",
			FSType:     "devpts",
			Options:    "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000",
		},
		{
			Device:     "tmpfs",
			Mountpoint: "/run",
			FSType:     "tmpfs",
			Options:    "rw,nosuid,nodev,noexec,relatime,size=805844k,mode=755",
			SizeKB:     805844,
			UsedKB:     1428,
			AvailKB:    804416,
		},
		{
			Device:     "tmpfs",
			Mountpoint: "/dev/shm",
			FSType:     "tmpfs",
			Options:    "rw,nosuid,nodev",
			SizeKB:     4029204,
			UsedKB:     0,
			AvailKB:    4029204,
		},
		{
			Device:     "/dev/mmcblk0p1",
			Mountpoint: "/boot",
			FSType:     "ext4",
			Options:    "rw,relatime",
			SizeKB:     497664,
			UsedKB:     94112,
			AvailKB:    377600,
		},
		{
			Device:     "/dev/nvme0n1p1",
			Mountpoint: "/srv/build",
			FSType:     "ext4",
			Options:    "rw,noatime",
			SizeKB:     245981184,
			UsedKB:     59244544,
			AvailKB:    168820736,
		},
		{
			Device:     "tmpfs",
			Mountpoint: "/tmp",
			FSType:     "tmpfs",
			Options:    "rw,nosuid,nodev,relatime",
			SizeKB:     4029204,
			UsedKB:     128,
			AvailKB:    4029076,
		},
	}
}

func defaultDisks() []linuxcmd.DiskDevice {
	return []linuxcmd.DiskDevice{
		{
			Name:      "mmcblk0",
			DevPath:   "/dev/mmcblk0",
			Model:     "DA4064",
			DiskID:    "10A2B3C4-5D6E-4F7A-8B9C-0D1E2F3A4B00",
			Type:      "disk",
			SizeHuman: "58.2G",
			FdiskSize: "58.24 GiB",
			SizeBytes: 62537072640,
			Sectors:   122142720,
			Major:     179,
			Minor:     0,
			IsDisk:    true,
		},
		{
			Name:        "mmcblk0p1",
			DevPath:     "/dev/mmcblk0p1",
			Parent:      "mmcblk0",
			FSType:      "ext4",
			UUID:        "41e9a812-30f1-4c2b-9d1a-61e04b8c12a0",
			PartUUID:    "10a2b3c4-5d6e-4f7a-8b9c-0d1e2f3a4b01",
			Type:        "part",
			PartType:    "Linux filesystem",
			Mountpoint:  "/boot",
			SizeHuman:   "512M",
			FSAvail:     "369M",
			FSUsePct:    "20%",
			BlockSize:   "4096",
			SizeBytes:   536870912,
			StartSector: 2048,
			EndSector:   1050623,
			Sectors:     1048576,
			Major:       179,
			Minor:       1,
		},
		{
			Name:        "mmcblk0p2",
			DevPath:     "/dev/mmcblk0p2",
			Parent:      "mmcblk0",
			FSType:      "ext4",
			UUID:        "8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204",
			PartUUID:    "10a2b3c4-5d6e-4f7a-8b9c-0d1e2f3a4b02",
			Type:        "part",
			PartType:    "Linux filesystem",
			Mountpoint:  "/",
			SizeHuman:   "57.7G",
			FSAvail:     "46G",
			FSUsePct:    "16%",
			BlockSize:   "4096",
			SizeBytes:   61998104576,
			StartSector: 1050624,
			EndSector:   122140671,
			Sectors:     121090048,
			Major:       179,
			Minor:       2,
		},
		{
			Name:      "nvme0n1",
			DevPath:   "/dev/nvme0n1",
			Model:     "SAMSUNG MZVLB256HAHQ-00000",
			DiskID:    "20B3C4D5-6E7F-4A8B-9C0D-1E2F3A4B5C00",
			Type:      "disk",
			SizeHuman: "238.5G",
			FdiskSize: "238.47 GiB",
			SizeBytes: 256060514304,
			Sectors:   500118192,
			Major:     259,
			Minor:     0,
			IsDisk:    true,
		},
		{
			Name:        "nvme0n1p1",
			DevPath:     "/dev/nvme0n1p1",
			Parent:      "nvme0n1",
			FSType:      "ext4",
			UUID:        "c21b09e2-4a91-428d-8e5c-9410a28f0b17",
			PartUUID:    "20b3c4d5-6e7f-4a8b-9c0d-1e2f3a4b5c01",
			Type:        "part",
			PartType:    "Linux filesystem",
			Mountpoint:  "/srv/build",
			SizeHuman:   "238.5G",
			FSAvail:     "161G",
			FSUsePct:    "26%",
			BlockSize:   "4096",
			SizeBytes:   256059113472,
			StartSector: 2048,
			EndSector:   500117503,
			Sectors:     500115456,
			Major:       259,
			Minor:       1,
		},
	}
}

func defaultUSB() []string {
	return []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
		"Bus 001 Device 002: ID 2109:3431 VIA Labs, Inc. Hub",
		"Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub",
	}
}

func (e *Env) defaultProcesses() []Process {
	boot := e.BootTime
	return []Process{
		{
			PID: 1, PPID: 0, UID: 0, User: "root", TTY: "?", Stat: "Ss", Start: boot,
			VSZKB: 22184, RSSKB: 11840, CPUTime: 14 * time.Second, Cmd: "systemd", Args: "/sbin/init",
		},
		{
			PID: 2, PPID: 0, UID: 0, User: "root", TTY: "?", Stat: "S", Start: boot,
			VSZKB: 0, RSSKB: 0, CPUTime: time.Second, Cmd: "kthreadd", Args: "[kthreadd]",
		},
		{
			PID: 194, PPID: 1, UID: 0, User: "root", TTY: "?", Stat: "Ss", Start: boot.Add(2 * time.Second),
			VSZKB: 48216, RSSKB: 14920, CPUTime: 9 * time.Second, Cmd: "systemd-journal",
			Args: "/usr/lib/systemd/systemd-journald",
		},
		{
			PID: 228, PPID: 1, UID: 0, User: "root", TTY: "?", Stat: "Ss", Start: boot.Add(3 * time.Second),
			VSZKB: 18420, RSSKB: 5640, CPUTime: 2 * time.Second, Cmd: "systemd-udevd",
			Args: "/usr/lib/systemd/systemd-udevd",
		},
		{
			PID: 312, PPID: 1, UID: 101, User: "systemd-network", TTY: "?", Stat: "Ss", Start: boot.Add(5 * time.Second),
			VSZKB: 16280, RSSKB: 6820, CPUTime: 4 * time.Second, Cmd: "systemd-network",
			Args: "/usr/lib/systemd/systemd-networkd",
		},
		{
			PID: 344, PPID: 1, UID: 102, User: "systemd-resolve", TTY: "?", Stat: "Ss", Start: boot.Add(6 * time.Second),
			VSZKB: 19412, RSSKB: 8140, CPUTime: 7 * time.Second, Cmd: "systemd-resolve",
			Args: "/usr/lib/systemd/systemd-resolved",
		},
		{
			PID: 408, PPID: 1, UID: 103, User: "messagebus", TTY: "?", Stat: "Ss", Start: boot.Add(7 * time.Second),
			VSZKB: 9840, RSSKB: 4120, CPUTime: 3 * time.Second, Cmd: "dbus-daemon",
			Args: "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only",
		},
		{
			PID: 421, PPID: 1, UID: 0, User: "root", TTY: "?", Stat: "Ss", Start: boot.Add(7 * time.Second),
			VSZKB: 6812, RSSKB: 2940, CPUTime: 2 * time.Second, Cmd: "cron", Args: "/usr/sbin/cron -f -P",
		},
		{
			PID: 446, PPID: 1, UID: 0, User: "root", TTY: "?", Stat: "Ss", Start: boot.Add(8 * time.Second),
			VSZKB: 15420, RSSKB: 7860, CPUTime: 5 * time.Second, Cmd: "sshd",
			Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
		{
			PID: 472, PPID: 1, UID: 0, User: "root", TTY: "ttyS0", Stat: "Ss+", Start: boot.Add(9 * time.Second),
			VSZKB: 5620, RSSKB: 1840, CPUTime: 0, Cmd: "agetty",
			Args: "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 - vt220",
		},
		{
			PID: 518, PPID: 1, UID: 1002, User: "buildbot", TTY: "?", Stat: "Ssl", Start: boot.Add(12 * time.Second),
			VSZKB: 184220, RSSKB: 42180, CPUTime: 142 * time.Second, Cmd: "rv-worker",
			Args: "/usr/local/bin/rv-worker --workdir /srv/build --arch riscv64",
		},
	}
}

func (e *Env) defaultUnits() []linuxcmd.Unit {
	boot := e.BootTime
	return []linuxcmd.Unit{
		{
			Name: "ssh.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "OpenBSD Secure Shell server", MainPID: 446, Since: boot.Add(8 * time.Second),
		},
		{
			Name: "systemd-journald.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Journal Service", MainPID: 194, Since: boot.Add(2 * time.Second),
		},
		{
			Name: "systemd-udevd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Rule-based Manager for Device Events and Files", MainPID: 228, Since: boot.Add(3 * time.Second),
		},
		{
			Name: "systemd-networkd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Network Configuration", MainPID: 312, Since: boot.Add(5 * time.Second),
		},
		{
			Name: "systemd-resolved.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Network Name Resolution", MainPID: 344, Since: boot.Add(6 * time.Second),
		},
		{
			Name: "dbus.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "D-Bus System Message Bus", MainPID: 408, Since: boot.Add(7 * time.Second),
		},
		{
			Name: "cron.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Regular background program processing daemon", MainPID: 421, Since: boot.Add(7 * time.Second),
		},
		{
			Name: "rv-worker.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "RISC-V Package Build Worker", MainPID: 518, Since: boot.Add(12 * time.Second),
		},
		{
			Name: "unattended-upgrades.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Unattended Upgrades Shutdown", MainPID: 0, Since: boot.Add(9 * time.Second),
		},
	}
}

func (e *Env) dmesgLines() []string {
	return []string{
		"[    0.000000] " + kernelBuildLine,
		"[    0.000000] Machine model: " + e.Hardware.Model,
		"[    0.000000] SBI specification v2.0 detected",
		"[    0.000000] SBI implementation ID=0x1 Version=0x10005 (OpenSBI v1.5)",
		"[    0.000000] SBI TIME extension detected",
		"[    0.000000] SBI IPI extension detected",
		"[    0.000000] SBI RFENCE extension detected",
		"[    0.000000] SBI HSM extension detected",
		"[    0.000000] Zone ranges:",
		"[    0.000000]   DMA32    [mem 0x0000000040000000-0x00000000ffffffff]",
		"[    0.000000]   Normal   [mem 0x0000000100000000-0x000000023fffffff]",
		"[    0.000000] Kernel command line: root=UUID=8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204 ro console=ttyS0,115200 earlycon=sbi quiet",
		"[    0.000000] Memory: 8058412K/8388608K available (14216K kernel code, 5180K rwdata, 4620K rodata, 2348K init, 642K bss, 330196K reserved)",
		"[    0.000000] riscv: base ISA extensions acdfim",
		"[    0.000000] riscv: ELF capabilities acdfim",
		"[    0.000000] smp: Bringing up secondary CPUs ...",
		"[    0.018412] smp: Brought up 1 node, 4 CPUs",
		"[    0.412804] pci 0000:00:00.0: [1556:1111] type 01 class 0x060400 PCIe Root Port",
		"[    0.842190] nvme nvme0: pci function 0000:01:00.0",
		"[    0.871244] nvme0n1: p1",
		"[    1.104518] mmc0: new HS200 MMC card at address 0001",
		"[    1.108912] mmcblk0: mmc0:0001 DA4064 58.2 GiB",
		"[    1.114203]  mmcblk0: p1 p2",
		"[    1.482910] EXT4-fs (mmcblk0p2): mounted filesystem 8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204 ro with ordered data mode.",
		"[    1.912441] systemd[1]: Detected architecture riscv64.",
		fmt.Sprintf("[    1.945112] systemd[1]: Set hostname to <%s>.", e.Config.Hostname),
		"[    3.218409] EXT4-fs (mmcblk0p2): re-mounted 8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204 r/w.",
		"[    3.610421] EXT4-fs (nvme0n1p1): mounted filesystem c21b09e2-4a91-428d-8e5c-9410a28f0b17 r/w with ordered data mode.",
		"[    4.812945] starfive-dwmac 16030000.ethernet end0: configuring for phy/rgmii-id link mode",
		"[    6.901288] starfive-dwmac 16030000.ethernet end0: Link is Up - 1Gbps/Full - flow control rx/tx",
	}
}
