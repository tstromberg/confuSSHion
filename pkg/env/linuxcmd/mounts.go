package linuxcmd

import (
	"fmt"
	"slices"
)

// A MountStyle is how a Linux system boots, which decides the order of its
// mount table and so of what df lists.
type MountStyle int

const (
	// RootFirst is systemd 254 and later in the initramfs: it binds /dev,
	// /sys, /proc, and /run into the root, so that they follow it.
	RootFirst MountStyle = iota
	// DevFirst is an older systemd there, which moves them, so that they
	// stay where they were: before the root.
	DevFirst
	// Initramfs is Debian's initramfs-tools, which moves them too, calls
	// devtmpfs udev, and gives /run a tenth of the memory.
	Initramfs
)

// SystemMounts returns the mounts a system makes before those in /etc/fstab,
// in the order of /proc/mounts. ramKB is its memory, runKB what /run holds,
// and seclabel whether SELinux labels them.
func SystemMounts(style MountStyle, root *MountInfo, ramKB, runKB uint64, seclabel bool) []MountInfo {
	label := ""
	if seclabel {
		label = "seclabel,"
	}
	shm := ramKB / 2
	ram := func(dev, kind, dir, opts string, size, used uint64) MountInfo {
		return MountInfo{Device: dev, Mountpoint: dir, FSType: kind, Options: "rw," + label + opts, SizeKB: size, UsedKB: used, AvailKB: size - used}
	}
	virtual := func(kind, dir, opts string) MountInfo {
		return MountInfo{Device: kind, Mountpoint: dir, FSType: kind, Options: "rw," + opts}
	}
	const quiet = "nosuid,nodev,noexec,relatime"
	proc := virtual("proc", "/proc", quiet)
	sysfs := virtual("sysfs", "/sys", label+quiet)
	devpts := virtual("devpts", "/dev/pts", label+"nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000")
	shmfs := ram("tmpfs", "tmpfs", "/dev/shm", "nosuid,nodev,inode64", shm, 0)
	security := virtual("securityfs", "/sys/kernel/security", quiet)
	onSys := []MountInfo{
		virtual("cgroup2", "/sys/fs/cgroup", label+quiet+",nsdelegate,memory_recursiveprot"),
		virtual("pstore", "/sys/fs/pstore", label+quiet),
		virtual("bpf", "/sys/fs/bpf", quiet+",mode=700"),
	}

	if style == Initramfs {
		udev := shm - shm/1040 // the kernel counts its own memory out
		mounts := []MountInfo{
			sysfs, proc,
			ram("udev", "devtmpfs", "/dev", fmt.Sprintf("nosuid,relatime,size=%dk,nr_inodes=%d,mode=755,inode64", udev, udev/4), udev, 0),
			devpts,
			ram("tmpfs", "tmpfs", "/run", fmt.Sprintf("nosuid,nodev,noexec,relatime,size=%dk,mode=755,inode64", ramKB/10), ramKB/10, runKB),
			*root, security, shmfs,
			ram("tmpfs", "tmpfs", "/run/lock", "nosuid,nodev,noexec,relatime,size=5120k,inode64", 5120, 0),
		}
		return append(mounts, onSys...)
	}

	dev := ram("devtmpfs", "devtmpfs", "/dev", fmt.Sprintf("nosuid,size=4096k,nr_inodes=%d,mode=755,inode64", ramKB/8-4096), 4096, 0)
	run := ram("tmpfs", "tmpfs", "/run", fmt.Sprintf("nosuid,nodev,size=%dk,nr_inodes=819200,mode=755,inode64", ramKB/5), ramKB/5, runKB)
	mounts := slices.Concat([]MountInfo{*root, dev, shmfs, devpts, sysfs, security}, onSys, []MountInfo{proc, run})
	if style == DevFirst {
		mounts = slices.Concat([]MountInfo{proc, sysfs, dev, security, shmfs, devpts, run}, onSys, []MountInfo{*root})
	}
	if seclabel {
		mounts = append(mounts, virtual("selinuxfs", "/sys/fs/selinux", "nosuid,noexec,relatime"))
	}
	return mounts
}

// EFIVars is the mount of the firmware's variables, whose size kernels since
// 6.7 tell.
func EFIVars(seclabel bool) MountInfo {
	m := MountInfo{
		Device: "efivarfs", Mountpoint: "/sys/firmware/efi/efivars", FSType: "efivarfs",
		Options: "rw,nosuid,nodev,noexec,relatime", SizeKB: 128, UsedKB: 51, AvailKB: 73,
	}
	if seclabel {
		m.Options = "rw,seclabel,nosuid,nodev,noexec,relatime"
	}
	return m
}

// JournaldCredentials is what systemd 256 and later mounts for its journal.
func JournaldCredentials() MountInfo {
	return MountInfo{
		Device: "tmpfs", Mountpoint: "/run/credentials/systemd-journald.service", FSType: "tmpfs",
		Options: "ro,nosuid,nodev,noexec,relatime,nosymfollow,size=1024k,nr_inodes=1024,mode=700,inode64,noswap",
		SizeKB:  1024, AvailKB: 1024,
	}
}
