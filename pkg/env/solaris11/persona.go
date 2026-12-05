package solaris11

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// diskTarget is the SAS WWN disk name used consistently in /dev/dsk,
// /dev/rdsk, and the rpool ZFS configuration.
const (
	diskDeviceDir  = "/devices/pci@400/pci@2/pci@0/pci@4/scsi@0/iport@f"
	diskDeviceBase = "disk@w5000cca0163b2d14,0"
	diskLinkBase   = "c0t5000CCA0163B2D14d0"
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) error {
	removeInstallerLeftovers(nodes)
	if err := e.patchAccounts(nodes); err != nil {
		return err
	}
	e.populateDevices(nodes)
	if err := e.configureHostIdentity(nodes); err != nil {
		return err
	}
	if err := e.populateSignsOfUse(nodes); err != nil {
		return err
	}
	e.populateProc(nodes)
	ensureParentDirs(nodes, "/etc/ipf/ipf.conf", 0o755, "root", "sys", e.BootTime)
	setFile(nodes, "/etc/ipf/ipf.conf", "# Solaris IP Filter rules\n"+defaultSolarisIPFRules, 0o644, "root", "sys", e.BootTime)
	ensureManBinary(nodes)
	ensureDiskCommandStubs(nodes)
	return nil
}

// ensureDiskCommandStubs installs SPARC ELF executable stubs for standard
// Solaris 11.2 disk and device administration commands when absent from the
// base image.
func ensureDiskCommandStubs(nodes map[string]*vfs.Node) {
	stub := make([]byte, 64)
	copy(stub, "\x7fELF\x01\x02\x01") // 32-bit big-endian ELF
	stub[17] = 2                      // ET_EXEC
	stub[19] = 18                     // EM_SPARC32PLUS
	mtime := time.Date(2014, 6, 24, 18, 0, 0, 0, time.UTC)
	for _, p := range []string{
		"/usr/bin/iostat",
		"/usr/sbin/format",
		"/usr/sbin/prtvtoc",
		"/usr/sbin/cfgadm",
		"/usr/sbin/dumpadm",
	} {
		if nodes[p] == nil {
			ensureParentDirs(nodes, p, 0o755, "root", "bin", mtime)
			nodes[p] = &vfs.Node{
				Mode:   0o555,
				Owner:  "root",
				Group:  "bin",
				MTime:  mtime,
				Size:   48640,
				Source: bytes.NewReader(stub),
			}
		}
	}
}

// ensureManBinary installs /usr/bin/man, apropos, and whatis stubs backed by a
// valid SPARC ELF header whenever /usr/share/man is present in the base image
// (Solaris 11.2 AI installer media includes /usr/share/man but omits the man
// binary itself).
func ensureManBinary(nodes map[string]*vfs.Node) {
	if nodes["/usr/share/man"] == nil || nodes["/usr/bin"] == nil {
		return
	}
	stub := make([]byte, 64)
	copy(stub, "\x7fELF\x01\x02\x01") // 32-bit big-endian ELF
	stub[17] = 2                      // ET_EXEC
	stub[19] = 18                     // EM_SPARC32PLUS
	mtime := time.Date(2014, 6, 24, 18, 0, 0, 0, time.UTC)
	for _, p := range []string{
		"/usr/bin/man", "/usr/bin/apropos", "/usr/bin/whatis",
		"/usr/bin/scanpci", "/usr/bin/setsid", "/usr/bin/nice",
		"/usr/bin/timeout", "/usr/bin/screen", "/usr/bin/tmux", "/usr/bin/unzip",
		"/usr/sbin/ipfstat", "/usr/sbin/ipf",
		"/usr/sbin/useradd", "/usr/sbin/usermod", "/usr/sbin/userdel",
		"/usr/sbin/groupadd", "/usr/sbin/groupdel",
	} {
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{
				Mode:   0o555,
				Owner:  "root",
				Group:  "bin",
				MTime:  mtime,
				Size:   52864,
				Source: bytes.NewReader(stub),
			}
		}
	}
}

// removeInstallerLeftovers strips installer files that an installed Solaris 11
// server would not carry.
func removeInstallerLeftovers(nodes map[string]*vfs.Node) {
	hide := []string{
		"/.autoinstall",
		"/.cdrom",
		"/.install_env",
		"/.volsetid",
		"/jack",
		"/mnt/misc",
		"/reconfigure",
		"/etc/user_attr.d/system%2Finstall%2Fauto-install",
	}
	for _, target := range hide {
		delete(nodes, target)
		prefix := target + "/"
		maps.DeleteFunc(nodes, func(k string, _ *vfs.Node) bool {
			return strings.HasPrefix(k, prefix)
		})
	}
}

// patchAccounts strips the installer jack and aiuser accounts, adds realistic
// local staff accounts, and records the resulting user list on e.Users.
func (e *Env) patchAccounts(nodes map[string]*vfs.Node) error {
	now := e.BootTime.Add(-20 * 24 * time.Hour)

	passwdRaw, err := readBaseNode(nodes, "/etc/passwd")
	if err != nil {
		return err
	}
	if passwdRaw == "" {
		passwdRaw = "root:x:0:0:Super-User:/root:/usr/bin/bash\n" +
			"daemon:x:1:1::/:\n" +
			"bin:x:2:2::/usr/bin:\n" +
			"sys:x:3:3::/:\n" +
			"adm:x:4:4:Admin:/var/adm:\n" +
			"nobody:x:60001:60001:NFS Anonymous Access User:/:\n"
	}
	passwdLines := filterColonLines(passwdRaw, "jack", "aiuser")
	passwdLines = append(passwdLines,
		"jwalsh:x:1001:10:Jim Walsh:/export/home/jwalsh:/usr/bin/bash",
		"ops:x:1002:10:Operations:/export/home/ops:/usr/bin/bash",
		"lchen:x:1003:10:Lin Chen:/export/home/lchen:/usr/bin/bash",
		"rshaw:x:1004:10:Ray Shaw (offboarded):/export/home/rshaw:/usr/bin/false",
		"oracle:x:1005:10:Oracle Software Owner:/export/home/oracle:/usr/bin/bash",
		"admin:x:1006:10:System Administrator:/export/home/admin:/usr/bin/bash",
	)
	if !strings.Contains(passwdRaw, "\nmysql:") && !strings.HasPrefix(passwdRaw, "mysql:") {
		passwdLines = append(passwdLines, "mysql:x:70:70:MySQL Reserved UID:/var/mysql:/usr/bin/false")
	}
	setFile(nodes, "/etc/passwd", strings.Join(passwdLines, "\n")+"\n", 0o644, "root", "sys", now)

	shadowRaw, err := readBaseNode(nodes, "/etc/shadow")
	if err != nil {
		return err
	}
	if shadowRaw == "" {
		shadowRaw = "root:$5$t4GW01Salt$kP9mN2xQ7vL3wR8sT1yU4zA6bC5dE0fG2hJ9kL1mN3/:16245::::::\n"
	}
	shadowLines := filterColonLines(shadowRaw, "jack", "aiuser")
	// Placeholder SHA-256 crypt-format hashes (never real passwords).
	shadowLines = append(shadowLines,
		"jwalsh:$5$Jw92kLmN$x7QpR4tV8wY2zA5bC9dE1fG3hJ6kL0mN2pQ4rS7tU9/:19912::::::",
		"ops:$5$Op41mNrS$a3BcD6eF9gH2iJ5kL8mN1pQ4rS7tU0vW3xY6zA9bC2/:19984::::::",
		"lchen:$5$Lc74pQrT$m9NpQ2rS5tU8vW1xY4zA7bC0dE3fG6hI9jK2lM5nO8/:20105::::::",
		"rshaw:*LK*:19420::::::",
		"oracle:$5$Or55qRsU$p1QrS4tU7vW0xY3zA6bC9dE2fG5hI8jK1lM4nO7pQ0/:20042::::::",
		"admin:$5$Ad66rStV$r3StU6vW9xY2zA5bC8dE1fG4hI7jK0lM3nO6pQ9rS2/:20118::::::",
	)
	if !strings.Contains(shadowRaw, "\nmysql:") && !strings.HasPrefix(shadowRaw, "mysql:") {
		shadowLines = append(shadowLines, "mysql:NP:::::::")
	}
	setFile(nodes, "/etc/shadow", strings.Join(shadowLines, "\n")+"\n", 0o400, "root", "sys", now)

	groupRaw, err := readBaseNode(nodes, "/etc/group")
	if err != nil {
		return err
	}
	if groupRaw == "" {
		groupRaw = "root::0:\nother::1:root\nbin::2:root,daemon\nsys::3:root,bin,adm\nadm::4:root,adm,daemon\nstaff::10:\nsysadmin::14:\n"
	}
	groupLines := filterColonLines(groupRaw, "jack", "aiuser")
	hasSysadmin := false
	hasMySQLGrp := false
	for i, line := range groupLines {
		switch {
		case strings.HasPrefix(line, "staff:"):
			groupLines[i] = "staff::10:jwalsh,ops,lchen,oracle,admin"
		case strings.HasPrefix(line, "sysadmin:"):
			groupLines[i] = "sysadmin::14:jwalsh,ops,admin"
			hasSysadmin = true
		case strings.HasPrefix(line, "mysql:"):
			hasMySQLGrp = true
		default:
		}
	}
	if !hasSysadmin {
		groupLines = append(groupLines, "sysadmin::14:jwalsh,ops,admin")
	}
	if !hasMySQLGrp {
		groupLines = append(groupLines, "mysql::70:")
	}
	setFile(nodes, "/etc/group", strings.Join(groupLines, "\n")+"\n", 0o644, "root", "sys", now)
	ensureDir(nodes, "/export/home/oracle", 0o750, "oracle", "staff", now)
	ensureDir(nodes, "/export/home/admin", 0o750, "admin", "staff", now)

	if nodes["/etc/ftpd/ftpusers"] != nil {
		ftpRaw, err := readBaseNode(nodes, "/etc/ftpd/ftpusers")
		if err != nil {
			return err
		}
		var kept []string
		for line := range strings.Lines(ftpRaw) {
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "jack" || trimmed == "aiuser" {
				continue
			}
			kept = append(kept, trimmed)
		}
		setFile(nodes, "/etc/ftpd/ftpusers", strings.Join(kept, "\n")+"\n", 0o644, "root", "sys", now)
	}

	groupNames := parseGroupNames(groupLines)
	e.Users = parsePasswd(passwdLines, groupNames)
	return nil
}

// deviceSpec describes the permissions and major/minor numbers for well-known
// Solaris pseudo-devices.
type deviceSpec struct {
	owner string
	group string
	mode  fs.FileMode
	major int
	minor int
}

var knownPseudoDevices = map[string]deviceSpec{
	"mm@0:null":       {mode: 0o666, owner: "root", group: "sys", major: 13, minor: 2},
	"mm@0:zero":       {mode: 0o666, owner: "root", group: "sys", major: 13, minor: 12},
	"mm@0:mem":        {mode: 0o640, owner: "root", group: "sys", major: 13, minor: 0},
	"mm@0:kmem":       {mode: 0o640, owner: "root", group: "sys", major: 13, minor: 1},
	"mm@0:allkmem":    {mode: 0o600, owner: "root", group: "sys", major: 13, minor: 3},
	"random@0:random": {mode: 0o644, owner: "root", group: "sys", major: 149, minor: 0},
	"random@0:urandom": {
		mode: 0o644, owner: "root", group: "sys", major: 149, minor: 1,
	},
	"sy@0:tty":        {mode: 0o666, owner: "root", group: "tty", major: 22, minor: 0},
	"cn@0:console":    {mode: 0o620, owner: "root", group: "tty", major: 0, minor: 0},
	"cn@0:syscon":     {mode: 0o620, owner: "root", group: "tty", major: 0, minor: 0},
	"cn@0:systty":     {mode: 0o620, owner: "root", group: "tty", major: 0, minor: 0},
	"clone@0:ptm":     {mode: 0o666, owner: "root", group: "sys", major: 11, minor: 23},
	"zfs@0:zfs":       {mode: 0o666, owner: "root", group: "sys", major: 182, minor: 0},
	"log@0:conslog":   {mode: 0o666, owner: "root", group: "sys", major: 21, minor: 0},
	"log@0:log":       {mode: 0o640, owner: "root", group: "sys", major: 21, minor: 5},
	"sysmsg@0:msglog": {mode: 0o600, owner: "root", group: "sys", major: 97, minor: 1},
	"sysmsg@0:sysmsg": {mode: 0o600, owner: "root", group: "sys", major: 97, minor: 0},
	"kstat@0:kstat":   {mode: 0o666, owner: "root", group: "sys", major: 90, minor: 0},
	"poll@0:poll":     {mode: 0o666, owner: "root", group: "sys", major: 138, minor: 0},
}

// populateDevices materializes /devices nodes for every /dev symlink that
// points into /devices, plus core pseudo-devices, /dev/pts, /dev/fd, and
// SPARC SAS disk slices.
func (e *Env) populateDevices(nodes map[string]*vfs.Node) {
	boot := e.BootTime
	ensureDir(nodes, "/dev", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/devices", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/devices/pseudo", 0o755, "root", "sys", boot)

	// Guarantee essential /dev links exist even on a minimal synthetic tree.
	essentialLinks := map[string]string{
		"/dev/null":    "../devices/pseudo/mm@0:null",
		"/dev/zero":    "../devices/pseudo/mm@0:zero",
		"/dev/random":  "../devices/pseudo/random@0:random",
		"/dev/urandom": "../devices/pseudo/random@0:urandom",
		"/dev/tty":     "../devices/pseudo/sy@0:tty",
		"/dev/console": "../devices/pseudo/cn@0:console",
		"/dev/ptmx":    "../devices/pseudo/clone@0:ptm",
		"/dev/zfs":     "../devices/pseudo/zfs@0:zfs",
	}
	for link, target := range essentialLinks {
		if nodes[link] == nil {
			setSymlink(nodes, link, target, boot)
		}
	}

	// Materialize a character device node for every /dev/... -> .../devices/... link.
	var devLinks []string
	for p, n := range nodes {
		if strings.HasPrefix(p, "/dev/") && n.Mode&fs.ModeSymlink != 0 && strings.Contains(n.Target, "devices/") {
			devLinks = append(devLinks, p)
		}
	}
	slices.Sort(devLinks)
	nextMinor := 1
	for _, linkPath := range devLinks {
		n := nodes[linkPath]
		resolved := n.Target
		if !path.IsAbs(resolved) {
			resolved = path.Clean(path.Join(path.Dir(linkPath), resolved))
		}
		if !strings.HasPrefix(resolved, "/devices/") || nodes[resolved] != nil {
			continue
		}
		ensureParentDirs(nodes, resolved, 0o755, "root", "sys", boot)
		base := path.Base(resolved)
		spec, ok := knownPseudoDevices[base]
		if !ok {
			spec = deviceSpec{mode: 0o644, owner: "root", group: "sys", major: 180, minor: nextMinor}
			nextMinor++
		}
		nodes[resolved] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | spec.mode,
			Owner: spec.owner,
			Group: spec.group,
			MTime: boot,
			Major: spec.major,
			Minor: spec.minor,
		}
	}

	// Pseudo-terminals (/dev/pts/0..2).
	ensureDir(nodes, "/dev/pts", 0o755, "root", "sys", boot)
	for i := range 3 {
		devPath := fmt.Sprintf("/devices/pseudo/pts@0:%d", i)
		nodes[devPath] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o620,
			Owner: "root",
			Group: "tty",
			MTime: boot,
			Major: 24,
			Minor: i,
		}
		setSymlink(nodes, fmt.Sprintf("/dev/pts/%d", i), fmt.Sprintf("../../devices/pseudo/pts@0:%d", i), boot)
	}

	// Standard file descriptors under /dev/fd.
	ensureDir(nodes, "/dev/fd", 0o555, "root", "root", boot)
	for i := range 3 {
		nodes[fmt.Sprintf("/dev/fd/%d", i)] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o666,
			Owner: "root",
			Group: "root",
			MTime: boot,
			Major: 240,
			Minor: i,
		}
	}

	// Root SAS disk block and raw character device slices for rpool.
	ensureDir(nodes, "/dev/dsk", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/dev/rdsk", 0o755, "root", "sys", boot)
	ensureDir(nodes, diskDeviceDir, 0o755, "root", "sys", boot)
	for i, sliceLetter := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		blkDev := fmt.Sprintf("%s/%s:%s", diskDeviceDir, diskDeviceBase, sliceLetter)
		rawDev := blkDev + ",raw"
		nodes[blkDev] = &vfs.Node{
			Mode:  fs.ModeDevice | 0o640,
			Owner: "root",
			Group: "sys",
			MTime: boot,
			Major: 32,
			Minor: i,
		}
		nodes[rawDev] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o640,
			Owner: "root",
			Group: "sys",
			MTime: boot,
			Major: 32,
			Minor: i,
		}
		relBlk := "../.." + blkDev
		relRaw := "../.." + rawDev
		setSymlink(nodes, fmt.Sprintf("/dev/dsk/%ss%d", diskLinkBase, i), relBlk, boot)
		setSymlink(nodes, fmt.Sprintf("/dev/rdsk/%ss%d", diskLinkBase, i), relRaw, boot)
	}

	// ZFS volume block and raw character device nodes for rpool/dump and rpool/swap.
	ensureDir(nodes, "/dev/zvol/dsk/rpool", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/dev/zvol/rdsk/rpool", 0o755, "root", "sys", boot)
	for _, zv := range []struct {
		name  string
		minor int
	}{
		{name: "dump", minor: 1},
		{name: "swap", minor: 2},
	} {
		blkDev := fmt.Sprintf("/devices/pseudo/zfs@0:%d", zv.minor)
		rawDev := blkDev + ",raw"
		nodes[blkDev] = &vfs.Node{
			Mode:  fs.ModeDevice | 0o600,
			Owner: "root",
			Group: "sys",
			MTime: boot,
			Major: 279,
			Minor: zv.minor,
		}
		nodes[rawDev] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o600,
			Owner: "root",
			Group: "sys",
			MTime: boot,
			Major: 279,
			Minor: zv.minor,
		}
		setSymlink(nodes, "/dev/zvol/dsk/rpool/"+zv.name, "../../../.."+blkDev, boot)
		setSymlink(nodes, "/dev/zvol/rdsk/rpool/"+zv.name, "../../../.."+rawDev, boot)
	}
}

// configureHostIdentity writes host-specific files (/etc/hosts, /etc/nodename,
// /etc/resolv.conf, /etc/motd, /etc/ssh/*, /etc/mnttab, /etc/zones/index).
func (e *Env) configureHostIdentity(nodes map[string]*vfs.Node) error {
	boot := e.BootTime
	cfg := e.Config
	ensureDir(nodes, "/etc", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/etc/inet", 0o755, "root", "sys", boot)

	hosts := fmt.Sprintf(`#
# Copyright 2009 Sun Microsystems, Inc.  All rights reserved.
# Use is subject to license terms.
#
# Internet host table
#
::1		localhost
127.0.0.1	localhost
%s	%s %s loghost
`, cfg.IPv4, e.FQDN(), cfg.Hostname)
	setFile(nodes, "/etc/inet/hosts", hosts, 0o644, "root", "sys", boot)
	if nodes["/etc/hosts"] == nil {
		setSymlink(nodes, "/etc/hosts", "./inet/hosts", boot)
	}

	setFile(nodes, "/etc/nodename", cfg.Hostname+"\n", 0o644, "root", "root", boot)
	resolv := fmt.Sprintf("domain %s\nsearch %s\nnameserver 10.42.8.53\nnameserver 10.42.8.54\n", cfg.Domain, cfg.Domain)
	setFile(nodes, "/etc/resolv.conf", resolv, 0o644, "root", "root", boot)
	setFile(nodes, "/etc/motd", e.MOTD, 0o644, "root", "sys", boot)

	// Enable DNS resolution in nsswitch.conf if present.
	if nodes["/etc/nsswitch.conf"] != nil {
		nssRaw, err := readBaseNode(nodes, "/etc/nsswitch.conf")
		if err != nil {
			return err
		}
		nssRaw = strings.ReplaceAll(nssRaw, "hosts:\tfiles\n", "hosts:\tfiles dns\n")
		nssRaw = strings.ReplaceAll(nssRaw, "ipnodes:\tfiles\n", "ipnodes:\tfiles dns\n")
		setFile(nodes, "/etc/nsswitch.conf", nssRaw, 0o644, "root", "sys", boot)
	}

	// Make sshd_config consistent with accepting root SSH logins and add host keys.
	ensureDir(nodes, "/etc/ssh", 0o755, "root", "sys", boot)
	if nodes["/etc/ssh/sshd_config"] != nil {
		sshdRaw, err := readBaseNode(nodes, "/etc/ssh/sshd_config")
		if err != nil {
			return err
		}
		sshdRaw = strings.ReplaceAll(sshdRaw, "PermitRootLogin no", "PermitRootLogin yes")
		setFile(nodes, "/etc/ssh/sshd_config", sshdRaw, 0o644, "root", "sys", boot)
	}
	keyTime := boot.Add(-90 * 24 * time.Hour)
	rsaPub := "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEAy8K2vT9pQ1rS4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR0sT3uV6wX9yZ2aB5cD8eF1g" +
		"H4iJ7kL0mN3oP6qR9sT2uV5wX8yZ1aB4cD7eF0gH3iJ6kL9mN2oP5qR8sT1uV4wX7yZ0aB3cD6eF9gH2iJ5kL8mN1oP4qR7sT0uV3w== root@" + cfg.Hostname + "\n"
	dsaPub := "ssh-dss AAAAB3NzaC1kc3MAAACBANp4qR7sT0uV3wX6yZ9aB2cD5eF8gH1iJ4kL7mN0oP3qR6sT9uV2wX5yZ8aB1cD4eF7gH0iJ3kL6m" +
		"N9oP2qR5sT8uV1wX4yZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX3yZ6aB9cD2eF5gH8iJ1kL4mN7oP0qR3sT6uV9w== root@" + cfg.Hostname + "\n"
	setFile(nodes, "/etc/ssh/ssh_host_rsa_key.pub", rsaPub, 0o644, "root", "sys", keyTime)
	setFile(nodes, "/etc/ssh/ssh_host_rsa_key",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAy8K2vT9pQ1rS4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR0\n-----END RSA PRIVATE KEY-----\n",
		0o600, "root", "sys", keyTime)
	setFile(nodes, "/etc/ssh/ssh_host_dsa_key.pub", dsaPub, 0o644, "root", "sys", keyTime)
	setFile(nodes, "/etc/ssh/ssh_host_dsa_key",
		"-----BEGIN DSA PRIVATE KEY-----\nMIIBuwIBAAKBgQDaekpO7tN1vX6yZ9aB2cD5eF8gH1iJ4kL7mN0oP3qR6sT9uV2w\n-----END DSA PRIVATE KEY-----\n",
		0o600, "root", "sys", keyTime)

	// Populate /etc/vfstab with system filesystems, swap zvol, and tmpfs /tmp.
	vfstab := "#device\t\tdevice\t\tmount\t\tFS\tfsck\tmount\tmount\n" +
		"#to mount\tto fsck\t\tpoint\t\ttype\tpass\tat boot\toptions\n" +
		"#\n" +
		"/devices\t-\t\t/devices\tdevfs\t-\tno\t-\n" +
		"/proc\t\t-\t\t/proc\t\tproc\t-\tno\t-\n" +
		"ctfs\t\t-\t\t/system/contract\tctfs\t-\tno\t-\n" +
		"objfs\t\t-\t\t/system/object\tobjfs\t-\tno\t-\n" +
		"sharefs\t\t-\t\t/etc/dfs/sharetab\tsharefs\t-\tno\t-\n" +
		"fd\t\t-\t\t/dev/fd\t\tfd\t-\tno\t-\n" +
		"swap\t\t-\t\t/tmp\t\ttmpfs\t-\tyes\t-\n" +
		"/dev/zvol/dsk/rpool/swap\t-\t-\tswap\t-\tno\t-\n"
	setFile(nodes, "/etc/vfstab", vfstab, 0o644, "root", "sys", boot)

	// Populate /etc/mnttab to reflect ZFS root + system mounts.
	bootSec := strconv.FormatInt(boot.Unix(), 10)
	mntEntries := []string{
		"rpool/ROOT/solaris\t/\tzfs\tdev=2d50002",
		"/devices\t/devices\tdevfs\tdev=8400000",
		"/dev\t/dev\tdev\tdev=8440000",
		"ctfs\t/system/contract\tctfs\tdev=8480001",
		"proc\t/proc\tproc\tdev=84c0000",
		"mnttab\t/etc/mnttab\tmntfs\tdev=8500001",
		"swap\t/system/volatile\ttmpfs\txattr,dev=8540001",
		"objfs\t/system/object\tobjfs\tdev=8580001",
		"sharefs\t/etc/dfs/sharetab\tsharefs\tdev=85c0001",
		"fd\t/dev/fd\tfd\trw,dev=8700001",
		"rpool/ROOT/solaris/var\t/var\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50003",
		"rpool/VARSHARE\t/var/share\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50004",
		"swap\t/tmp\ttmpfs\txattr,dev=8540002",
		"rpool/export\t/export\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50005",
		"rpool/export/home\t/export/home\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50006",
		"rpool/export/home/jwalsh\t/export/home/jwalsh\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50007",
		"rpool/export/home/ops\t/export/home/ops\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50008",
		"rpool/zones\t/zones\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d50009",
		"rpool/zones/app01\t/zones/app01\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d5000a",
		"rpool\t/rpool\tzfs\trw,devices,setuid,nonbmand,exec,rstchown,xattr,atime,dev=2d5000b",
	}
	var mnttab strings.Builder
	for _, entry := range mntEntries {
		mnttab.WriteString(entry)
		mnttab.WriteByte('\t')
		mnttab.WriteString(bootSec)
		mnttab.WriteByte('\n')
	}
	setFile(nodes, "/etc/mnttab", mnttab.String(), 0o444, "root", "root", boot)
	ensureDir(nodes, "/var/share", 0o755, "root", "sys", boot)

	// Populate /etc/zones/index and zone/pool mountpoints.
	ensureDir(nodes, "/etc/zones", 0o755, "root", "sys", boot)
	var zoneIdx strings.Builder
	zoneIdx.WriteString("# DO NOT EDIT: this file is automatically generated by zoneadm(1M)\n")
	zoneIdx.WriteString("# and zonecfg(1M).  Any manual changes will be lost.\n#\n")
	for _, z := range e.Zones {
		if z.UUID != "" {
			fmt.Fprintf(&zoneIdx, "%s:installed:%s:%s\n", z.Name, z.Path, z.UUID)
		} else {
			fmt.Fprintf(&zoneIdx, "%s:installed:%s\n", z.Name, z.Path)
		}
		if z.Path != "/" {
			ensureDir(nodes, z.Path, 0o700, "root", "root", boot)
		}
	}
	setFile(nodes, "/etc/zones/index", zoneIdx.String(), 0o644, "root", "sys", boot)
	ensureDir(nodes, "/rpool", 0o755, "root", "root", boot)
	return nil
}

// populateSignsOfUse creates realistic home directories, shell history,
// logs, and cron entries so the server looks lived-in.
func (e *Env) populateSignsOfUse(nodes map[string]*vfs.Node) error {
	boot := e.BootTime
	recent := boot.Add(30 * 24 * time.Hour)

	// /root artifacts.
	ensureDir(nodes, "/root", 0o700, "root", "root", recent)
	ensureDir(nodes, "/root/.ssh", 0o700, "root", "root", boot)
	authKey := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDK7pM9vQ2xT5wY8zB1cE4fH7jK0mN3pQ6sT9vW2yZ5bC8eF1hI4kL7nO0qR3tU6wX9z" +
		"A2cD5fG8iJ1lM4oP7rS0uV3xY6zB9dE2gH5jK8mN1pQ4sT7vW0yZ3bC6eF9hI2kL5nO8qR1tU4wX7zA0cD3fG6iJ9lM2oP5rS8uV1xY4 jwalsh@jump01\n"
	setFile(nodes, "/root/.ssh/authorized_keys", authKey, 0o600, "root", "root", boot)
	rootHist := strings.Join([]string{
		"zpool status",
		"zfs list -t all",
		"svcs -xv",
		"zoneadm list -cv",
		"dladm show-link",
		"ipadm show-addr",
		"beadm list",
		"tail -50 /var/adm/messages",
		"pkg history -l -n 5",
		"crontab -l",
	}, "\n") + "\n"
	setFile(nodes, "/root/.bash_history", rootHist, 0o600, "root", "root", recent)

	// /export/home/jwalsh.
	ensureDir(nodes, "/export", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/export/home", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/home", 0o555, "root", "root", boot)

	jw := "/export/home/jwalsh"
	ensureDir(nodes, jw, 0o750, "jwalsh", "staff", recent)
	ensureDir(nodes, jw+"/.ssh", 0o700, "jwalsh", "staff", recent)
	ensureDir(nodes, jw+"/scripts", 0o750, "jwalsh", "staff", recent)
	setFile(nodes, jw+"/.bashrc", "typeset +x PS1=\"\\u@\\h:\\w\\\\$ \"\nexport EDITOR=vi\n", 0o644, "jwalsh", "staff", boot)
	jwProfile := "export PATH=/usr/bin:/usr/sbin:/usr/gnu/bin\nexport PAGER=\"/usr/bin/less -ins\"\n"
	setFile(nodes, jw+"/.profile", jwProfile, 0o644, "jwalsh", "staff", boot)
	setFile(nodes, jw+"/.bash_history", strings.Join([]string{
		"ls -la",
		"ipfstat -io",
		"svcs ipfilter",
		"zpool status rpool",
		"cat firewall-notes.txt",
		"ssh ops@10.42.8.20",
		"exit",
	}, "\n")+"\n", 0o600, "jwalsh", "staff", recent)
	setFile(nodes, jw+"/firewall-notes.txt", strings.Join([]string{
		"Proxy/filter gateway - do NOT reboot without calling operations first.",
		"",
		"- ipfilter rules managed under /etc/ipf/ipf.conf, backup on fwmgmt." + e.Config.Domain,
		"- app01 non-global zone handles internal batch relay",
		"- finance DB subnet (10.42.19.0/24) is only reachable from net0",
		"  -- jw",
	}, "\n")+"\n", 0o640, "jwalsh", "staff", recent)
	setFile(nodes, jw+"/scripts/check_zpool.sh", strings.Join([]string{
		"#!/usr/bin/sh",
		"set -e",
		"state=$(/usr/sbin/zpool list -H -o health rpool)",
		"if [ \"$state\" != \"ONLINE\" ]; then",
		"    echo \"rpool degraded: $state\" >&2",
		"    exit 1",
		"fi",
	}, "\n")+"\n", 0o750, "jwalsh", "staff", recent)

	// /export/home/ops.
	ops := "/export/home/ops"
	ensureDir(nodes, ops, 0o750, "ops", "staff", recent)
	setFile(nodes, ops+"/.bashrc", "typeset +x PS1=\"\\u@\\h:\\w\\\\$ \"\n", 0o644, "ops", "staff", boot)
	setFile(nodes, ops+"/.profile", "export PATH=/usr/bin:/usr/sbin:/usr/gnu/bin\n", 0o644, "ops", "staff", boot)
	setFile(nodes, ops+"/.bash_history", "uptime\ndf -h\nzpool status\nsvcs -a | grep -v online\n", 0o600, "ops", "staff", recent)
	setFile(nodes, ops+"/README.txt", "Scheduled zpool scrub runs on the 1st and 15th at 02:00 UTC.\n", 0o644, "ops", "staff", boot)

	// Logs under /var/adm and /var/log.
	ensureDir(nodes, "/var", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/var/adm", 0o775, "root", "sys", recent)
	ensureDir(nodes, "/var/log", 0o755, "root", "sys", recent)
	setFile(nodes, "/var/adm/messages", e.buildMessagesLog(), 0o644, "root", "root", recent)
	setFile(nodes, "/var/log/authlog", e.buildAuthLog(), 0o600, "root", "sys", recent)
	setFile(nodes, "/var/log/syslog", e.buildSyslog(), 0o644, "root", "sys", recent)

	// Crontabs under /var/spool/cron/crontabs.
	ensureDir(nodes, "/var/spool", 0o755, "root", "bin", boot)
	ensureDir(nodes, "/var/spool/cron", 0o755, "root", "sys", boot)
	ensureDir(nodes, "/var/spool/cron/crontabs", 0o755, "root", "sys", recent)
	rootCron, err := readBaseNode(nodes, "/var/spool/cron/crontabs/root")
	if err != nil {
		return err
	}
	if rootCron == "" {
		rootCron = "10 3 * * * /usr/sbin/logadm\n"
	}
	if !strings.Contains(rootCron, "zpool scrub") {
		rootCron = strings.TrimRight(rootCron, "\n") + "\n0 2 1,15 * * /usr/sbin/zpool scrub rpool\n"
	}
	setFile(nodes, "/var/spool/cron/crontabs/root", rootCron, 0o600, "root", "sys", recent)
	setFile(nodes, "/var/spool/cron/crontabs/ops",
		"*/15 * * * * /export/home/jwalsh/scripts/check_zpool.sh >/dev/null 2>&1\n",
		0o600, "root", "sys", recent)
	return nil
}

// populateProc creates /proc/<pid> directories matching e.Processes.
func (e *Env) populateProc(nodes map[string]*vfs.Node) {
	ensureDir(nodes, "/proc", 0o555, "root", "root", e.BootTime)
	for i := range e.Processes {
		proc := &e.Processes[i]
		p := fmt.Sprintf("/proc/%d", proc.PID)
		nodes[p] = &vfs.Node{
			Mode:  fs.ModeDir | 0o555,
			Owner: proc.User,
			Group: "root",
			MTime: proc.Start,
			Size:  512,
		}
	}
}

func (e *Env) buildMessagesLog() string {
	h := e.Config.Hostname
	ts := func(d time.Duration) string {
		return e.BootTime.Add(d).Format(time.Stamp)
	}
	lines := []string{
		fmt.Sprintf("%s %s genunix: [ID 540533 kern.notice] ^MSunOS Release 5.11 Version 11.2 64-bit", ts(0), h),
		fmt.Sprintf("%s %s genunix: [ID 139321 kern.notice] Copyright (c) 1983, 2014, Oracle and/or its affiliates. All rights reserved.", ts(0), h),
		fmt.Sprintf("%s %s genunix: [ID 408114 kern.info] /pci@400/pci@2/pci@0/pci@4/scsi@0 (mpt_sas0) online", ts(2*time.Second), h),
		fmt.Sprintf("%s %s scsi: [ID 583861 kern.info] sd0 at mpt_sas0: target-port 5000cca0163b2d14", ts(3*time.Second), h),
		fmt.Sprintf("%s %s zfs: [ID 249136 kern.info] imported version 34 pool rpool using 34", ts(4*time.Second), h),
		fmt.Sprintf("%s %s mac: [ID 469746 kern.info] NOTICE: igb0 registered", ts(6*time.Second), h),
		fmt.Sprintf("%s %s mac: [ID 435574 kern.info] NOTICE: igb0 link up, 1000 Mbps, full duplex", ts(7*time.Second), h),
		fmt.Sprintf("%s %s ipf: [ID 774698 kern.info] IP Filter: v4.1.9, running.", ts(22*time.Second), h),
		fmt.Sprintf("%s %s zoneadmd[740]: [ID 702911 daemon.notice] zone 'app01': booted", ts(36*time.Second), h),
		fmt.Sprintf("%s %s sshd[519]: [ID 800047 auth.info] Server listening on :: port 22.", ts(21*time.Second), h),
		fmt.Sprintf("%s %s zfs: [ID 658230 kern.notice] NOTICE: scrub of pool 'rpool' completed with 0 errors",
			ts(14*24*time.Hour+18*time.Minute), h),
	}
	return strings.Join(lines, "\n") + "\n"
}

func (e *Env) buildAuthLog() string {
	h := e.Config.Hostname
	t1 := e.BootTime.Add(12*24*time.Hour + 3*time.Hour).Format(time.Stamp)
	t2 := e.BootTime.Add(29*24*time.Hour + 14*time.Hour).Format(time.Stamp)
	lines := []string{
		fmt.Sprintf("%s %s sshd[1842]: [ID 800047 auth.info] Accepted publickey for jwalsh from 10.42.8.5 port 51904 ssh2", t1, h),
		fmt.Sprintf("%s %s sshd[1842]: [ID 800047 auth.info] Received disconnect from 10.42.8.5: 11: disconnected by user", t1, h),
		fmt.Sprintf("%s %s sshd[4910]: [ID 800047 auth.info] Accepted publickey for root from 10.42.8.5 port 44812 ssh2", t2, h),
		fmt.Sprintf("%s %s sshd[4910]: [ID 800047 auth.info] Received disconnect from 10.42.8.5: 11: disconnected by user", t2, h),
	}
	return strings.Join(lines, "\n") + "\n"
}

func (e *Env) buildSyslog() string {
	h := e.Config.Hostname
	t1 := e.BootTime.Add(27 * time.Second).Format(time.Stamp)
	return fmt.Sprintf("%s %s sendmail[612]: [ID 702911 mail.info] starting daemon (8.14.7+Sun): SMTP+queueing@00:15:00\n", t1, h)
}

func readBaseNode(nodes map[string]*vfs.Node, p string) (string, error) {
	n := nodes[p]
	if n == nil || !n.Mode.IsRegular() {
		return "", nil
	}
	if n.Source == nil {
		return string(n.Data), nil
	}
	data := make([]byte, n.Size)
	if _, err := n.Source.ReadAt(data, 0); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read %s: %w", p, err)
	}
	return string(data), nil
}

func filterColonLines(raw string, drop ...string) []string {
	var out []string
	for line := range strings.Lines(raw) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		name, _, _ := strings.Cut(trimmed, ":")
		if slices.Contains(drop, name) {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func parseGroupNames(lines []string) map[int]string {
	groups := make(map[int]string, len(lines))
	for _, line := range lines {
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		if gid, err := strconv.Atoi(parts[2]); err == nil {
			if _, exists := groups[gid]; !exists {
				groups[gid] = parts[0]
			}
		}
	}
	return groups
}

func parsePasswd(lines []string, groups map[int]string) []User {
	var users []User
	for _, line := range lines {
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		grp := groups[gid]
		if grp == "" {
			grp = parts[3]
		}
		sh := parts[6]
		if sh == "" {
			sh = "/usr/bin/sh"
		}
		users = append(users, User{
			Name:  parts[0],
			UID:   uid,
			GID:   gid,
			Group: grp,
			GECOS: parts[4],
			Home:  parts[5],
			Shell: sh,
		})
	}
	return users
}

func ensureDir(nodes map[string]*vfs.Node, p string, mode fs.FileMode, owner, group string, mtime time.Time) {
	p = path.Clean("/" + p)
	if p == "/" {
		return
	}
	ensureParentDirs(nodes, p, 0o755, "root", "sys", mtime)
	if n := nodes[p]; n != nil && n.Mode.IsDir() {
		return
	}
	nodes[p] = &vfs.Node{
		Mode:  fs.ModeDir | mode.Perm(),
		Owner: owner,
		Group: group,
		MTime: mtime,
		Size:  512,
	}
}

func ensureParentDirs(nodes map[string]*vfs.Node, p string, mode fs.FileMode, owner, group string, mtime time.Time) {
	dir := path.Dir(p)
	if dir == "/" || dir == "." {
		return
	}
	if n := nodes[dir]; n != nil && n.Mode.IsDir() {
		return
	}
	ensureParentDirs(nodes, dir, mode, owner, group, mtime)
	nodes[dir] = &vfs.Node{
		Mode:  fs.ModeDir | mode.Perm(),
		Owner: owner,
		Group: group,
		MTime: mtime,
		Size:  512,
	}
}

func setFile(nodes map[string]*vfs.Node, p, content string, mode fs.FileMode, owner, group string, mtime time.Time) {
	ensureParentDirs(nodes, p, 0o755, "root", "sys", mtime)
	data := []byte(content)
	nodes[p] = &vfs.Node{
		Mode:  mode.Perm(),
		Owner: owner,
		Group: group,
		MTime: mtime,
		Data:  data,
		Size:  int64(len(data)),
	}
}

func setSymlink(nodes map[string]*vfs.Node, p, target string, mtime time.Time) {
	ensureParentDirs(nodes, p, 0o755, "root", "sys", mtime)
	nodes[p] = &vfs.Node{
		Mode:   fs.ModeSymlink | 0o777,
		Owner:  "root",
		Group:  "root",
		MTime:  mtime,
		Target: target,
		Size:   int64(len(target)),
	}
}
