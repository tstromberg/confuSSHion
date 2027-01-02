package nixos

import (
	"debug/elf"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const nixLoader = "/nix/store/0bxwvycymkb9jxjgn5n4aq0w5gic42cn-glibc-2.42/lib/ld-linux-x86-64.so.2"

const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 " +
	"ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good amd_lbr_v2 nopl xtopology nonstop_tsc " +
	"cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx " +
	"f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt " +
	"tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpuid_fault cpb cat_l3 cdp_l3 hw_pstate ssbd mba " +
	"perfmon_v2 ibrs ibpb stibp ibrs_enhanced vmmcall fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a " +
	"avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec " +
	"xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local user_shstk avx_vnni avx512_bf16 clzero irperf " +
	"xsaveerptr rdpru wbnoinvd cppc arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists " +
	"pausefilter pfthreshold avic v_vmsave_vmload vgif x2avic v_spec_ctrl vnmi avx512vbmi umip pku ospke avx512_vbmi2 " +
	"gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid bus_lock_detect movdiri movdir64b " +
	"overflow_recov succor smca fsrm avx512_vp2intersect flush_l1d amd_lbr_pmc_freeze"

type vfsHelper struct {
	nodes map[string]*vfs.Node
	now   time.Time
	elf   []byte
}

func (h *vfsHelper) ensureDir(p string, mode fs.FileMode, owner, group string) {
	p = path.Clean(p)
	if p == "/" {
		if h.nodes["/"] == nil {
			h.nodes["/"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: h.now, Size: 4096}
		}
		return
	}
	var missing []string
	for cur := p; cur != "/" && h.nodes[cur] == nil; cur = path.Dir(cur) {
		missing = append(missing, cur)
	}
	for _, d := range slices.Backward(missing) {
		m, ow, gr := fs.FileMode(0o755), "root", "root"
		if d == p {
			m, ow, gr = mode, owner, group
		}
		h.nodes[d] = &vfs.Node{Mode: fs.ModeDir | m, Owner: ow, Group: gr, MTime: h.now, Size: 4096}
	}
}

func (h *vfsHelper) putFile(p, body string, mode fs.FileMode, owner, group string) {
	h.ensureDir(path.Dir(p), 0o755, "root", "root")
	data := []byte(body)
	h.nodes[p] = &vfs.Node{
		Mode: mode, Owner: owner, Group: group, MTime: h.now,
		Data: data, Size: int64(len(data)),
	}
}

func (h *vfsHelper) putLink(p, target string) {
	h.ensureDir(path.Dir(p), 0o755, "root", "root")
	h.nodes[p] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", MTime: h.now,
		Target: target, Size: int64(len(target)),
	}
}

func (h *vfsHelper) putExec(p string) {
	if h.nodes[p] != nil {
		return
	}
	h.ensureDir(path.Dir(p), 0o755, "root", "root")
	image := linuxfs.Command(h.elf)
	image.Loader = nixLoader
	h.nodes[p] = image.Node(p, h.now)
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	elfHdr := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)
	h := &vfsHelper{nodes: nodes, now: e.BootTime, elf: elfHdr}
	h.ensureDir("/", 0o755, "root", "root")

	e.seedDirsAndDevices(h)
	e.seedNixStoreAndBinaries(h)
	e.seedEtcConfig(h)
	e.seedLogsAndHomes(h)
	e.seedProcAndSys(h)
	// Nix dates all of its store one second after the epoch.
	for p, n := range nodes {
		if strings.HasPrefix(p, "/nix/store/") {
			n.MTime = time.Unix(1, 0).UTC()
		}
		// A backup's name ends with its date, maybe followed by a word.
		if _, tail, ok := strings.Cut(p, ".bak-"); ok && strings.HasPrefix(p, "/etc/nixos/") {
			for word := range strings.SplitSeq(tail, "-") {
				if day, err := time.Parse("20060102", word); err == nil {
					n.MTime = day.Add(19*time.Hour + 42*time.Minute + 8*time.Second)
				}
			}
		}
	}
}

func (*Env) seedDirsAndDevices(vh *vfsHelper) {
	for _, d := range []struct {
		p     string
		owner string
		group string
		mode  fs.FileMode
	}{
		{"/bin", "root", "root", 0o755},
		{"/boot", "root", "root", 0o755},
		{"/boot/EFI/nixos", "root", "root", 0o755},
		{"/dev", "root", "root", 0o755},
		{"/dev/pts", "root", "root", 0o755},
		{"/dev/shm", "root", "root", fs.ModeSticky | 0o777},
		{"/dev/hugepages", "root", "root", 0o755},
		{"/dev/disk/by-id", "root", "root", 0o755},
		{"/dev/disk/by-uuid", "root", "root", 0o755},
		{"/etc", "root", "root", 0o755},
		{"/etc/nix", "root", "root", 0o755},
		{"/etc/nixos", "root", "root", 0o755},
		{"/etc/ssh", "root", "root", 0o755},
		{"/etc/ssl/certs", "root", "root", 0o755},
		{"/etc/systemd/system", "root", "root", 0o755},
		{"/etc/zrepl", "root", "root", 0o755},
		{"/etc/alloy", "root", "root", 0o755},
		{"/etc/zoneinfo/America", "root", "root", 0o755},
		{"/home", "root", "root", 0o755},
		{"/home/ops", "ops", "users", 0o750},
		{"/home/ops/.ssh", "ops", "users", 0o700},
		{"/home/deploy", "deploy", "users", 0o750},
		{"/home/deploy/.ssh", "deploy", "users", 0o700},
		{"/lib64", "root", "root", 0o755},
		{"/nix", "root", "root", 0o755},
		{"/nix/store", "root", "nixbld", 0o755},
		{"/nix/var/nix/profiles", "root", "root", 0o755},
		{"/nix/var/nix/gcroots", "root", "root", 0o755},
		{"/root", "root", "root", 0o700},
		{"/root/.ssh", "root", "root", 0o700},
		{"/run", "root", "root", 0o755},
		{"/run/keys", "root", "root", 0o750},
		{"/run/postgresql", "postgres", "postgres", 0o755},
		{"/run/wrappers", "root", "root", 0o755},
		{"/run/wrappers/wrappers.YIwUzLC98E", "root", "root", 0o755},
		{"/scratch", "root", "root", 0o755},
		{"/scratch/pgtemp", "postgres", "postgres", 0o750},
		{"/scratch/pgtemp/PG_18_202506291", "postgres", "postgres", 0o700},
		{"/scratch/probe", "postgres", "postgres", 0o700},
		{"/srv", "root", "root", 0o755},
		{"/tank", "root", "root", 0o755},
		{"/tmp", "root", "root", fs.ModeSticky | 0o777},
		{"/usr", "root", "root", 0o755},
		{"/usr/bin", "root", "root", 0o755},
		{"/var", "root", "root", 0o755},
		{"/var/lib/postgresql", "postgres", "postgres", 0o750},
		{"/var/lib/postgresql/18", "postgres", "postgres", 0o700},
		{"/var/lib/postgresql/18/base", "postgres", "postgres", 0o700},
		{"/var/lib/postgresql/18/global", "postgres", "postgres", 0o700},
		{"/var/lib/postgresql/wal", "postgres", "postgres", 0o700},
		{"/var/log", "root", "root", 0o755},
		{"/var/log/journal/3e27d4cbe35a4b7ca379ce05aa28bacb", "root", "root", 0o755},
		{"/var/log/private", "root", "root", 0o700},
		{"/var/tmp", "root", "root", fs.ModeSticky | 0o777},
	} {
		vh.ensureDir(d.p, d.mode, d.owner, d.group)
	}

	// Standard character devices.
	for _, dev := range []struct {
		p     string
		mode  fs.FileMode
		major int
		minor int
	}{
		{"/dev/null", 0o666, 1, 3},
		{"/dev/zero", 0o666, 1, 5},
		{"/dev/full", 0o666, 1, 7},
		{"/dev/random", 0o666, 1, 8},
		{"/dev/urandom", 0o666, 1, 9},
		{"/dev/tty", 0o666, 5, 0},
		{"/dev/console", 0o600, 5, 1},
		{"/dev/zfs", 0o666, 10, 249},
	} {
		vh.nodes[dev.p] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | dev.mode, Owner: "root", Group: "root",
			MTime: vh.now, Major: dev.major, Minor: dev.minor,
		}
	}

	// Block devices matching minas-tirith's 6 NVMe drives + optical drive.
	for _, b := range []struct {
		p     string
		major int
		minor int
	}{
		{"/dev/sr0", 11, 0},
		{"/dev/nvme0n1", 259, 0},
		{"/dev/nvme0n1p1", 259, 1},
		{"/dev/nvme0n1p2", 259, 2},
		{"/dev/nvme4n1", 259, 3},
		{"/dev/nvme4n1p1", 259, 4},
		{"/dev/nvme4n1p9", 259, 5},
		{"/dev/nvme3n1", 259, 6},
		{"/dev/nvme3n1p1", 259, 9},
		{"/dev/nvme3n1p9", 259, 10},
		{"/dev/nvme5n1", 259, 7},
		{"/dev/nvme5n1p1", 259, 12},
		{"/dev/nvme5n1p9", 259, 13},
		{"/dev/nvme1n1", 259, 8},
		{"/dev/nvme1n1p1", 259, 11},
		{"/dev/nvme1n1p9", 259, 14},
		{"/dev/nvme2n1", 259, 15},
		{"/dev/nvme2n1p1", 259, 16},
		{"/dev/nvme2n1p2", 259, 17},
		{"/dev/nvme2n1p3", 259, 18},
	} {
		vh.nodes[b.p] = &vfs.Node{
			Mode: fs.ModeDevice | 0o660, Owner: "root", Group: "disk",
			MTime: vh.now, Major: b.major, Minor: b.minor,
		}
	}
	vh.putLink("/dev/disk/by-uuid/11fe03b1-6483-4231-b75b-d58a5bcfbc8f", "../../nvme2n1p2")
	vh.putLink("/dev/disk/by-uuid/A2BE-DA6E", "../../nvme2n1p1")
	vh.putLink("/dev/disk/by-id/nvme-WD_BLACK_SN850X_HS_4000GB_25377E800565-part3", "../../nvme2n1p3")
	vh.putLink("/dev/disk/by-id/nvme-INTEL_SSDPED1D280GA_PHMB747200PK280CGN-part1", "../../nvme0n1p1")
	vh.putLink("/dev/disk/by-id/nvme-INTEL_SSDPED1D280GA_PHMB747200PK280CGN-part2", "../../nvme0n1p2")
}

func (*Env) seedNixStoreAndBinaries(vh *vfsHelper) {
	// Real NixOS /nix/store derivations for the core system closure.
	vh.ensureDir(currentSystemDrv+"/sw/bin", 0o755, "root", "root")
	vh.ensureDir(currentSystemDrv+"/sw/sbin", 0o755, "root", "root")
	vh.putLink(currentSystemDrv+"/systemd", systemdStoreDir)
	vh.putFile(currentSystemDrv+"/nixos-version", nixosVersion, 0o444, "root", "root")
	vh.putFile(currentSystemDrv+"/system", "x86_64-linux", 0o444, "root", "root")
	vh.putExec(currentSystemDrv + "/init")
	vh.putExec(bootSystemDrv + "/init")

	vh.putLink("/run/current-system", currentSystemDrv)
	vh.putLink("/run/booted-system", bootSystemDrv)
	vh.putLink("/run/wrappers/bin", "/run/wrappers/wrappers.YIwUzLC98E")

	// System generation profile links matching nixos-rebuild list-generations.
	for _, gen := range []struct {
		drv string
		num int
	}{
		{"/nix/store/avnbn8al72l6kjzlmrw0myhismidy8cc-nixos-system-minas-tirith-26.05.8639.c5c4a43b0e80", 28},
		{"/nix/store/6r1a5q08l8d25g32m2h5y0y6c3l9n1v0-nixos-system-minas-tirith-26.05.13627.c56a87d8e41c", 29},
		{"/nix/store/8k4n2m7x9p1q3r5t6v8w0y2z4b6c8d0f-nixos-system-minas-tirith-26.05.13627.c56a87d8e41c", 30},
		{bootSystemDrv, 31},
		{currentSystemDrv, 32},
	} {
		vh.ensureDir(gen.drv, 0o755, "root", "root")
		vh.putLink(fmt.Sprintf("/nix/var/nix/profiles/system-%d-link", gen.num), gen.drv)
	}
	vh.putLink("/nix/var/nix/profiles/system", "system-32-link")

	// Canonical store binaries.
	for _, p := range []string{
		bashStoreDir + "/bin/bash",
		coreutilsDir + "/bin/env",
		systemdStoreDir + "/lib/systemd/systemd",
		systemdStoreDir + "/lib/systemd/systemd-journald",
		systemdStoreDir + "/lib/systemd/systemd-udevd",
		systemdStoreDir + "/lib/systemd/systemd-logind",
		systemdStoreDir + "/lib/systemd/systemd-oomd",
		opensshStoreDir + "/bin/sshd",
		opensshStoreDir + "/bin/ssh",
		postgresStoreDir + "/bin/postgres",
		postgresStoreDir + "/bin/psql",
		zfsStoreDir + "/bin/zpool",
		zfsStoreDir + "/bin/zfs",
		zfsStoreDir + "/sbin/zed",
		zreplStoreDir + "/bin/zrepl",
		alloyStoreDir + "/bin/alloy",
	} {
		vh.putExec(p)
	}
	vh.putLink(bashStoreDir+"/bin/sh", "bash")

	// NixOS FHS minimalism: ONLY /bin/sh and /usr/bin/env exist in /bin and /usr/bin.
	vh.putLink("/bin/sh", bashStoreDir+"/bin/sh")
	vh.putLink("/usr/bin/env", coreutilsDir+"/bin/env")

	// /run/current-system/sw/bin symlinks for flagship store binaries.
	for _, link := range [][2]string{
		{"bash", bashStoreDir + "/bin/bash"},
		{"sh", bashStoreDir + "/bin/sh"},
		{"env", coreutilsDir + "/bin/env"},
		{"sshd", opensshStoreDir + "/bin/sshd"},
		{"ssh", opensshStoreDir + "/bin/ssh"},
		{"psql", postgresStoreDir + "/bin/psql"},
		{"zpool", zfsStoreDir + "/bin/zpool"},
		{"zfs", zfsStoreDir + "/bin/zfs"},
		{"zrepl", zreplStoreDir + "/bin/zrepl"},
		{"alloy", alloyStoreDir + "/bin/alloy"},
	} {
		vh.putLink(currentSystemDrv+"/sw/bin/"+link[0], link[1])
	}

	// Remaining tools in /run/current-system/sw/bin.
	for _, name := range []string{
		"ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "ln", "touch",
		"echo", "printf", "pwd", "uname", "arch", "hostname", "hostid", "nproc", "lscpu",
		"lsblk", "lspci", "free", "vmstat", "uptime", "dmesg", "ps", "top",
		"pgrep", "pkill", "killall", "pidof", "w", "who", "last", "lastlog", "id", "whoami",
		"logname", "groups", "getent", "df", "du", "mount", "umount", "findmnt", "stat",
		"dd", "tar", "gzip", "gunzip", "grep", "egrep", "fgrep", "sed", "awk", "gawk",
		"head", "tail", "wc", "sort", "uniq", "cut", "tr", "tty", "tee", "find", "xargs", "which",
		"printenv", "date", "sleep", "readlink", "basename", "dirname", "seq", "file",
		"strings", "true", "false", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum",
		"nohup", "setsid", "nice", "ionice", "timeout", "test", "[", "stdbuf", "screen", "tmux", "unzip", "chattr",
		"lsattr", "chroot", "init", "perl", "vi", "vim", "view", "rsync", "strace", "sensors",
		"nologin", "ip", "ifconfig", "ss", "netstat", "ping", "ping6", "traceroute", "traceroute6", "lsof",
		"fuser", "sysctl", "lsmod", "modprobe", "dmidecode", "fdisk", "blkid", "swapon",
		"smartctl", "nvme", "chronyc", "systemctl", "journalctl", "hostnamectl",
		"timedatectl", "loginctl", "systemd-detect-virt",
		"nix", "nixos-version", "nixos-rebuild", "nix-env", "nix-store", "nix-channel",
		"nix-collect-garbage", "nixos-help",
		"wget", "curl", "scp", "sftp", "nc", "telnet", "sudo", "doas", "su", "passwd", "chpasswd",
		"useradd", "usermod", "userdel", "groupadd", "groupdel", "gpasswd",
		"iptables", "ip6tables", "iptables-save", "ip6tables-save",
		"iptables-restore", "ip6tables-restore", "nft", "shutdown", "reboot", "halt", "poweroff",
	} {
		vh.putExec(currentSystemDrv + "/sw/bin/" + name)
	}

	// /run/wrappers/bin setuid wrappers.
	for _, w := range []string{"sudo", "doas", "su", "ping", "ping6", "mount", "umount", "passwd", "chsh", "newgrp"} {
		vh.putExec("/run/wrappers/wrappers.YIwUzLC98E/" + w)
		vh.nodes["/run/wrappers/wrappers.YIwUzLC98E/"+w].Mode = fs.ModeSetuid | 0o755
	}
}

func (e *Env) seedEtcConfig(h *vfsHelper) {
	h.putLink("/etc/localtime", "/etc/zoneinfo/America/New_York")
	h.putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644, "root", "root")
	h.putFile("/etc/machine-id", "3e27d4cbe35a4b7ca379ce05aa28bacb\n", 0o444, "root", "root")
	h.putFile("/etc/motd", minasTirithMOTD, 0o644, "root", "root")
	issue := fmt.Sprintf("\n<<< Welcome to NixOS %s (\\m) - \\l >>>\n\nRun 'nixos-help' for the NixOS manual.\n\n", nixosVersion)
	h.putFile("/etc/issue", issue, 0o644, "root", "root")
	h.putFile("/etc/os-release", `ANSI_COLOR="0;38;2;126;186;228"
BUG_REPORT_URL="https://github.com/NixOS/nixpkgs/issues"
BUILD_ID="`+nixosVersion+`"
CPE_NAME="cpe:/o:nixos:nixos:26.05"
DEFAULT_HOSTNAME=nixos
DOCUMENTATION_URL="https://nixos.org/learn.html"
HOME_URL="https://nixos.org/"
ID=nixos
ID_LIKE=""
IMAGE_ID=""
IMAGE_VERSION=""
LOGO="nix-snowflake"
NAME=NixOS
PRETTY_NAME="NixOS 26.05 (Yarara)"
SUPPORT_END="2026-12-31"
SUPPORT_URL="https://nixos.org/community.html"
VARIANT=""
VARIANT_ID=""
VENDOR_NAME=NixOS
VENDOR_URL="https://nixos.org/"
VERSION="26.05 (Yarara)"
VERSION_CODENAME=yarara
VERSION_ID="26.05"
`, 0o644, "root", "root")

	h.putFile("/etc/hosts", fmt.Sprintf(
		"127.0.0.1 localhost\n::1 localhost\n%s %s %s.%s\n10.9.8.3 gandalf gandalf.lan\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Hostname, e.Config.Domain,
	), 0o644, "root", "root")
	h.putFile("/etc/resolv.conf", "# Generated by NetworkManager\nsearch lan\nnameserver 10.9.8.1\n", 0o644, "root", "root")

	h.putFile("/etc/shells", "/run/current-system/sw/bin/bash\n"+
		"/run/current-system/sw/bin/sh\n"+
		bashStoreDir+"/bin/bash\n"+
		bashStoreDir+"/bin/sh\n"+
		"/bin/sh\n", 0o644, "root", "root")

	h.putFile("/etc/fstab", `# This is a generated file.  Do not edit!
#
# To make changes, edit the fileSystems and swapDevices NixOS options
# in your /etc/nixos/configuration.nix file.
#
# <file system> <mount point>   <type>  <options>       <dump>  <pass>

# Filesystems.
/dev/disk/by-uuid/11fe03b1-6483-4231-b75b-d58a5bcfbc8f / ext4 x-initrd.mount 0 1
/dev/disk/by-uuid/A2BE-DA6E /boot vfat fmask=0022,dmask=0022 0 2

# Swap devices.
/var/lib/swapfile none swap defaults
`, 0o644, "root", "root")

	e.seedNixOSConfig(h)
	e.seedAccounts(h)
}

func (e *Env) seedNixOSConfig(helper *vfsHelper) {
	//nolint:misspell // "substituters" is the exact nix.conf option name
	helper.putFile("/etc/nix/nix.conf", `# WARNING: this file is generated from the nix.* options in
# your NixOS configuration, typically
# /etc/nixos/configuration.nix.  Do not edit it!
allowed-users = *
auto-optimise-store = false
builders =
cores = 0
max-jobs = auto
require-sigs = true
sandbox = true
sandbox-fallback = false
substituters = https://cache.nixos.org/
system-features = nixos-test benchmark big-parallel kvm
trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=
trusted-substituters =
trusted-users = root
extra-sandbox-paths =
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/configuration.nix", `{ config, pkgs, ... }:
{
  imports = [
    ./hardware-configuration.nix
    ./database.nix
    ./host-mon.nix
    ./zfs-snap.nix
  ];

  networking.hostName = "`+e.Config.Hostname+`";
  networking.hostId = "3e27d4cb";
  networking.networkmanager.enable = true;
  time.timeZone = "America/New_York";

  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;
  boot.supportedFilesystems = [ "zfs" ];
  boot.kernelParams = [
    "transparent_hugepage=madvise"
    "hugepages=34000"
    "mitigations=off"
    "nohibernate"
  ];

  services.openssh.enable = true;
  services.chrony.enable = true;
  services.smartd.enable = true;
  virtualisation.docker.enable = true;
  security.doas.enable = true;
  security.sudo.enable = true;

  system.stateVersion = "26.05";
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/hardware-configuration.nix", `{ config, lib, modulesPath, ... }:
{
  imports = [ (modulesPath + "/installer/scan/not-detected.nix") ];
  boot.initrd.availableKernelModules = [ "nvme" "xhci_pci" "ahci" "usbhid" ];
  boot.kernelModules = [ "kvm-amd" ];
  fileSystems."/" = {
    device = "/dev/disk/by-uuid/11fe03b1-6483-4231-b75b-d58a5bcfbc8f";
    fsType = "ext4";
  };
  fileSystems."/boot" = {
    device = "/dev/disk/by-uuid/A2BE-DA6E";
    fsType = "vfat";
  };
  swapDevices = [ { device = "/var/lib/swapfile"; size = 32768; } ];
  nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
  hardware.cpu.amd.updateMicrocode = lib.mkDefault config.hardware.enableRedistributableFirmware;
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/database.nix", `{ pkgs, ... }:
{
  services.postgresql = {
    enable = true;
    package = pkgs.postgresql_18;
    dataDir = "/var/lib/postgresql/18";
    enableTCPIP = true;
    settings = {
      shared_buffers = "64GB";
      effective_cache_size = "180GB";
      huge_pages = "try";
      max_connections = 200;
      wal_level = "replica";
    };
  };
  services.redis.servers."" = {
    enable = true;
    bind = null;
    openFirewall = true;
  };
  services.zrepl = {
    enable = true;
    settings = {
      jobs = [ { name = "push_gandalf"; type = "push"; } ];
    };
  };
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/zfs-snap.nix", `{ ... }:
{
  systemd.timers.zfs-recursive-snap.wantedBy = [ "timers.target" ];
  services.zfs.autoScrub.enable = true;
  services.zfs.trim.enable = true;
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/host-mon.nix", `{ ... }:
{
  services.alloy.enable = true;
  services.prometheus.exporters.smartctl = {
    enable = true;
    listenAddress = "127.0.0.1";
    port = 9633;
  };
}
`, 0o644, "root", "root")

	helper.putFile("/etc/zrepl/zrepl.yml", `global:
  logging:
    - type: syslog
      format: human
      level: info
  monitoring:
    - type: prometheus
      listen: "127.0.0.1:9811"
jobs:
  - name: push_gandalf
    type: push
    connect:
      type: tcp
      address: "10.9.8.3:8888"
    filesystems:
      "tank/pgdata": true
      "tank/pgwal": true
`, 0o644, "root", "root")

	helper.putFile("/etc/ssh/sshd_config", `Port 22
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
PrintMotd yes
Subsystem sftp `+opensshStoreDir+`/libexec/sftp-server
`, 0o644, "root", "root")

	helper.putFile("/etc/doas.conf", "permit nopass :wheel as root\n", 0o600, "root", "root")
	helper.putFile("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\n", 0o440, "root", "root")
	helper.putFile("/etc/bashrc", "PS1='[\\u@\\h:\\w]\\$ '\n", 0o644, "root", "root")
	e.seedNixOSHistory(helper)
}

func (e *Env) seedNixOSHistory(helper *vfsHelper) {
	// Lived-in dated backups and runbook matching minas-tirith's /etc/nixos/.
	helper.putFile("/etc/nixos/configuration.nix.bak-pre-zfssnap-20260914", `# pre-zfssnap backup (2026-09-14)
{ config, pkgs, ... }:
{
  imports = [ ./hardware-configuration.nix ./database.nix ./host-mon.nix ];
  networking.hostName = "`+e.Config.Hostname+`";
  system.stateVersion = "26.05";
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/database.nix.bak-pre-gandalf-20261127", `# pre-gandalf zrepl cutover backup (2026-11-27)
{ pkgs, ... }:
{
  services.postgresql = {
    enable = true;
    package = pkgs.postgresql_18;
    dataDir = "/var/lib/postgresql/18";
  };
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/zfs-snap.nix.bak-20261111-enospc", `# prior retention policy before 2026-11-11 ENOSPC trim
{ ... }:
{
  # kept 96 hourly snapshots; trimmed to 24 + 7 daily after backfill spike
  services.zfs.autoScrub.enable = true;
}
`, 0o644, "root", "root")

	helper.putFile("/etc/nixos/MINAS_TIRITH.md", `# MINAS-TIRITH — Database & ZFS Storage Host Runbook

## Hardware
- CPU: AMD Ryzen 9 9950X3D2 (16C/32T, 192 MiB L3)
- Board: ASUS ProArt X870E-CREATOR WIFI (BIOS 2402)
- RAM: 256 GiB DDR5 ECC-capable (249 GiB usable, 34000 x 2 MiB hugepages reserved for PG18)
- NIC: enp12s0 Intel I226-V 2.5GbE (10.9.8.4/24, gw 10.9.8.1); enp13s0 10G AQC113 spare

## Storage Layout
- nvme2n1 (WD_BLACK SN850X 4TB): p1=/boot (vfat), p2=/ & /nix/store (ext4), p3=scratch (ZFS)
- nvme1n1, nvme3n1, nvme4n1, nvme5n1 (4x KIOXIA CD8 7.68TB): tank (2x2-way ZFS mirrors, 14.0T)
- nvme0n1 (Intel Optane 900P 280GB): p1=16G ZFS SLOG, p2=244.8G ZFS L2ARC for tank

## Datasets & PostgreSQL 18.7
- tank/pgdata  -> /var/lib/postgresql/18  (recordsize=8K, compression=lz4, logbias=throughput)
- tank/pgwal   -> /var/lib/postgresql/wal (recordsize=128K, compression=lz4, logbias=latency)
- scratch/pgtemp -> /scratch/pgtemp       (sync=disabled, PG temp_tablespaces)

## Replication & Observability
- zrepl push_gandalf replicates tank/pgdata and tank/pgwal every 15m -> 10.9.8.3:8888
- Grafana Alloy scrapes smartctl_exporter (127.0.0.1:9633) and zrepl (127.0.0.1:9811)
`, 0o644, "root", "root")

	helper.putFile("/etc/alloy/config.alloy", `prometheus.scrape "smartctl" {
  targets    = [{ "__address__" = "127.0.0.1:9633" }]
  forward_to = [prometheus.remote_write.local.receiver]
}

prometheus.scrape "zrepl" {
  targets    = [{ "__address__" = "127.0.0.1:9811" }]
  forward_to = [prometheus.remote_write.local.receiver]
}

prometheus.remote_write "local" {
  endpoint {
    url = "http://10.9.8.2:9090/api/v1/write"
  }
}
`, 0o644, "root", "root")
}

func (*Env) seedAccounts(h *vfsHelper) {
	h.putFile("/etc/passwd", `root:x:0:0:System administrator:/root:/run/current-system/sw/bin/bash
nscd:x:10:10:Name Service Cache Daemon:/var/empty:/run/current-system/sw/bin/nologin
messagebus:x:4:4:D-Bus system message bus daemon user:/run/dbus:/run/current-system/sw/bin/nologin
systemd-oom:x:996:996:systemd Userspace OOM Killer:/var/empty:/run/current-system/sw/bin/nologin
chrony:x:995:995:Chrony daemon user:/var/lib/chrony:/run/current-system/sw/bin/nologin
alloy:x:994:994:Grafana Alloy:/var/lib/alloy:/run/current-system/sw/bin/nologin
smartctl-exporter:x:993:993:Prometheus smartctl exporter:/var/empty:/run/current-system/sw/bin/nologin
redis:x:992:992:Redis database user:/var/empty:/run/current-system/sw/bin/nologin
postgres:x:71:71:PostgreSQL server user:/var/lib/postgresql:/run/current-system/sw/bin/nologin
nixbld1:x:30001:30000:Nix build user 1:/var/empty:/run/current-system/sw/bin/nologin
nobody:x:65534:65534:Unprivileged account:/var/empty:/run/current-system/sw/bin/nologin
ops:x:1000:100:Operations:/home/ops:/run/current-system/sw/bin/bash
deploy:x:1001:100:Deployment:/home/deploy:/run/current-system/sw/bin/bash
`, 0o644, "root", "root")

	h.putFile("/etc/group", `root:x:0:
wheel:x:1:ops
messagebus:x:4:
disk:x:6:
nscd:x:10:
postgres:x:71:
users:x:100:ops,deploy
redis:x:992:
alloy:x:994:
chrony:x:995:
nixbld:x:30000:nixbld1
nogroup:x:65534:
`, 0o644, "root", "root")

	h.putFile("/etc/shadow", `root:!:20419:0:99999:7:::
postgres:*:20419:0:99999:7:::
redis:*:20419:0:99999:7:::
nobody:*:20419:0:99999:7:::
ops:$y$j9T$minasOpsSalt01$kQ2mZ3vN1pL6rT4bC5dE7fG8hI9jK0lM1nO2pQ3rS4/:20419:0:99999:7:::
deploy:$y$j9T$minasDepSalt02$a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1/:20419:0:99999:7:::
`, 0o640, "root", "root")
}

func (e *Env) seedLogsAndHomes(h *vfsHelper) {
	ts := e.BootTime.In(estZone)
	fmtTS := func(d time.Duration) string { return ts.Add(d).Format("Jan _2 15:04:05") }
	host := e.Config.Hostname
	h.putFile("/var/log/zrepl.log", fmt.Sprintf(
		"%s %s systemd[1]: Reached target Multi-User System.\n"+
			"%s %s postgres[%d]: database system is ready to accept connections\n"+
			"%s %s zed[2332]: eid=148 class=scrub_finish pool='tank' errors=0\n"+
			"%s %s zfs-recursive-snap[41802]: created recursive snapshot tank@zrepl_20261207_150904_000\n"+
			"%s %s zrepl[518582]: job=push_gandalf fs=tank/pgdata step=1/1 bytes=6786048000 status=done -> 10.9.8.3:8888\n"+
			"%s %s zrepl[518582]: job=push_gandalf fs=tank/pgwal step=1/1 bytes=401408 status=done -> 10.9.8.3:8888\n"+
			"%s %s postgres[2631]: checkpoint complete: wrote 4182 buffers (2.5%%), wrote SLRU 0 buffers; 0 WAL file(s) added, 2 removed\n"+
			"%s %s smartd[2328]: Device: /dev/nvme4n1, temperature 50 Celsius, media errors 0\n"+
			"%s %s zfs-recursive-snap[42119]: created recursive snapshot tank@zrepl_20261207_152409_000\n"+
			"%s %s zrepl[518582]: job=push_gandalf fs=tank/pgdata step=1/1 bytes=2609192960 status=done -> 10.9.8.3:8888\n",
		fmtTS(8*time.Second), host,
		fmtTS(11*time.Second), host, pgPID,
		fmtTS(3*time.Hour), host,
		fmtTS(10*time.Hour), host,
		fmtTS(10*time.Hour+42*time.Second), host,
		fmtTS(10*time.Hour+45*time.Second), host,
		fmtTS(10*time.Hour+12*time.Minute), host,
		fmtTS(10*time.Hour+14*time.Minute), host,
		fmtTS(10*time.Hour+15*time.Minute), host,
		fmtTS(10*time.Hour+15*time.Minute+31*time.Second), host,
	), 0o644, "root", "root")

	// Authentic /var/log utmp/wtmp/journal placeholders and /scratch + PG data stubs.
	h.putFile("/var/log/lastlog.migrated", "", 0o664, "root", "root")
	h.putFile("/var/log/wtmp", "", 0o664, "root", "root")
	h.putFile("/var/log/btmp", "", 0o660, "root", "root")
	h.putFile("/var/log/lastlog", "", 0o664, "root", "root")
	h.putFile("/scratch/.wtest2", "", 0o644, "root", "root")
	h.putFile("/var/lib/postgresql/18/PG_VERSION", "18\n", 0o600, "postgres", "postgres")
	h.putFile("/var/lib/postgresql/18/postgresql.conf", `# NixOS-managed PostgreSQL 18.7 configuration
listen_addresses = '*'
port = 5432
max_connections = 200
shared_buffers = '64GB'
effective_cache_size = '180GB'
work_mem = '64MB'
maintenance_work_mem = '4GB'
huge_pages = 'try'
wal_level = 'replica'
temp_tablespaces = 'pgtemp'
`, 0o600, "postgres", "postgres")
	h.putFile("/var/lib/postgresql/18/pg_hba.conf", `# TYPE  DATABASE        USER            ADDRESS                 METHOD
local   all             all                                     peer
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             10.9.8.0/24             scram-sha-256
`, 0o600, "postgres", "postgres")
	h.putFile("/var/lib/postgresql/18/postmaster.pid", fmt.Sprintf(
		"%d\n/var/lib/postgresql/18\n%d\n5432\n/run/postgresql\n*\n",
		pgPID, e.BootTime.Unix(),
	), 0o600, "postgres", "postgres")
	h.nodes["/var/lib/swapfile"] = &vfs.Node{
		Mode: 0o600, Owner: "root", Group: "root", MTime: h.now, Size: swapTotalKB * 1024,
	}

	h.putFile("/home/ops/notes.md", `# minas-tirith maintenance notes
- NixOS 26.05 (Yarara), generation 32
- tank: 2x2-way KIOXIA CD8 7.68TB NVMe mirrors + Intel Optane 900P SLOG/L2ARC
- PostgreSQL 18.7: 64GB shared_buffers on 34000 hugepages, WAL on tank/pgwal
- zrepl pushes tank/pgdata + tank/pgwal to gandalf (10.9.8.3:8888)
`, 0o644, "ops", "users")
	h.putFile("/home/ops/.bashrc", "export EDITOR=vim\nalias ll='ls -alh'\nalias zst='zpool status'\n", 0o644, "ops", "users")
	h.putFile("/home/deploy/.bashrc", "export EDITOR=vim\nalias ll='ls -alh'\n", 0o644, "deploy", "users")
}

func (e *Env) seedProcAndSys(vh *vfsHelper) {
	var cpu strings.Builder
	for i := range cpuThreads {
		coreID := i % cpuCores
		fmt.Fprintf(&cpu,
			"processor\t: %d\nvendor_id\t: AuthenticAMD\ncpu family\t: 26\nmodel\t\t: 68\n"+
				"model name\t: %s\nstepping\t: 0\nmicrocode\t: 0xb404038\ncpu MHz\t\t: 5369.697\n"+
				"cache size\t: 1024 KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n"+
				"apicid\t\t: %d\ninitial apicid\t: %d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 16\n"+
				"wp\t\t: yes\nflags\t\t: %s\n"+
				"bugs\t\t: sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass srso spectre_v2_user tsa vmscape\n"+
				"bogomips\t: 8583.31\nTLB size\t: 192 4K pages\nclflush size\t: 64\ncache_alignment\t: 64\n"+
				"address sizes\t: 48 bits physical, 48 bits virtual\n"+
				"power management: ts ttp tm hwpstate cpb eff_freq_ro [13] [14]\n\n",
			i, cpuModelName, cpuThreads, coreID, cpuCores, i, i, cpuFlags,
		)
	}
	vh.putFile("/proc/cpuinfo", cpu.String(), 0o444, "root", "root")
	vh.putFile("/proc/version", kernelBuildLine+"\n", 0o444, "root", "root")
	vh.putFile("/proc/uptime", "912540.00 24631643.90\n", 0o444, "root", "root")
	vh.nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 27.0)
	vh.putFile("/proc/loadavg", "10.47 11.45 10.40 2/812 2137162\n", 0o444, "root", "root")
	vh.nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{10.47, 11.45, 10.40}, e.BootTime, 2, 812, 2137162)
	vh.putFile("/proc/meminfo", fmt.Sprintf(
		"MemTotal:       %d kB\nMemFree:         40366480 kB\nMemAvailable:    42601048 kB\n"+
			"Buffers:           260188 kB\nCached:            628888 kB\nSwapCached:             0 kB\n"+
			"Active:           1659212 kB\nInactive:          385556 kB\n"+
			"SwapTotal:       %d kB\nSwapFree:        %d kB\n"+
			"HugePages_Total:    %d\nHugePages_Free:       112\nHugePages_Rsvd:         0\n"+
			"HugePages_Surp:         0\nHugepagesize:        2048 kB\n",
		memTotalKB, swapTotalKB, swapFreeKB, hugePages,
	), 0o444, "root", "root")

	vh.putFile("/proc/mounts", nixosProcMounts(), 0o444, "root", "root")
	vh.putFile("/proc/partitions", nixosProcPartitions(), 0o444, "root", "root")
	vh.putFile("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"+
		"/var/lib/swapfile                       file\t\t33554428\t0\t\t-2\n", 0o444, "root", "root")
	vh.putFile("/proc/filesystems",
		"nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup2\n"+
			"nodev\tdevtmpfs\nnodev\tdevpts\nnodev\thugetlbfs\nnodev\tefivarfs\n"+
			"\text4\n\tvfat\n\tzfs\n", 0o444, "root", "root")
	vh.putFile("/proc/modules", nixosProcModules(), 0o444, "root", "root")

	// HugePages sysctl matches hugepages=34000 kernel parameter.
	vh.putFile("/proc/sys/vm/nr_hugepages", fmt.Sprintf("%d\n", hugePages), 0o644, "root", "root")

	// ZFS ARC kstat matching real minas-tirith workload.
	vh.putFile("/proc/spl/kstat/zfs/arcstats", `24 1 0x01 148 40256 7815886517 913759593147737
name                            type data
hits                            4    124860712186
iohits                          4    15192935
misses                          4    5789030816
demand_data_hits                4    52639594386
demand_data_iohits              4    10185847
demand_data_misses              4    3420652785
demand_metadata_hits            4    71320500204
demand_metadata_iohits          4    3225312
demand_metadata_misses          4    11846676
size                            4    136902082560
c_max                           4    137438953472
`, 0o444, "root", "root")

	// PCI sysfs entries for key devices (NVMe, NICs, GPUs).
	for _, pci := range []struct{ slot, vendor, device, class string }{
		{"0000:00:00.0", "0x1022", "0x14d8", "0x060000"},
		{"0000:01:00.0", "0x8086", "0x2700", "0x010802"},
		{"0000:02:00.0", "0x1e0f", "0x001f", "0x010802"},
		{"0000:03:00.0", "0x15b7", "0x5030", "0x010802"},
		{"0000:04:00.0", "0x1e0f", "0x001f", "0x010802"},
		{"0000:07:00.0", "0x1e0f", "0x001f", "0x010802"},
		{"0000:0a:00.0", "0x10de", "0x128b", "0x030000"},
		{"0000:0b:00.0", "0x17cb", "0x1107", "0x028000"},
		{"0000:0c:00.0", "0x8086", "0x125c", "0x020000"},
		{"0000:0d:00.0", "0x1d6a", "0x04c0", "0x020000"},
		{"0000:0e:00.0", "0x1e0f", "0x001f", "0x010802"},
		{"0000:7b:00.0", "0x1002", "0x13c0", "0x030000"},
	} {
		base := "/sys/bus/pci/devices/" + pci.slot
		vh.putFile(base+"/vendor", pci.vendor+"\n", 0o444, "root", "root")
		vh.putFile(base+"/device", pci.device+"\n", 0o444, "root", "root")
		vh.putFile(base+"/class", pci.class+"\n", 0o444, "root", "root")
	}

	linuxfs.Apply(vh.nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginNixOS,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Cmdline: `initrd=\EFI\nixos\7l6bh59q9avd16xlh4wgdy5fdwcy848w-initrd-linux-6.18.63-initrd.efi ` +
			"init=" + bootSystemDrv + "/init " +
			"transparent_hugepage=madvise hugepages=34000 mitigations=off nohibernate root=fstab loglevel=4 lsm=landlock,yama,bpf",
		CPUCores:      cpuThreads,
		ELFHeader:     vh.elf,
		InitComm:      "systemd",
		InitCmdline:   "/run/current-system/systemd/lib/systemd/systemd\x00--switched-root\x00--system\x00--deserialize=41\x00",
		InitExe:       systemdStoreDir + "/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "-bash\x00",
		SelfExe:       bashStoreDir + "/bin/bash",
		SelfPID:       1200,
		SelfPPID:      2566,
		SelfCgroup:    "0::/user.slice/user-1000.slice/session-14.scope",
		LibcPath:      "/nix/store/0bxwvycymkb9jxjgn5n4aq0w5gic42cn-glibc-2.42/lib/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "0",
		MaxMapCount:   "1048576",
		Interfaces: []linuxfs.NetInterface{
			{
				Name: "enp12s0", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: defaultNetmask,
				Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 2500,
			},
			{Name: "enp13s0", MAC: enp13s0MAC, OperState: "down", MTU: 1500},
			{Name: "wlp11s0", MAC: wlp11s0MAC, OperState: "down", MTU: 1500},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Port: 2375, UID: 0},
			{Port: 5432, UID: 71},
			{Port: 6379, UID: redisUID},
			{Port: 8888, UID: 0},
			{Addr: "127.0.0.1", Port: 9633, UID: 993},
			{Addr: "127.0.0.1", Port: 9811, UID: 0},
			{Addr: "127.0.0.1", Port: 12345, UID: 994},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "nvme0n1", Size: 547002288, Rotational: 0, Model: "INTEL SSDPED1D280GA"},
			{Name: "nvme1n1", Size: 15002931888, Rotational: 0, Model: "KIOXIA KCD8XRUG7T68"},
			{Name: "nvme2n1", Size: 7814037168, Rotational: 0, Model: "WD_BLACK SN850X HS 4000GB"},
			{Name: "nvme3n1", Size: 15002931888, Rotational: 0, Model: "KIOXIA KCD8XRUG7T68"},
			{Name: "nvme4n1", Size: 15002931888, Rotational: 0, Model: "KIOXIA KCD8XRUG7T68"},
			{Name: "nvme5n1", Size: 15002931888, Rotational: 0, Model: "KIOXIA KCD8XRUG7T68"},
		},
		CgroupV2: true,
		DMI: map[string]string{
			"sys_vendor":      "ASUS",
			"product_name":    "System Product Name",
			"product_version": "System Version",
			"bios_vendor":     "American Megatrends Inc.",
			"bios_version":    "2402",
			"bios_date":       "07/13/2026",
			"board_vendor":    "ASUSTeK COMPUTER INC.",
			"board_name":      "ProArt X870E-CREATOR WIFI",
			"chassis_vendor":  "Default string",
		},
	})
}

func nixosProcModules() string {
	return `zfs 7282688 9 - Live 0x0000000000000000
spl 155648 1 zfs, Live 0x0000000000000000
nvme 65536 12 - Live 0x0000000000000000
nvme_core 241664 13 nvme, Live 0x0000000000000000
igc 229376 0 - Live 0x0000000000000000
atlantic 245760 0 - Live 0x0000000000000000
ath12k 663552 0 - Live 0x0000000000000000
amdgpu 16068608 0 - Live 0x0000000000000000
nouveau 3833856 0 - Live 0x0000000000000000
nf_tables 393216 121 nft_compat, Live 0x0000000000000000
nft_compat 28672 9 - Live 0x0000000000000000
k10temp 16384 0 - Live 0x0000000000000000
ext4 1146880 1 - Live 0x0000000000000000
`
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil {
		return nil
	}
	groups := make(map[int]string)
	if gn := nodes["/etc/group"]; gn != nil {
		for line := range strings.SplitSeq(string(gn.Data), "\n") {
			f := strings.Split(strings.TrimSpace(line), ":")
			if len(f) >= 3 {
				if gid, err := strconv.Atoi(f[2]); err == nil {
					groups[gid] = f[0]
				}
			}
		}
	}
	var out []env.User
	for line := range strings.SplitSeq(string(n.Data), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		grp := groups[gid]
		if grp == "" {
			grp = f[0]
		}
		out = append(out, env.User{
			Name: f[0], Group: grp, GECOS: f[4], Home: f[5], Shell: f[6],
			UID: uid, GID: gid,
		})
	}
	return out
}
