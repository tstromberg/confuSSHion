package workstation

import (
	"encoding/binary"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func macho(cpu uint32, big, wide bool) []byte {
	b := make([]byte, 32)
	var order binary.ByteOrder = binary.LittleEndian
	if big {
		order = binary.BigEndian
	}
	magic := uint32(0xfeedface)
	if wide {
		magic = 0xfeedfacf
	}
	order.PutUint32(b, magic)
	order.PutUint32(b[4:], cpu)
	order.PutUint32(b[8:], 3)
	if cpu == 6 {
		order.PutUint32(b[8:], 1)
	}
	order.PutUint32(b[12:], 2)
	return b
}

func file(p, text string, age int) File {
	return File{Path: p, Text: text, Age: time.Duration(age) * 24 * time.Hour}
}

func userFile(p, text string, age int) File {
	f := file(p, text, age)
	f.Owner = "mara"
	f.Mode = 0o640
	return f
}

// MacOS describes a Monterey Mac mini retained for scanner and print automation.
func MacOS() Profile {
	return Profile{
		Name:     "macos",
		Bash:     shell.BashInfo{Version: "3.2.57", MachType: "x86_64-apple-darwin21"},
		Display:  "macOS Monterey 12.7.6 (21H1320), Mac mini (Late 2012)",
		Hostname: "studio-mini",
		Domain:   "studio.lan",
		IPv4:     "10.12.7.26",
		Gateway:  "10.12.7.1",

		Arch:    "x86_64",
		Sysname: "Darwin",
		Release: "21.6.0",
		Version: "Darwin Kernel Version 21.6.0: Mon Jun 24 00:56:10 PDT 2024; root:xnu-8020.240.18.709.2~1/RELEASE_X86_64",

		Shell:    "/bin/bash",
		RootHome: "/var/root",
		UserHome: "/Users/mara",
		User:     "mara",
		Group:    "staff",
		UID:      501,
		GID:      20,
		MemoryMB: 8192,
		CPUs:     8,
		CPU:      0x1000007,
		Header: macho(0x1000007,
			false,
			true),

		MAC: "a8:20:66:31:7c:92", Interface: "en0", SSHBanner: "SSH-2.0-OpenSSH_8.6", BootAge: 28*24*time.Hour + 7*time.Hour,
		ReleaseDate: time.Date(2024, time.June, 24, 7, 56, 10, 0, time.UTC),
		Telnet:      true,
		Mounts: `/dev/disk1s5s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
/dev/disk1s1 on /System/Volumes/Data (apfs, local, journaled, nobrowse)
`,
		DF: `Filesystem    512-blocks      Used Available Capacity iused      ifree %iused  Mounted on
/dev/disk1s5s1  976490576  29991520 312482368    9%  502118 1562411840    0%   /
/dev/disk1s1    976490576 610331648 312482368   67% 1254402 1562411840    0%   /System/Volumes/Data
`,
		Hardware: `Hardware:

    Hardware Overview:

      Model Name: Mac mini
      Model Identifier: Macmini6,2
      Processor Name: Quad-Core Intel Core i7
      Processor Speed: 2.3 GHz
      Number of Processors: 1
      Total Number of Cores: 4
      L2 Cache (per Core): 256 KB
      L3 Cache: 6 MB
      Hyper-Threading Technology: Enabled
      Memory: 8 GB
      Serial Number (system): C07KT31MDWYN
`,
		Native: map[string]string{
			"/usr/bin/sw_vers":          "sw_vers",
			"/usr/sbin/sysctl":          "sysctl",
			"/usr/sbin/system_profiler": "system_profiler",
			"/usr/sbin/diskutil":        "diskutil",
			"/bin/launchctl":            "launchctl",
			"/usr/bin/dscl":             "dscl",
			"/usr/bin/defaults":         "defaults",
			"/usr/bin/plutil":           "plutil",
			"/usr/bin/xcode-select":     "xcode-select",
			"/usr/bin/csrutil":          "csrutil",
			"/usr/bin/arch":             "arch",
			"/usr/bin/hostinfo":         "hostinfo",
			"/usr/bin/ditto":            "ditto",
			"/usr/bin/sudo":             "sudo",
		},

		Processes: []Process{
			{PID: 1, PPID: 0, User: "root", TTY: "??", Command: "/sbin/launchd", Ports: nil},
			{PID: 92, PPID: 1, User: "root", TTY: "??", Command: "/usr/sbin/syslogd", Ports: nil},
			{PID: 115, PPID: 1, User: "root", TTY: "??", Command: "/usr/libexec/opendirectoryd", Ports: nil},
			{PID: 143, PPID: 1, User: "_mdnsresponder", TTY: "??", Command: "/usr/sbin/mDNSResponder", Ports: nil},
			{PID: 206, PPID: 1, User: "root", TTY: "??", Command: "/usr/libexec/sshd-keygen-wrapper", Ports: []int{22}},
			{PID: 309, PPID: 1, User: "mara", TTY: "console", Command: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", Ports: nil},
			{PID: 411, PPID: 1, User: "mara", TTY: "??", Command: "/bin/bash /Users/mara/bin/archive-scan.sh", Ports: nil},
		},

		Files: []File{
			file("/System/Library/CoreServices/SystemVersion.plist", `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>ProductName</key>
<string>macOS</string>
<key>ProductVersion</key>
<string>12.7.6</string>
<key>ProductBuildVersion</key>
<string>21H1320</string>
</dict>
</plist>
`, 410),
			file("/Library/LaunchDaemons/local.studio.scanarchive.plist", `<?xml version="1.0"?>
<plist version="1.0">
<dict>
<key>Label</key>
<string>local.studio.scanarchive</string>
<key>UserName</key>
<string>mara</string>
<key>ProgramArguments</key>
<array>
<string>/bin/bash</string>
<string>/Users/mara/bin/archive-scan.sh</string>
</array>
<key>StartInterval</key>
<integer>900</integer>
<key>StandardOutPath</key>
<string>/Users/mara/Library/Logs/scanarchive.log</string>
</dict>
</plist>
`, 183),
			file("/Library/Preferences/SystemConfiguration/preferences.plist",
				`<?xml version="1.0"?>
<plist version="1.0">
<dict>
<key>System</key>
<dict>
<key>System</key>
<dict>
<key>ComputerName</key>
<string>@HOST@</string>
</dict>
</dict>
</dict>
</plist>
`, 215),
			file("/var/db/dslocal/nodes/Default/users/mara.plist",
				`<?xml version="1.0"?>
<plist version="1.0">
<dict>
<key>name</key>
<array>
<string>mara</string>
</array>
<key>uid</key>
<array>
<string>501</string>
</array>
<key>gid</key>
<array>
<string>20</string>
</array>
<key>home</key>
<array>
<string>/Users/mara</string>
</array>
<key>shell</key>
<array>
<string>/bin/bash</string>
</array>
</dict>
</plist>
`, 208),
			userFile("/Users/mara/.bash_profile", `export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
# Epson scan workflow still needs this Intel mini. Remote jobs deliberately use bash.
alias ll='ls -la'
`, 92),
			userFile("/Users/mara/.bash_history", `sw_vers
launchctl list | grep scanarchive
du -sh ~/Pictures/Scans
tail -20 ~/Library/Logs/scanarchive.log
rsync -av ~/Pictures/Scans/ nas01:/volume1/studio/scans/
`, 1),
			userFile("/Users/mara/Documents/Studio/Scanner-maintenance.txt", `Epson V850 / SilverFast 8.8
Keep Monterey for the signed scanner driver. Do not enable automatic OS upgrades.
Archive target nas01:/volume1/studio/scans; verify TIFF checksums before removing local copies.
`, 34),
			{
				Path:  "/Users/mara/bin/archive-scan.sh",
				Owner: "mara",
				Mode:  0o755,
				Age:   61 * 24 * time.Hour,
				Text:  "#!/bin/bash\nset -eu\n/usr/bin/rsync -a \"$HOME/Pictures/Scans/\" nas01:/volume1/studio/scans/\n",
			},

			userFile("/Users/mara/Library/Logs/scanarchive.log", `scanarchive: 184 TIFF files verified; 0 errors
scanarchive: nas01 temporarily unavailable; retry on next interval
scanarchive: transfer complete, 12 files, 287641903 bytes
`, 1),
			userFile("/Users/mara/Pictures/Scans/2024-11-portraits/manifest.sha256",
				"ee6f46378e7b8eb6a765c0d1f114d90ecb8a586c50e925966fd08ac761f137c9  contact-sheet.tif\n", 11),

			file("/var/log/install.log", "softwareupdated: Installed macOS Monterey 12.7.6 (21H1320)\ninstaller: The install was successful.\n", 410),
			file("/var/log/system.log", "@HOST@ newsyslog[181]: logfile turned over\n@HOST@ backupd[282]: Backup completed successfully.\n", 1),
			file("/etc/ssh/sshd_config",
				"Include /etc/ssh/sshd_config.d/*\nAuthorizedKeysFile .ssh/authorized_keys\nSubsystem sftp /usr/libexec/sftp-server\n",
				208),
		},
	}
}

// Rhapsody describes DR2 Intel, retained for a Yellow Box/WebObjects port.
func Rhapsody() Profile {
	return Profile{
		Name:     "rhapsody",
		Display:  "Apple Rhapsody Developer Release 2 (5.1), Intel",
		Hostname: "yellowbox",
		Domain:   "lab.lan",
		IPv4:     "10.51.0.18",
		Gateway:  "10.51.0.1",
		Arch:     "i386",
		Sysname:  "Rhapsody",
		Release:  "5.1",

		Version: "Rhapsody Operating System Release 5.1: Fri Apr 17 13:07:52 PDT 1998; " +
			"root(rcbuilder):Objects/kernel-105.6.obj~2/RELEASE_I386 Copyright (c) 1988-1995,1997 Apple Computer, " +
			"Inc. All Rights Reserved.",
		Shell:    "/bin/sh",
		RootHome: "/var/root",
		UserHome: "/Users/mara",
		User:     "mara",
		Group:    "staff",
		UID:      100,
		GID:      20,
		MemoryMB: 128,
		CPUs:     1,
		CPU:      7,
		Header: macho(7,
			false,
			false),
		MAC:         "00:a0:24:71:35:19",
		Interface:   "en0",
		SSHBanner:   "SSH-2.0-OpenSSH_3.8.1p1",
		Telnet:      true,
		BootAge:     67*24*time.Hour + 11*time.Hour,
		ReleaseDate: time.Date(1998, time.April, 17, 20, 7, 52, 0, time.UTC),

		Mounts: "/dev/sd0a on / (local)\n/dev/sd0b on /private/var (local)\n", DF: `Filesystem   512-blocks      Used     Avail Capacity  Mounted on
/dev/sd0a      4096000   2389120   1506880    61%    /
/dev/sd0b      1024000    276480    696320    28%    /private/var
`,
		Hardware: `Mach kernel version:
	Rhapsody Operating System Release 5.1: Fri Apr 17 13:07:52 PDT 1998; root(rcbuilder):Objects/kernel-105.6.obj~2/RELEASE_I386
Kernel configured for a single processor only.
1 processor is physically available.
Processor type: i386 (Pentium)
Primary memory available: 128.00 megabytes.
`,
		Native: map[string]string{
			"/usr/bin/hostinfo":  "hostinfo",
			"/usr/bin/arch":      "arch",
			"/usr/bin/niutil":    "niutil",
			"/usr/bin/nidump":    "nidump",
			"/usr/sbin/nidomain": "nidomain",
			"/usr/bin/defaults":  "defaults",
			"/usr/bin/sw_vers":   "sw_vers",
		},

		Processes: []Process{
			{PID: 1, PPID: 0, User: "root", TTY: "??", Command: "/sbin/mach_init", Ports: nil},
			{PID: 42, PPID: 1, User: "root", TTY: "??", Command: "/usr/sbin/netinfod local", Ports: nil},
			{PID: 51, PPID: 1, User: "root", TTY: "??", Command: "/usr/sbin/lookupd", Ports: nil},
			{PID: 67, PPID: 1, User: "root", TTY: "??", Command: "/usr/sbin/inetd", Ports: []int{23}},
			{PID: 91, PPID: 1, User: "root", TTY: "??", Command: "/usr/local/sbin/sshd", Ports: []int{22}},
			{PID: 148, PPID: 1, User: "mara", TTY: "console", Command: "/System/Applications/Workspace.app/Workspace", Ports: nil},
		},

		Files: []File{
			file("/etc/hostconfig", "HOSTNAME=@HOST@\nROUTER=@GATEWAY@\nNETSERVER=-YES-\nCONFIGSERVER=-NO-\nTIMESYNC=-YES-\n", 211),
			file("/etc/fstab", "/dev/sd0a / ufs rw 1 1\n/dev/sd0b /private/var ufs rw 1 2\n", 211),
			file("/etc/iftab", "en0 inet @IP@ netmask 255.255.255.0\n", 211),
			file("/etc/inetd.conf", "telnet stream tcp nowait root /usr/libexec/telnetd telnetd\n", 211),
			file("/System/Library/CoreServices/SystemVersion.plist", "{ ProductName = Rhapsody; ProductVersion = 5.1; }\n", 700),
			file("/etc/netinfo/local.nidb/README",
				"NetInfo local domain database. Use niutil/nidump; do not edit database files while netinfod is running.\n",
				100),

			userFile("/Users/mara/.profile", `PATH=/bin:/usr/bin:/usr/sbin:/usr/local/bin; export PATH
NEXT_ROOT=/; export NEXT_ROOT
# Use Bourne shell for the nightly compatibility build.
`, 80),
			userFile("/Users/mara/.sh_history", `hostinfo
niutil -list . /users
cd /Local/Developer/Projects/InvoiceViewer
make clean all
tail /var/log/system.log
`, 1),
			userFile("/Local/Developer/Projects/InvoiceViewer/Makefile",
				"APP_NAME=InvoiceViewer\nOBJC_FILES=AppController.m\ninclude $(NEXT_ROOT)/System/Developer/Makefiles/app.make\n", 84),

			userFile("/Local/Developer/Projects/InvoiceViewer/AppController.m", `#import <AppKit/AppKit.h>
@interface AppController : NSObject
- (void)applicationDidFinishLaunching:(NSNotification *)notification;
@end
`, 11),
			userFile("/Local/Developer/Projects/InvoiceViewer/PORTING", `DR2 Intel testing station. Blue Box is not available on the Intel build.
Audit Foundation string conversions before moving the accounting client from OPENSTEP.
Keep the source archive on nas01:/exports/yellowbox.
`, 16),
			file("/var/log/system.log", `@HOST@ netinfod[42]: serving domain local
@HOST@ lookupd[51]: configuration loaded
@HOST@ cron[70]: nightly InvoiceViewer build complete
`, 1),
			file("/usr/local/etc/sshd_config", "Port 22\nProtocol 2\n# Local OpenSSH port; remote automation accounts use /bin/sh.\n", 82),
			file("/System/Applications/Workspace.app/Resources/Info.plist", "{ NSExecutable = Workspace; NSPrincipalClass = NSApplication; }\n", 700),
		},
	}
}

// NeXTSTEP describes the 33MHz 68040 NeXTstation Turbo running NEXTSTEP 3.3.
func NeXTSTEP() Profile {
	return Profile{
		Name:     "nextstep",
		Display:  "NeXTSTEP 3.3, NeXTstation Turbo (MC68040)",
		Hostname: "slab",
		Domain:   "design.lan",
		IPv4:     "10.33.0.40",
		Gateway:  "10.33.0.1",
		Arch:     "m68k",
		Sysname:  "NEXTSTEP",
		Release:  "3.3",
		Version:  "NeXT Mach 3.3: Mon Oct 24 13:56:37 PDT 1994; root(rcbuilder):mk-171.9.obj~2/RC_m68k/RELEASE_M68K",

		Shell:    "/bin/sh",
		RootHome: "/",
		UserHome: "/Users/mara",
		User:     "mara",
		Group:    "staff",
		UID:      100,
		GID:      20,
		MemoryMB: 64,
		CPUs:     1,
		CPU:      6,
		Header: macho(6,
			true,
			false),
		MAC:         "00:00:0f:18:93:44",
		Interface:   "en0",
		SSHBanner:   "SSH-2.0-OpenSSH_3.8.1p1",
		Telnet:      true,
		BootAge:     111*24*time.Hour + 17*time.Hour,
		ReleaseDate: time.Date(1994, time.October, 24, 20, 56, 37, 0, time.UTC),

		Mounts: "/dev/sd0a on / (local)\n/dev/sd1a on /Projects (local)\n", DF: `Filesystem    kbytes     used    avail capacity  Mounted on
/dev/sd0a     991744   681472   211096    76%    /
/dev/sd1a    1983488  1126400   658739    63%    /Projects
`,
		Hardware: `Mach kernel version:
	NeXT Mach 3.3: Mon Oct 24 13:56:37 PDT 1994; root(rcbuilder):mk-171.9.obj~2/RC_m68k/RELEASE_M68K

Kernel configured for a single processor only.
1 processor is physically available.
Processor type: MC680x0 (68040)
Processor speed: 33 MHz
Processor active: 0
System type: 5
Board revision: 0xf
Primary memory available: 64.00 megabytes.
Default processor set: 32 tasks, 57 threads, 1 processors
Load average: 0.08, Mach factor: 0.92
`,
		Native: map[string]string{
			"/usr/bin/hostinfo":    "hostinfo",
			"/usr/bin/arch":        "arch",
			"/usr/bin/niutil":      "niutil",
			"/usr/bin/nidump":      "nidump",
			"/usr/etc/nidomain":    "nidomain",
			"/usr/bin/defaults":    "defaults",
			"/usr/local/bin/uname": "uname",
		},

		Processes: []Process{
			{PID: 1, PPID: 0, User: "root", TTY: "??", Command: "/etc/mach_init", Ports: nil},
			{PID: 23, PPID: 1, User: "root", TTY: "??", Command: "/usr/etc/netinfod local", Ports: nil},
			{PID: 29, PPID: 1, User: "root", TTY: "??", Command: "/usr/etc/lookupd", Ports: nil},
			{PID: 36, PPID: 1, User: "root", TTY: "??", Command: "/usr/etc/inetd", Ports: []int{23}},
			{PID: 44, PPID: 1, User: "root", TTY: "??", Command: "/usr/lib/NextPrinter/npd", Ports: nil},
			{PID: 63, PPID: 1, User: "root", TTY: "??", Command: "/usr/local/sbin/sshd", Ports: []int{22}},
			{PID: 112, PPID: 1, User: "mara", TTY: "console", Command: "/usr/lib/NextStep/WindowServer", Ports: nil},
			{PID: 117, PPID: 1, User: "mara", TTY: "console", Command: "/usr/lib/NextStep/Workspace.app/Workspace", Ports: nil},
		},

		Files: []File{
			file("/etc/hostconfig", "HOSTNAME=@HOST@\nROUTER=@GATEWAY@\nIPNETMASK=255.255.255.0\nNETSERVER=-YES-\nCONFIGSERVER=-NO-\n", 200),
			file("/etc/fstab", "/dev/sd0a / 4.3 rw,noquota 0 1\n/dev/sd1a /Projects 4.3 rw,noquota 0 2\n", 200),
			file("/etc/iftab", "en0 inet @IP@ netmask 255.255.255.0\n", 200),
			file("/etc/inetd.conf", "telnet stream tcp nowait root /usr/etc/telnetd telnetd\n", 200),
			file("/etc/printcap", "np|NeXT Laser Printer:\\\n\t:lp=/dev/np0:sd=/usr/spool/NeXT/np:lf=/usr/adm/np.log:\n", 190),
			file("/etc/netinfo/local.nidb/README",
				"NetInfo local domain database. Use niutil/nidump; do not edit database files while netinfod is running.\n",
				190),
			file("/etc/rc.local", "# Local compatibility ports; remote maintenance deliberately uses Bourne shell.\n/usr/local/sbin/sshd\n", 124),
			userFile("/Users/mara/.profile", "PATH=/bin:/usr/bin:/usr/ucb:/usr/etc:/usr/local/bin; export PATH\nPRINTER=np; export PRINTER\n", 90),
			userFile("/Users/mara/.sh_history", "hostinfo\nniutil -read . /machines/slab\ncd /Projects/Letterpress\nmake\nlpq -Pnp\n", 1),
			userFile("/Projects/Letterpress/Makefile",
				"APP=Letterpress\nSOURCES=main.m Document.m\nall:\n\tcc -o $(APP) $(SOURCES) -lNeXT_s -lsys_s\n", 152),

			userFile("/Projects/Letterpress/Document.m",
				"#import <appkit/appkit.h>\n@interface Document : Object\n{ id text; id window; }\n- save:sender;\n@end\n", 19),

			userFile("/Projects/Letterpress/README", `Client archive station; keep the 68040 build for the original typesetting workflow.
Proofs use the NeXT 400 dpi laser printer. Approved EPS art lives in /Projects/Letterpress/Art.
`, 128),
			userFile("/Projects/Letterpress/Art/imprint.eps", `%!PS-Adobe-3.0 EPSF-3.0
%%BoundingBox: 0 0 144 36
/Helvetica findfont 18 scalefont setfont 12 12 moveto (LETTERPRESS) show
showpage
`, 18),
			file("/usr/adm/messages",
				"@HOST@ netinfod[23]: serving domain local\n@HOST@ npd[44]: printer ready\n@HOST@ cron: archive completed to nas01\n",
				1),

			file("/usr/adm/np.log", "npd: printed Letterpress proof, 4 pages\nnpd: manual feed paper requested\nnpd: job complete\n", 1),
			file("/usr/local/etc/ports.txt", `Locally built compatibility tools: OpenSSH 3.8.1p1, GNU Wget 1.9.1, uname.
These are maintenance additions, not NEXTSTEP distribution tools.
`, 124),
			file("/NextApps/Terminal.app/Terminal", "Terminal application bundle\n", 800),
			file("/NextDeveloper/Apps/ProjectBuilder.app/README", "Project Builder for NEXTSTEP 3.3\n", 800),
		},
	}
}

// IRIX describes an O2 R5000 with the final 6.5 feature overlay.
func IRIX() Profile {
	header := make([]byte, 52)
	copy(header, "\x7fELF\x01\x02\x01")
	binary.BigEndian.PutUint16(header[16:], 2)
	binary.BigEndian.PutUint16(header[18:], 8)
	binary.BigEndian.PutUint32(header[20:], 1)
	return Profile{
		Name:        "irix",
		Display:     "SGI IRIX 6.5.30f, O2 R5000SC (IP32)",
		Hostname:    "o2-edit",
		Domain:      "post.lan",
		IPv4:        "10.65.30.32",
		Gateway:     "10.65.30.1",
		Arch:        "mips",
		Machine:     "IP32",
		Sysname:     "IRIX",
		Release:     "6.5",
		Version:     "04100803",
		Shell:       "/bin/sh",
		RootHome:    "/",
		UserHome:    "/usr/people/mara",
		User:        "mara",
		Group:       "users",
		UID:         1000,
		GID:         20,
		MemoryMB:    256,
		CPUs:        1,
		CPU:         8,
		Header:      header,
		MAC:         "08:00:69:12:8e:44",
		Interface:   "ec0",
		SSHBanner:   "SSH-2.0-OpenSSH_3.7.1p2",
		Telnet:      true,
		BootAge:     93*24*time.Hour + 6*time.Hour,
		ReleaseDate: time.Date(2006, time.April, 10, 8, 3, 0, 0, time.UTC),
		// IRIX keeps DES hashes in /etc/passwd unless pwconv made a shadow.
		Passwords: map[string]string{"root": "Xq7mWb2Lr9TzE", "mara": "Jd4nKe8Pv1sQc"},

		Mounts: "/dev/root on / type xfs (rw,raw=/dev/rroot)\n/dev/dsk/dks0d2s0 on /shots type xfs (rw)\n",
		DF: `Filesystem             Type  kbytes     use    avail %use Mounted on
/dev/root              xfs   8667136  4214784 4452352  49  /
/dev/dsk/dks0d2s0       xfs  17334272 12282880 5051392  71  /shots
`,
		Hardware: `1 200 MHZ IP32 Processor
CPU: MIPS R5000 Processor Chip Revision: 2.1
FPU: MIPS R5000 Floating Point Coprocessor Revision: 1.0
Main memory size: 256 Mbytes
Instruction cache size: 32 Kbytes
Data cache size: 32 Kbytes
Secondary unified instruction/data cache size: 1 Mbyte
Integral SCSI controller 0: Version ADAPTEC 7880
  Disk drive: unit 1 on SCSI controller 0
  Disk drive: unit 2 on SCSI controller 0
Integral SCSI controller 1: Version ADAPTEC 7880
Integral Ethernet: ec0, version 1
Graphics board: CRM
Integral Audio: version A3 revision 0
Video: MVP unit 0 version 1.4
`,
		Native: map[string]string{
			"/sbin/hinv":          "hinv",
			"/usr/sbin/versions":  "versions",
			"/sbin/chkconfig":     "chkconfig",
			"/usr/etc/nvram":      "nvram",
			"/usr/gfx/gfxinfo":    "gfxinfo",
			"/sbin/sysinfo":       "sysinfo",
			"/usr/sbin/gr_osview": "gr_osview",
			"/usr/bsd/hostid":     "hostid",
			"/usr/bsd/hostname":   "hostname",
		},

		Processes: []Process{
			{PID: 1, PPID: 0, User: "root", TTY: "?", Command: "/etc/init", Ports: nil},
			{PID: 43, PPID: 1, User: "root", TTY: "?", Command: "/usr/etc/syslogd", Ports: nil},
			{PID: 51, PPID: 1, User: "root", TTY: "?", Command: "/usr/etc/inetd", Ports: []int{23}},
			{PID: 66, PPID: 1, User: "root", TTY: "?", Command: "/usr/etc/portmap", Ports: []int{111}},
			{PID: 82, PPID: 1, User: "root", TTY: "?", Command: "/usr/etc/cron", Ports: nil},
			{PID: 118, PPID: 1, User: "root", TTY: "?", Command: "/usr/freeware/sbin/sshd", Ports: []int{22}},
			{PID: 171, PPID: 1, User: "root", TTY: "?", Command: "/usr/gfx/Xsgi :0", Ports: nil},
			{PID: 195, PPID: 1, User: "mara", TTY: "console", Command: "/usr/bin/X11/4Dwm", Ports: nil},
		},

		Files: []File{
			file("/etc/sys_id",
				"@HOST@\n",
				216),
			file("/etc/fstab",
				"/dev/root / xfs rw,raw=/dev/rroot 0 0\n/dev/dsk/dks0d2s0 /shots xfs rw 0 0\n",
				216),
			file("/etc/config/netif.options",
				"if1name=ec0\nif1addr=@IP@\n",
				216),
			file("/etc/config/static-route.options",
				"$ROUTE $QUIET add net default @GATEWAY@\n",
				216),

			file("/etc/hosts.equiv", "# No workstation-wide rsh trust; use SSH for maintenance.\n", 122),
			file("/etc/inetd.conf", "telnet stream tcp nowait root /usr/etc/telnetd telnetd\n", 216),
			file("/etc/config/network",
				"on\n",
				216),
			file("/etc/config/sshd",
				"on\n",
				216),
			file("/etc/config/nfs",
				"on\n",
				216),
			file("/etc/config/desktop",
				"on\n",
				216),
			file("/etc/config/yp",
				"off\n",
				216),

			file("/var/adm/SYSLOG", `@HOST@ syslogd: restart
@HOST@ unix: IRIX Release 6.5 IP32
@HOST@ cron: nightly /shots verification complete
@HOST@ unix: ec0: link up, 100Mbps, full-duplex
`, 1),
			file("/var/inst/README",
				"Software inventory is maintained by inst and versions. Last overlay installation: IRIX 6.5.30f.\n", 215),
			userFile("/usr/people/mara/.profile", `PATH=/usr/bsd:/bin:/usr/bin:/usr/sbin:/usr/freeware/bin; export PATH
DISPLAY=:0.0; export DISPLAY
# Bourne shell is used for remote batch jobs; the desktop still runs 4Dwm.
`, 90),
			userFile("/usr/people/mara/.sh_history",
				"hinv\nuname -R\nversions -b eoe.sw.base\ncd /shots/ident_07\ndu -sk frames\n/usr/gfx/gfxinfo\n", 1),

			userFile("/shots/ident_07/README", `PAL ident recovery project. Source frames are 720x576, 25 fps, uncompressed SGI RGB.
Keep the original .rgb sequence; conversion copies go to nas01:/exports/post/ident_07.
Audio reference: 48 kHz stereo.
`, 31),
			userFile("/shots/ident_07/render.log", `frame 0121 rendered
frame 0122 rendered
frame 0123 rendered
WARNING: missing texture maps/logo_bump.rgb; using flat material
render complete: 123 frames
`, 3),
			userFile("/usr/people/mara/.desktop-@HOST@/4DWm", "Mwm*keyboardFocusPolicy: explicit\nMwm*usePPosition: nonzero\n", 61),
			file("/usr/freeware/README", `SGI Freeware maintenance ports. OpenSSH and wget installed locally.
Stock IRIX tools remain in /usr/bin and /usr/bsd.
`, 215),
		},
	}
}
