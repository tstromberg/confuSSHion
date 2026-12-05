package arcaos

import (
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// osShell is the login shell /etc/passwd names for accounts that land in
// CMD.EXE; kLIBC resolves a rooted path on the current drive, C:.
const osShell = "/OS2/CMD.EXE"

// installed is when ArcaOS 5.1.2 was installed on this machine.
var installed = time.Date(2026, 3, 19, 14, 22, 0, 0, time.UTC)

// homes are the accounts with home directories, and their owners.
var homes = []struct{ dir, owner string }{
	{"/root", "root"},
	{"/home/operator", "operator"},
	{"/home/jkrueger", "jkrueger"},
	{"/home/posadmin", "posadmin"},
}

// applyPersona adds the ArcaOS boot volume to nodes.
func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	var dir func(p string)
	dir = func(p string) {
		if _, ok := nodes[p]; ok {
			return
		}
		if p != "/" {
			dir(path.Dir(p))
		}
		nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: installed, Size: 4096}
	}
	file := func(p, body string) {
		dir(path.Dir(p))
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: installed, Data: data, Size: int64(len(data))}
	}
	// OS/2 text files end lines with CR LF.
	text := func(p string, lines ...string) {
		file(p, strings.Join(lines, "\r\n")+"\r\n")
	}
	bin := func(p string, minSz, maxSz int64) {
		dir(path.Dir(p))
		sz := realisticSize(p, minSz, maxSz)
		nodes[p] = &vfs.Node{
			Mode: 0o755, Owner: "root", Group: "root", MTime: installed,
			Source: paddedReader{head: lxHeader, size: sz}, Size: sz,
		}
	}

	for _, d := range []string{
		"/OS2/DLL", "/OS2/BOOT", "/OS2/INSTALL", "/OS2/HELP/TUTORIAL", "/OS2/BOOK", "/OS2/BITMAP",
		"/OS2/MDOS", "/OS2/APPS", "/OS2/SYSTEM", "/MPTN/BIN", "/MPTN/DLL", "/MPTN/PROTOCOL",
		"/TCPIP/BIN", "/TCPIP/DLL", "/IBMCOM/MACS", "/IBMCOM/PROTOCOL", "/IBMCOM/DLL",
		"/PROGRAMS/HOSTLINK", "/PROGRAMS/FIREFOX", "/usr/lib", "/usr/libexec", "/usr/share",
		"/usr/local/bin", "/etc/ssh", "/var/log", "/var/run", "/var/empty/sshd", "/var/temp",
	} {
		dir(d)
	}
	nodes["/var/temp"].Mode = fs.ModeDir | 0o1777
	nodes["/var/empty/sshd"].Mode = fs.ModeDir | 0o711
	for _, h := range homes {
		dir(h.dir)
		nodes[h.dir].Mode, nodes[h.dir].Owner, nodes[h.dir].Group = fs.ModeDir|0o750, h.owner, "users"
	}
	nodes["/root"].Group = "root"

	text("/CONFIG.SYS", e.configSys()...)
	text("/STARTUP.CMD",
		"@ECHO OFF",
		"REM Local startup: OpenSSH and the host link monitor",
		`DETACH C:\usr\sbin\sshd.exe`,
		`CD \PROGRAMS\HOSTLINK`,
		`DETACH HOSTLINK.EXE /SERVICE /INI:HOSTLINK.INI`,
		"EXIT")

	for _, b := range binaries {
		bin(b.path, b.min, b.max)
	}
	for _, name := range unixTools {
		bin("/usr/bin/"+name+".exe", 40_000, 400_000)
	}

	syslevels := map[string]string{
		"/OS2/INSTALL/SYSLEVEL.OS2": "OS/2 Warp 4 Base Operating System",
		"/OS2/INSTALL/SYSLEVEL.LVM": "Logical Volume Manager",
		"/MPTN/BIN/SYSLEVEL.MPT":    "Multi-Protocol Transport Services",
	}
	for p, name := range syslevels {
		file(p, "\xff\xffSYSLEVEL\x00"+name)
	}

	text("/MPTN/BIN/MPTSTART.CMD",
		"@ECHO OFF",
		"REM MPTS start-up: interface and routes",
		"ifconfig lo 127.0.0.1",
		fmt.Sprintf("ifconfig lan0 %s netmask 255.255.255.0 metric 0 mtu 1500", e.Config.IPv4),
		"route -fh",
		"arp -f",
		"route add default "+e.Config.Gateway+" -hopcount 1",
		`CALL C:\TCPIP\BIN\TCPSTART.CMD`)
	text("/TCPIP/BIN/TCPSTART.CMD",
		"@ECHO OFF",
		"REM TCP/IP services",
		"DETACH SYSLOGD.EXE",
		"DETACH INETD.EXE",
		"EXIT")
	text("/MPTN/ETC/HOSTS",
		"127.0.0.1 localhost",
		fmt.Sprintf("%s %s.%s %s", e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname),
		fmt.Sprintf("%s mesgw01.%s mesgw01", subnetHost(e.Config.IPv4, 31), e.Config.Domain),
		fmt.Sprintf("%s as400.%s as400", subnetHost(e.Config.IPv4, 5), e.Config.Domain))
	text("/MPTN/ETC/RESOLV2",
		"domain "+e.Config.Domain,
		"nameserver "+e.Config.Gateway)
	// The inetd.lst column layout (service, protocol, program) is unverified.
	text("/MPTN/ETC/INETD.LST",
		"telnet tcp telnetd",
		"ftp    tcp ftpd -cc")
	text("/MPTN/ETC/SERVICES",
		"ftp-data        20/tcp",
		"ftp             21/tcp",
		"ssh             22/tcp",
		"telnet          23/tcp",
		"smtp            25/tcp          mail",
		"domain          53/udp          nameserver",
		"tftp            69/udp",
		"http            80/tcp          www",
		"pop3            110/tcp",
		"ntp             123/udp",
		"snmp            161/udp",
		"syslog          514/udp",
		"lpd             515/tcp         printer")
	text("/MPTN/ETC/PROTOCOL",
		"ip      0       IP",
		"icmp    1       ICMP",
		"tcp     6       TCP",
		"udp     17      UDP")
	text("/IBMCOM/PROTOCOL.INI",
		"[PROT_MAN]",
		"",
		"   DRIVERNAME = PROTMAN$",
		"",
		"[IBMLXCFG]",
		"",
		"   TCPIP_nif = TCPIP.NIF",
		"   E1000E_nif = E1000E.NIF",
		"",
		"[TCPIP_nif]",
		"",
		"   DriverName = TCPIP$",
		"   Bindings = E1000E_nif",
		"",
		"[E1000E_nif]",
		"",
		"   DriverName = E1000E$",
		"   MAXTRANSMITS = 32")
	text("/IBMCOM/LANTRAN.LOG",
		"IBM OS/2 LANMSGDD is loaded and operational.",
		"IBM OS/2 LAN Protocol Manager",
		"Arca Noae MultiMac E1000E driver is loaded and operational.",
		"IBM OS/2 LANVDD is loaded and operational.",
		"IBM OS/2 LANPDD is loaded and operational.")
	text("/PROGRAMS/HOSTLINK/HOSTLINK.INI",
		"[Host]",
		"Address=as400."+e.Config.Domain,
		"Port=8471",
		"User=HLNKSVC",
		"",
		"[Spool]",
		`Directory=C:\PROGRAMS\HOSTLINK\SPOOL`,
		"Retain=14",
		"",
		"[Log]",
		`File=C:\var\log\hostlink.log`,
		"Level=2")
	dir("/PROGRAMS/HOSTLINK/SPOOL")

	file("/etc/passwd", "root:x:0:0:root:/root:"+osShell+"\n"+
		"sshd:*:74:74:Privilege-separated SSH:/var/empty/sshd:/@unixroot/usr/bin/false\n"+
		"nobody:*:65534:65534:Nobody:/:/@unixroot/usr/bin/false\n"+
		"operator:x:1000:100:Plant Operations:/home/operator:"+osShell+"\n"+
		"jkrueger:x:1001:100:Jens Krueger:/home/jkrueger:/@unixroot/usr/bin/bash\n"+
		"posadmin:x:1002:100:Host Link Service:/home/posadmin:"+osShell+"\n")
	file("/etc/group", "root:x:0:root\nsshd:x:74:\nusers:x:100:operator,jkrueger,posadmin\nnobody:x:65534:\n")
	file("/etc/profile", "export PATH=/usr/local/bin:/usr/bin:/usr/sbin\nexport PS1='\\s-\\v\\$ '\n")
	file("/etc/ssh/sshd_config", "# OpenSSH for OS/2 (bitwiseworks RPM)\n"+
		"Port 22\n"+
		"HostKey /@unixroot/etc/ssh/ssh_host_rsa_key\n"+
		"HostKey /@unixroot/etc/ssh/ssh_host_ecdsa_key\n"+
		"HostKey /@unixroot/etc/ssh/ssh_host_ed25519_key\n"+
		"PermitRootLogin yes\n"+
		"PasswordAuthentication yes\n"+
		"UsePrivilegeSeparation no\n"+
		"PidFile /@unixroot/var/run/sshd.pid\n"+
		"Subsystem sftp /@unixroot/usr/libexec/sftp-server\n")
	file("/etc/ssh/ssh_config", "Host *\n    StrictHostKeyChecking ask\n")
	file("/var/run/sshd.pid", "9\n")
	file("/var/log/messages", fmt.Sprintf(
		"%s %s syslogd: restart\n"+
			"%s %s sshd[9]: Server listening on 0.0.0.0 port 22.\n",
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		e.BootTime.Add(40*time.Second).Format(time.Stamp), e.Config.Hostname))
	text("/var/log/hostlink.log",
		e.BootTime.Add(time.Minute).Format("2006-01-02 15:04:05")+" HOSTLINK 3.2 started, session AS400 connected",
		e.BootTime.Add(26*time.Hour).Format("2006-01-02 15:04:05")+" spool: 1,204 records forwarded")
	file("/home/jkrueger/.bash_history", "cd /usr/bin\nls\nrpm -qa | grep openssh\nyum update openssh\n"+
		"cat /etc/ssh/sshd_config\nexit\n")
	nodes["/home/jkrueger/.bash_history"].Owner = "jkrueger"
	nodes["/home/jkrueger/.bash_history"].Mode = 0o600
	text("/home/operator/NOTES.TXT",
		"- HOSTLINK spool cleared on Mondays (see \\PROGRAMS\\HOSTLINK\\SPOOL)",
		"- telnet kept for the MES terminals; ssh for everything else",
		"- do NOT apply the E1000E driver update before the plant shutdown")
	nodes["/home/operator/NOTES.TXT"].Owner = "operator"
}

// binaries are the executables, drivers and libraries on the boot volume,
// with the range their synthetic sizes fall in.
var binaries = []struct {
	path     string
	min, max int64
}{
	{"/OS2/CMD.EXE", 90_000, 110_000},
	{"/OS2/PMSHELL.EXE", 20_000, 40_000},
	{"/OS2/SYSLEVEL.EXE", 20_000, 30_000},
	{"/OS2/PSTAT.EXE", 30_000, 50_000},
	{"/OS2/JFS.IFS", 260_000, 300_000},
	{"/OS2/SYSTEM/HARDERR.EXE", 8_000, 16_000},
	{"/OS2/SYSTEM/LOGDAEM.EXE", 30_000, 60_000},
	{"/OS2/SYSTEM/ACPIDAEM.EXE", 30_000, 60_000},
	{"/OS2/DLL/DOSCALL1.DLL", 110_000, 140_000},
	{"/OS2/DLL/PMWIN.DLL", 200_000, 260_000},
	{"/OS2/DLL/PMGPI.DLL", 300_000, 400_000},
	{"/OS2/DLL/SESMGR.DLL", 60_000, 90_000},
	{"/OS2/DLL/REXX.DLL", 200_000, 260_000},
	{"/OS2/DLL/REXXUTIL.DLL", 60_000, 90_000},
	{"/OS2/BOOT/OS2DASD.DMD", 40_000, 60_000},
	{"/OS2/BOOT/OS2AHCI.ADD", 60_000, 90_000},
	{"/OS2/BOOT/ACPI.PSD", 400_000, 520_000},
	{"/OS2/BOOT/TESTCFG.SYS", 10_000, 20_000},
	{"/OS2/HELP/CMDREF.INF", 400_000, 600_000},
	{"/MPTN/BIN/CNTRL.EXE", 40_000, 60_000},
	{"/MPTN/BIN/IFCONFIG.EXE", 30_000, 50_000},
	{"/MPTN/BIN/NETSTAT.EXE", 50_000, 80_000},
	{"/MPTN/BIN/ROUTE.EXE", 30_000, 50_000},
	{"/MPTN/BIN/ARP.EXE", 20_000, 40_000},
	{"/MPTN/BIN/PING.EXE", 20_000, 40_000},
	{"/MPTN/BIN/HOSTNAME.EXE", 10_000, 20_000},
	{"/MPTN/DLL/TCPIP32.DLL", 60_000, 90_000},
	{"/MPTN/DLL/SO32DLL.DLL", 20_000, 40_000},
	{"/MPTN/DLL/TCP32DLL.DLL", 30_000, 60_000},
	{"/MPTN/PROTOCOL/SOCKETS.SYS", 60_000, 90_000},
	{"/MPTN/PROTOCOL/AFINET.SYS", 100_000, 140_000},
	{"/MPTN/PROTOCOL/AFOS2.SYS", 20_000, 40_000},
	{"/TCPIP/BIN/INETD.EXE", 40_000, 70_000},
	{"/TCPIP/BIN/TELNETD.EXE", 50_000, 80_000},
	{"/TCPIP/BIN/FTPD.EXE", 90_000, 130_000},
	{"/TCPIP/BIN/SYSLOGD.EXE", 30_000, 50_000},
	{"/TCPIP/BIN/FTP.EXE", 90_000, 130_000},
	{"/TCPIP/BIN/TELNET.EXE", 80_000, 120_000},
	{"/TCPIP/BIN/HOST.EXE", 20_000, 40_000},
	{"/TCPIP/BIN/NSLOOKUP.EXE", 60_000, 90_000},
	{"/IBMCOM/PROTMAN.OS2", 20_000, 30_000},
	{"/IBMCOM/LANMSGDD.OS2", 20_000, 30_000},
	{"/IBMCOM/LANMSGEX.EXE", 20_000, 30_000},
	{"/IBMCOM/MACS/E1000E.OS2", 120_000, 180_000},
	{"/IBMCOM/PROTOCOL/NETBIND.EXE", 20_000, 30_000},
	{"/IBMCOM/PROTOCOL/LANPDD.OS2", 30_000, 50_000},
	{"/IBMCOM/PROTOCOL/LANVDD.OS2", 20_000, 40_000},
	{"/PROGRAMS/HOSTLINK/HOSTLINK.EXE", 400_000, 700_000},
	{"/PROGRAMS/FIREFOX/FIREFOX.EXE", 200_000, 300_000},
	{"/usr/lib/libc066.dll", 900_000, 1_100_000},
	{"/usr/lib/libcx0.dll", 100_000, 160_000},
	{"/usr/lib/gcc1.dll", 60_000, 90_000},
	{"/usr/sbin/sshd.exe", 700_000, 900_000},
	{"/usr/libexec/sftp-server.exe", 120_000, 180_000},
}

// configSys returns CONFIG.SYS, abridged to what this machine loads.
func (e *Env) configSys() []string {
	lines := []string{
		"REM ArcaOS " + arcaVersion,
		"IFS=C:\\OS2\\JFS.IFS /CACHE:65536 /AUTOCHECK:C",
		"LIBPATH=.;C:\\OS2\\DLL;C:\\OS2\\MDOS;C:\\;C:\\MPTN\\DLL;C:\\TCPIP\\DLL;C:\\IBMCOM\\DLL;C:\\usr\\lib;",
	}
	for _, kv := range configEnv {
		lines = append(lines, "SET "+kv[0]+"="+kv[1])
	}
	return append(lines,
		"SET HOSTNAME="+e.Config.Hostname,
		"PROTSHELL=C:\\OS2\\PMSHELL.EXE",
		"PRIORITY_DISK_IO=YES",
		"FILES=20",
		"THREADS=1024",
		"MEMMAN=SWAP,PROTECT",
		"SWAPPATH=C:\\OS2\\SYSTEM 2048 4096",
		"PSD=ACPI.PSD",
		"BASEDEV=OS2AHCI.ADD",
		"BASEDEV=OS2DASD.DMD",
		"DEVICE=C:\\OS2\\BOOT\\TESTCFG.SYS",
		"DEVICE=C:\\IBMCOM\\PROTMAN.OS2 /I:C:\\IBMCOM",
		"DEVICE=C:\\IBMCOM\\LANMSGDD.OS2 /I:C:\\IBMCOM",
		"DEVICE=C:\\IBMCOM\\MACS\\E1000E.OS2",
		"DEVICE=C:\\IBMCOM\\PROTOCOL\\LANPDD.OS2",
		"DEVICE=C:\\IBMCOM\\PROTOCOL\\LANVDD.OS2",
		"DEVICE=C:\\MPTN\\PROTOCOL\\SOCKETS.SYS",
		"DEVICE=C:\\MPTN\\PROTOCOL\\AFOS2.SYS",
		"DEVICE=C:\\MPTN\\PROTOCOL\\AFINET.SYS",
		"RUN=C:\\IBMCOM\\PROTOCOL\\NETBIND.EXE",
		"RUN=C:\\MPTN\\BIN\\CNTRL.EXE",
		"RUN=C:\\IBMCOM\\LANMSGEX.EXE",
		"RUN=C:\\OS2\\SYSTEM\\LOGDAEM.EXE",
		"RUN=C:\\OS2\\SYSTEM\\ACPIDAEM.EXE",
		"CALL=C:\\OS2\\CMD.EXE /Q /C C:\\MPTN\\BIN\\MPTSTART.CMD",
	)
}

// subnetHost returns the address with last octet n on ipv4's /24.
func subnetHost(ipv4 string, n int) string {
	if i := strings.LastIndexByte(ipv4, '.'); i > 0 {
		return fmt.Sprintf("%s.%d", ipv4[:i], n)
	}
	return ipv4
}

// lxHeader begins every synthetic executable: an MZ stub whose e_lfanew
// points at an LX header, as OS/2 32-bit programs are laid out.
var lxHeader = []byte{
	'M', 'Z', 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
	0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
	0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, 'T', 'h',
	'i', 's', ' ', 'i', 's', ' ', 'a', 'n', ' ', 'O', 'S', '/', '2', ' ', 'p', 'r',
	'o', 'g', 'r', 'a', 'm', '.', '\r', '\n', '$', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	'L', 'X', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00,
}

// paddedReader is head followed by zeros up to size bytes, giving synthetic
// executables realistic sizes without holding them in memory.
type paddedReader struct {
	head []byte
	size int64
}

func (r paddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	clear(p[:n])
	if off < int64(len(r.head)) {
		copy(p[:n], r.head[off:])
	}
	if off+int64(n) >= r.size {
		return n, io.EOF
	}
	return n, nil
}

func realisticSize(p string, minSz, maxSz int64) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	return minSz + int64(h.Sum32())%(maxSz-minSz)
}
