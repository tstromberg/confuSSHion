package zos

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// MVS operator command responses, as opercmd shows them. Each line after
// the first starts with a blank, as MVS multi-line messages do.

// iplDevice is the device number of the IPL volume, which also holds
// SYS1.IPLPARM and the IODF: the LOADPARM names it.
const iplDevice = "0A80"

// volume is a DASD volume online to this system.
type volume struct {
	dev, volser, status, state string
}

// volumes returns the DASD volumes, as D U,DASD,ONLINE lists them.
func volumes() []volume {
	return []volume{
		{iplDevice, resVolume, "S", "PRIV/RSDNT"},
		{"0A81", "Z31RS2", "S", "PRIV/RSDNT"},
		{"0A82", "Z31CAT", "S", "PRIV/RSDNT"},
		{"0A83", "Z31SY1", "A", "PRIV/RSDNT"},
		{"0A84", "Z31PG1", "S", "PRIV/RSDNT"},
		{"0A85", "Z31RAC", "A", "PRIV/RSDNT"},
		{"0A86", "Z31RB1", "A", "PRIV/RSDNT"},
		{"0B00", "USR001", "A", "STRG/RSDNT"},
		{"0B01", "USR002", "A", "STRG/RSDNT"},
		{"0B02", "USR003", "O", "STRG/RSDNT"},
		{"0C00", "PRD001", "A", "PRIV/RSDNT"},
		{"0C01", "PRD002", "A", "PRIV/RSDNT"},
		{"0C02", "PRD003", "A", "PRIV/RSDNT"},
		{"0C03", "PRD004", "A", "PRIV/RSDNT"},
	}
}

// symbols returns the static system symbols, in the order D SYMBOLS lists
// them: the system-defined ones, then those IEASYM00 defines.
func (e *Env) symbols() [][2]string {
	sys := e.Config.Hostname
	return [][2]string{
		{"SYSALVL", "2"},
		{"SYSCLONE", sys[min(2, len(sys)-1):min(4, len(sys))]},
		{"SYSNAME", sys},
		{"SYSPLEX", sysplexName},
		{"SYSR1", resVolume},
		{"SYSOSLVL", "Z1030100"},
		{"SYSR2", "Z31RS2"},
		{"LPARTYPE", "PROD"},
	}
}

// stc is an active started task as D A,L lists it.
type stc struct {
	job, step, proc, swap, kind string
}

// startedTasks are the address spaces D A,L lists; kind SO marks those
// dubbed as z/OS UNIX processes.
var startedTasks = []stc{
	{"LLA", "LLA", "LLA", "NSW", "S"},
	{"VLF", "VLF", "VLF", "NSW", "S"},
	{"JES2", "JES2", "IEFPROC", "NSW", "S"},
	{"NET", "NET", "NET", "NSW", "S"},
	{"RRS", "RRS", "RRS", "NSW", "S"},
	{"TSO", "TSO", "STEP1", "OWT", "S"},
	{"TCPIP", "TCPIP", "TCPIP", "NSW", "SO"},
	{"RESOLVER", "RESOLVER", "EZBREINI", "NSW", "SO"},
	{"TN3270", "TN3270", "TN3270", "NSW", "SO"},
	{"SSHD", "SSHD", "SSHD", "OWT", "SO"},
	{"IZUANG1", "IZUANG1", "IZUANG1", "NSW", "SO"},
	{"IZUSVR1", "IZUSVR1", "IZUSVR1", "NSW", "SO"},
	{"WEBSRV1", "WEBSRV1", "WEBSRV1", "NSW", "SO"},
	{"HODSRV", "HODSRV", "HODSRV", "NSW", "SO"},
	{"ZWESISTC", "ZWESISTC", "ZWESIS01", "NSW", "S"},
	{"ZWESLSTC", "ZWESLSTC", "ZWESLSTC", "NSW", "SO"},
}

// consoleReply returns the MVS response to an operator command, with reply
// ID seq.
func (e *Env) consoleReply(p *shell.Proc, cmd string, now time.Time, seq int) string {
	ny := e.TimeZone()
	local := now.In(ny)
	hms := local.Format("15.04.05")
	norm := strings.Join(strings.Fields(cmd), " ")
	verb, rest, _ := strings.Cut(norm, " ")
	if verb != "D" && verb != "DISPLAY" {
		return fmt.Sprintf("IEE305I %-8s COMMAND INVALID", verb)
	}
	rest = strings.ReplaceAll(rest, " ", "")
	what, opt, _ := strings.Cut(rest, ",")
	var b strings.Builder
	switch {
	case what == "T":
		u := now.UTC()
		return fmt.Sprintf("IEE136I LOCAL: TIME=%s DATE=%d.%03d  UTC: TIME=%s DATE=%d.%03d",
			hms, local.Year(), local.YearDay(), u.Format("15.04.05"), u.Year(), u.YearDay())
	case what == "IPLINFO":
		boot := e.BootTime.In(ny)
		return fmt.Sprintf("IEE254I  %s IPLINFO DISPLAY %d\n SYSTEM IPLED AT %s ON %s\n RELEASE z/OS 03.01.00    LICENSE = z/OS\n"+
			" USED LOAD01 IN SYS1.IPLPARM ON %s\n ARCHLVL = 2   MTLSHARE = N\n IEASYM LIST = 00\n IEASYS LIST = 00 (OP)\n"+
			" IODF DEVICE: ORIGINAL(%s) CURRENT(%s)\n IPL DEVICE: ORIGINAL(%s) CURRENT(%s) VOLUME(%s)",
			hms, seq, boot.Format("15.04.05"), boot.Format("01/02/2006"), iplDevice, iplDevice, iplDevice, iplDevice, iplDevice, resVolume)
	case what == "OMVS":
		return e.displayOMVS(hms, seq, opt)
	case what == "A" || what == "J":
		list := startedTasks
		ms := len(startedTasks)
		if what == "J" {
			list = nil
		}
		fmt.Fprintf(&b, "IEE114I %s %d.%03d ACTIVITY %d\n JOBS     M/S    TS USERS    SYSAS    INITS   ACTIVE/MAX VTAM     OAS\n"+
			" 00000    %05d    00000      00034    00010    00003/00300       %05d", hms, local.Year(), local.YearDay(), seq, ms, len(daemons())+5)
		for i := 0; i < len(list); i += 2 {
			b.WriteString("\n ")
			for j := i; j < min(i+2, len(list)); j++ {
				s := list[j]
				if j > i {
					b.WriteString("   ")
				}
				fmt.Fprintf(&b, "%-8s %-8s %-8s %s  %-2s", s.job, s.step, s.proc, s.swap, s.kind)
			}
		}
		return strings.TrimRight(b.String(), " ")
	case what == "M=CPU" || what == "M" && opt == "CPU":
		return e.displayCPU(hms, seq)
	case what == "SYMBOLS":
		fmt.Fprintf(&b, "IEA007I STATIC SYSTEM SYMBOL VALUES %d", seq)
		for _, s := range e.symbols() {
			fmt.Fprintf(&b, "\n %-17s = %q", "&"+s[0]+".", s[1])
		}
		return b.String()
	case what == "U":
		fmt.Fprintf(&b, "IEE457I %s UNIT STATUS %d\n UNIT TYPE STATUS        VOLSER     VOLSTATE      SS", hms, seq)
		for _, v := range volumes() {
			fmt.Fprintf(&b, "\n %s 3390 %-14s%-11s%10s%6s", v.dev, v.status, v.volser, v.state, "0")
		}
		return b.String()
	case what == "TCPIP":
		return e.displayTCPIP(p, seq, opt)
	default:
		// The operand that was not understood.
		return fmt.Sprintf("IEE305I %-8s COMMAND INVALID", what)
	}
}

// displayOMVS answers DISPLAY OMVS: the basic status, the file systems
// (F), or the physical file systems (P).
func (e *Env) displayOMVS(hms string, seq int, opt string) string {
	const status = " OMVS     000F ACTIVE             OMVS=(00)"
	var b strings.Builder
	switch opt {
	case "F":
		fmt.Fprintf(&b, "BPXO045I %s DISPLAY OMVS %d\n%s\n", hms, seq, status)
		fmt.Fprintf(&b, " %-10s%7s %-29s%-6s%-11s%s", "TYPENAME", "DEVICE", "----------STATUS-----------", "MODE", "MOUNTED", "LATCHES")
		ms := e.mounts()
		for i, m := range slices.Backward(ms) {
			mode := "READ"
			if m.readWr {
				mode = "RDWR"
			}
			at := e.BootTime.Add(time.Duration(90+i*2) * time.Second).In(e.TimeZone())
			fmt.Fprintf(&b, "\n %-10s%7d %-29s%-6s%-11sL=%d", "ZFS", i+1, "ACTIVE", mode, at.Format("01/02/2006"), 14+i*3)
			fmt.Fprintf(&b, "\n   %-51s%-11sQ=0\n   PATH=%s", "NAME="+m.dsn, at.Format("15.04.05"), m.point)
		}
	case "P":
		boot := e.BootTime.In(e.TimeZone())
		at := func(sec int) string { return boot.Add(time.Duration(sec) * time.Second).Format("2006/01/02 15.04.05") }
		fmt.Fprintf(&b, "BPXO068I %s DISPLAY OMVS %d\n%s\n PFS CONFIGURATION INFORMATION\n", hms, seq, status)
		b.WriteString("  PFS TYPE   ENTRY      ASNAME    DESC      ST    START/EXIT TIME\n")
		fmt.Fprintf(&b, "   INET      EZBPFINI   N/A       SOCKETS   A     %s\n", at(95))
		fmt.Fprintf(&b, "   UDS       BPXTUINT   N/A       SOCKETS   A     %s\n", at(41))
		fmt.Fprintf(&b, "   ZFS       IOEFSCM    ZFS       LOCAL     A     %s\n \n", at(40))
		b.WriteString("  PFS TYPE  DOMAIN        MAXSOCK  OPNSOCK  HIGHUSED\n")
		b.WriteString("   INET     AF_INET         64000      187       264\n")
		b.WriteString("   UDS      AF_UNIX         10000       41        57")
	default:
		fmt.Fprintf(&b, "BPXO042I %s DISPLAY OMVS %d\n%s", hms, seq, status)
	}
	return b.String()
}

// displayCPU answers DISPLAY M=CPU with the core status of a HiperDispatch
// LPAR: four general purpose cores and two zIIPs of an IBM z16 A01.
func (e *Env) displayCPU(hms string, seq int) string {
	serial := fmt.Sprintf("%05X", 0x7D8F8)
	var b strings.Builder
	fmt.Fprintf(&b, "IEE174I %s DISPLAY M %d\n CORE STATUS: HD=Y   MT=1\n ID    ST   ID RANGE   VP  ISCM  CPU THREAD STATUS\n", hms, seq)
	for i, c := range []struct{ st, vp, iscm string }{
		{"+ ", "H ", "FC00"},
		{"+ ", "M ", "0000"},
		{"+ ", "M ", "0000"},
		{"+ ", "LP", "0000"},
		{"+I", "H ", "0200"},
		{"+I", "M ", "0200"},
	} {
		fmt.Fprintf(&b, " %04X   %s  %04X-%04X  %s  %s  +\n", i, c.st, i, i, c.vp, c.iscm)
	}
	fmt.Fprintf(&b, " \n CPC ND = 00%s.A01.IBM.02.0000000%s\n CPC SI = %s.708.IBM.02.00000000000%s\n          Model: A01\n",
		machineType, serial, machineType, serial)
	fmt.Fprintf(&b, " CPC ID = 00\n CPC NAME = CPCA\n LP NAME = %-8s   LP ID =  3\n CSS ID  = 0\n MIF ID  = 3\n \n", e.Config.Hostname)
	b.WriteString(" + ONLINE    - OFFLINE    N NOT AVAILABLE    / MIXED STATE\n W WLM-MANAGED\n \n" +
		" I        INTEGRATED INFORMATION PROCESSOR (zIIP)\n" +
		" CPC ND  CENTRAL PROCESSING COMPLEX NODE DESCRIPTOR\n" +
		" CPC SI  SYSTEM INFORMATION FROM STSI INSTRUCTION\n" +
		" CPC ID  CENTRAL PROCESSING COMPLEX IDENTIFIER\n" +
		" CPC NAME CENTRAL PROCESSING COMPLEX NAME\n" +
		" LP NAME  LOGICAL PARTITION NAME\n" +
		" LP ID    LOGICAL PARTITION IDENTIFIER\n" +
		" CSS ID   CHANNEL SUBSYSTEM IDENTIFIER\n" +
		" MIF ID   MULTIPLE IMAGE FACILITY IMAGE IDENTIFIER")
	return b.String()
}

// displayTCPIP answers DISPLAY TCPIP,,NETSTAT with the HOME and CONN
// reports, in the console's upper case long form.
func (e *Env) displayTCPIP(p *shell.Proc, seq int, opt string) string {
	f := strings.Split(opt, ",")
	if len(f) < 3 || (f[1] != "N" && f[1] != "NETSTAT") || (f[2] != "HOME" && f[2] != "CONN") {
		return "IEE305I TCPIP    COMMAND INVALID"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "EZD0101I NETSTAT CS V3R1 TCPIP %d", seq)
	n := 0
	switch f[2] {
	case "HOME":
		b.WriteString("\n HOME ADDRESS LIST:")
		fmt.Fprintf(&b, "\n LINKNAME:   OSAQDIO1\n   ADDRESS:  %s\n     FLAGS:  PRIMARY", e.Config.IPv4)
		b.WriteString("\n LINKNAME:   LOOPBACK\n   ADDRESS:  127.0.0.1\n     FLAGS:")
		n = 2
	default:
		b.WriteString("\n USER ID  CONN     STATE")
		for _, c := range e.conns(p) {
			fmt.Fprintf(&b, "\n %-8s %s %s\n   LOCAL SOCKET:   %s\n   FOREIGN SOCKET: %s", c.job, c.id, strings.ToUpper(c.state), c.local, c.foreign)
			n++
		}
	}
	fmt.Fprintf(&b, "\n %d OF %d RECORDS DISPLAYED\n END OF THE REPORT", n, n)
	return b.String()
}
