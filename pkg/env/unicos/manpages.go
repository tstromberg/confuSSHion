package unicos

import (
	"fmt"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// manPages are the preformatted pages under /usr/man/cat1, as nroff with
// the Cray man macros left them, for the commands visitors look up first.
var manPages = map[string]string{
	"ps": `NAME
     ps - Reports process status

SYNOPSIS
     ps [-a] [-A] [-c corefile] [-d] [-e] [-f] [-g pgrplist] [-G grplist]
     [-j jidlist] [-l] [-L] [-m] [-M] [-n namelist] [-o format] [-p proclist]
     [-t termlist] [-u uidlist] [-U uidlist] [-w]

IMPLEMENTATION
     All Cray Research systems

STANDARDS
     POSIX, XPG4
     AT&T extensions (-c, -n, and -u options)
     CRI extensions (-j, -m, -L, and -M options)

DESCRIPTION
     The ps utility prints information about active processes.  Without
     options, it reports only the processes that have the invoker's
     effective user ID and controlling terminal, as a short listing of
     process ID, terminal, cumulative time, and command name.

     -a           Prints all processes except process group leaders and
                  processes not associated with a terminal.
     -A           Same as -e.
     -d           Prints all processes except process group leaders.
     -e           Prints all processes.
     -f           Generates a full listing.
     -j jidlist   Restricts the listing to the jobs in jidlist.
     -l           Generates a long listing.
     -u uidlist   Restricts the listing to the users in uidlist.

     The args field of -o is not supported; every listing shows the
     command name.

EXIT STATUS
     If ps finds processes to report, the exit status is 0; otherwise, it
     is 1.

FILES
     /unicos             System namelist
     /dev/mem            Memory
     /etc/ps_data        Internal data structure

SEE ALSO
     jstat(1), kill(1), nice(1), renice(1)
`,
	"df": `NAME
     df - Reports free disk space

SYNOPSIS
     df [-S] [-d] [-f] [-l] [-p] [-P | -t] [file ...]
     df -B [-d] [-f] [-l] [-p] [-P | -t] [file ...]
     df -k [-d] [-f] [-l] [-p] [-P | -t] [file ...]

IMPLEMENTATION
     All Cray Research systems

STANDARDS
     POSIX, XPG4
     CRI extensions (-B, -d, -f, -l, -p, -S, and -t options)

DESCRIPTION
     The df utility reports the number and percent of free blocks on file
     systems, from the counts kept in their super blocks.  A file may be
     given by device name (/dev/dsk/root), by mounted directory (/usr), or
     by the path name of any file on the file system.  Without a file
     operand, every mounted file system is reported.

     -B   Reports 4096-byte blocks.
     -k   Reports 1024-byte blocks.
     -l   Reports only local file systems.
     -P   Produces the output format of POSIX 1003.2.
     -t   Includes the total blocks and file items.

SEE ALSO
     du(1), mount(8)
`,
	"uname": `NAME
     uname - Prints name of current system

SYNOPSIS
     uname [-a] [-m] [-n] [-r] [-s] [-v]

IMPLEMENTATION
     All Cray Research systems

STANDARDS
     POSIX, XPG4

DESCRIPTION
     The uname utility prints the current system name on the standard
     output.

     -a    Prints all fields: system node release version hardware
     -m    Prints the hardware name.
     -n    Prints the node name.
     -r    Prints the operating system release number.
     -s    Prints the system name (default).
     -v    Prints the operating system version number.

SEE ALSO
     uname(2)
`,
	"target": `NAME
     target - Verifies target CPU characteristics

SYNOPSIS
     target [-s] [cpuname]

IMPLEMENTATION
     All Cray Research systems

DESCRIPTION
     The target utility prints the CPU characteristics of the machine type
     named by cpuname, or of the default target.

     -s         Prints only the machine subtype field, such as CRAY-J90.

     cpuname    A Cray Research machine type: cray-c90, cray-el, cray-j90,
                cray-jse, cray-ts, cray-t3d, cray-t3e, cray-ymp, host, or
                target (the default).

ENVIRONMENT VARIABLES
     TARGET     Sets the default target for the compilers and target.

SEE ALSO
     sysconf(1)
`,
}

// whatis is /usr/man/whatis, the database man -k and -f search.
var whatis = [][2]string{
	{"cpio (1)", "Copies file archives in and out"},
	{"crontab (1)", "Creates or modifies the user's crontab file"},
	{"csh (1)", "Invokes the C shell"},
	{"df (1)", "Reports free disk space"},
	{"finger (1B)", "Provides user information"},
	{"id (1)", "Prints user and group IDs and names"},
	{"ja (1)", "Job accounting information"},
	{"jstat (1)", "Displays job status information"},
	{"ksh (1)", "Korn shell and standard shell, command and programming language"},
	{"last (1B)", "Indicates the last logins of users and teletypes"},
	{"locale (1)", "Gets locale-specific information"},
	{"ls (1)", "Lists contents of directory"},
	{"mail (1)", "Invokes an electronic message system"},
	{"man (1)", "Displays or prints online man page information"},
	{"netstat (1B)", "Displays network status"},
	{"ps (1)", "Reports process status"},
	{"sar (1)", "Extracts operating system activity information"},
	{"sh (1)", "Korn shell and standard shell, command and programming language"},
	{"sysconf (1)", "Displays system configuration data"},
	{"target (1)", "Verifies target CPU characteristics"},
	{"tpstat (1)", "Displays current tape status"},
	{"udbsee (1)", "Writes the ASCII source of a user database"},
	{"uname (1)", "Prints name of current system"},
	{"vi (1)", "Invokes the screen-oriented (visual) display editor"},
	{"who (1)", "Reports who is on the system"},
	{"errpt (8)", "Processes errors report generated by errdemon(8)"},
	{"ifconfig (8)", "Configures network interface parameters"},
	{"mount (8)", "Mounts and unmounts the file system"},
}

// seedMan installs the preformatted pages and the whatis database.
func (*Env) seedMan(f *webapp.Files) {
	for _, d := range []string{"/usr/man", "/usr/man/cat1", "/usr/man/cat1b", "/usr/man/cat5", "/usr/man/cat8"} {
		f.Dir(d, "bin", "bin", 0o755)
	}
	for name, body := range manPages {
		head := fmt.Sprintf("%s(1)", strings.ToUpper(name))
		page := fmt.Sprintf("\n%-38s%38s\n\n\n\n%s\n\n%-38s%38s\n", head, head, body, "SR-2011 10.0", "Cray Research, Inc.")
		f.File("/usr/man/cat1/"+name+".1", "bin", "bin", 0o444, page)
	}
	var b strings.Builder
	for _, w := range whatis {
		fmt.Fprintf(&b, "%-20s - %s\n", w[0], w[1])
	}
	f.File("/usr/man/whatis", "bin", "bin", 0o444, b.String())
}
