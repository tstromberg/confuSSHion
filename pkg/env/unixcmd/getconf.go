package unixcmd

import (
	"context"
	"strconv"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Getconf returns glibc getconf(1) for a machine with cpus processors and mem
// memory, running the given glibc version such as "2.38".
func Getconf(cpus int, mem Memory, glibc string) shell.Command {
	n := strconv.Itoa(cpus)
	vars := map[string]string{
		"_NPROCESSORS_CONF": n, "_NPROCESSORS_ONLN": n,
		"PAGESIZE": "4096", "PAGE_SIZE": "4096",
		"_PHYS_PAGES": strconv.Itoa(mem.TotalKB / 4), "_AVPHYS_PAGES": strconv.Itoa(mem.FreeKB / 4),
		"LONG_BIT": "64", "WORD_BIT": "32", "CHAR_BIT": "8",
		"CLK_TCK": "100", "_SC_CLK_TCK": "100",
		"ARG_MAX": "2097152", "OPEN_MAX": "1024", "NGROUPS_MAX": "65536",
		"LINE_MAX": "2048", "HOST_NAME_MAX": "64", "LOGIN_NAME_MAX": "256",
		"INT_MAX": "2147483647", "UINT_MAX": "4294967295",
		"LONG_MAX": "9223372036854775807", "SSIZE_MAX": "9223372036854775807",
		"_POSIX_VERSION": "200809", "GNU_LIBC_VERSION": "glibc " + glibc,
		"GNU_LIBPTHREAD_VERSION": "NPTL " + glibc,
	}
	pathVars := map[string]string{"NAME_MAX": "255", "PATH_MAX": "4096", "_POSIX_NAME_MAX": "255", "PIPE_BUF": "4096"}
	return func(_ context.Context, p *shell.Proc) int {
		args := p.Args[1:]
		if len(args) == 0 || len(args) > 2 || args[0] == "-a" {
			p.Errorf("Usage: getconf [-v specification] variable_name [pathname]\n       getconf -a [pathname]")
			return 2
		}
		if v, ok := vars[args[0]]; ok && len(args) == 1 {
			p.Printf("%s\n", v)
			return 0
		}
		if v, ok := pathVars[args[0]]; ok {
			if len(args) == 1 {
				p.Errorf("getconf: Usage: getconf [-v specification] variable_name [pathname]")
				return 2
			}
			if _, err := p.Sh.FS.Stat(p.Abs(args[1])); err != nil {
				p.Errorf("getconf: %s: No such file or directory", args[1])
				return 1
			}
			p.Printf("%s\n", v)
			return 0
		}
		p.Errorf("getconf: Unrecognized variable `%s'", args[0])
		return 1
	}
}
