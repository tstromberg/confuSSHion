package shell

import (
	"path"
	"strconv"
	"strings"
)

// BashInfo identifies the GNU bash build a persona ships. Its zero value
// means unknown: bash behaves as a current release and sets no version
// variables.
type BashInfo struct {
	Version  string // release, such as "5.2.37"
	MachType string // configure host triplet, such as "x86_64-redhat-linux-gnu"
	Build    string // build number in "5.2.37(1)-release"; empty means 1
	// PhysMem is the host's physical memory in bytes, which FreeBSD's
	// process and file limits scale with.
	PhysMem int64
}

// build is the build number bash reports in its version.
func (b BashInfo) build() string {
	if b.Build == "" {
		return "1"
	}
	return b.Build
}

// atLeast reports whether b is release major.minor or later. An unknown
// version counts as current.
func (b BashInfo) atLeast(major, minor int) bool {
	maj, rest, _ := strings.Cut(b.Version, ".")
	minStr, _, _ := strings.Cut(rest, ".")
	ma, err1 := strconv.Atoi(maj)
	mi, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return true
	}
	return ma > major || ma == major && mi >= minor
}

// copyrightYears maps a bash release to the year in its --version banner.
var copyrightYears = map[string]string{
	"3.2": "2007", "4.0": "2009",
	"4.1": "2009", "4.2": "2011", "4.3": "2013", "4.4": "2016",
	"5.0": "2019", "5.1": "2020", "5.2": "2022", "5.3": "2025",
}

// versionText is the output of bash --version.
func (b BashInfo) versionText() string {
	parts := strings.SplitN(b.Version, ".", 3)
	year := copyrightYears[strings.Join(parts[:min(2, len(parts))], ".")]
	if year == "" {
		year = "2022"
	}
	head := "GNU bash, version " + b.Version + "(" + b.build() + ")-release (" + b.MachType + ")\n" +
		"Copyright (C) " + year + " Free Software Foundation, Inc.\n"
	if !b.atLeast(4, 0) {
		return head // bash 3 predates the GPLv3 notice
	}
	return head + "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\n" +
		"This is free software; you are free to change and redistribute it.\n" +
		"There is NO WARRANTY, to the extent permitted by law.\n"
}

// apple reports whether b is Apple's build, whose sh mode has an echo
// that takes no options and always interprets escapes.
func (b BashInfo) apple() bool {
	return strings.Contains(b.MachType, "-apple-darwin")
}

// SetBash records the bash build s runs as and, for a bash shell, sets the
// variables bash defines at startup. bashPath is the program's path, $BASH.
func (s *Shell) SetBash(b BashInfo, bashPath string) {
	s.Bash = b
	if s.Dialect != DialectBash || b.Version == "" || b.MachType == "" {
		return
	}
	cpu, rest, _ := strings.Cut(b.MachType, "-")
	_, ostype, _ := strings.Cut(rest, "-")
	s.Vars["BASH"] = bashPath
	s.Vars["BASH_VERSION"] = b.Version + "(" + b.build() + ")-release"
	s.Vars["MACHTYPE"] = b.MachType
	s.Vars["HOSTTYPE"] = cpu
	s.Vars["OSTYPE"] = ostype
	s.arrays["BASH_VERSINFO"] = newArray(false, append(strings.SplitN(b.Version, ".", 3), b.build(), "release", b.MachType)...)
	if s.posixMode() {
		s.Vars["POSIXLY_CORRECT"] = "y"
	}
}

// posixMode reports whether s is bash invoked as sh, which runs in POSIX mode.
func (s *Shell) posixMode() bool {
	return s.Dialect == DialectBash && path.Base(strings.TrimPrefix(s.Params[0], "-")) == "sh"
}
