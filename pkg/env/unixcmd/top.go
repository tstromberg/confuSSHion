package unixcmd

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// The BSDs, IRIX, and UnixWare run top(1) descended from William LeFebvre's
// unixtop. Its batch display is read from the source of each release.

// NominalTopN is the process count unixtop shows when output is not a
// terminal and no count was given (top.h's Nominal_TOPN).
const NominalTopN = 18

// TopCount returns the process count unixtop takes from its operand, the
// first argument after the options: a number, or a prefix of "infinity",
// "maximum", or "all" for every process (-1). valued names the options that
// take a value, which getopt skips with them. Without an operand, or with an
// invalid one, TopCount returns def.
func TopCount(args []string, valued string, def int) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return topAtoi(args[i+1], def)
			}
			return def
		case strings.HasPrefix(a, "--"):
			continue // long options take their value after "="
		case len(a) < 2 || a[0] != '-':
			return topAtoi(a, def)
		default:
		}
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(valued, a[j]) >= 0 {
				if j == len(a)-1 {
					i++ // the value is the next argument
				}
				break
			}
		}
	}
	return def
}

// topAtoi is unixtop's atoiwi: a count, or -1 for "infinity".
func topAtoi(s string, def int) int {
	for _, w := range []string{"infinity", "maximum", "all"} {
		if strings.HasPrefix(w, s) {
			return -1
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return def
	}
	return n
}

// TopRow is one process line of a unixtop display. Rows are shown by
// descending Key, which is the CPU share under unixtop's default order.
type TopRow struct {
	Line string
	Key  float64
}

// PrintTopRows writes rows in display order, at most n of them unless n is
// negative, then the blank line unixtop ends a batch display with.
func PrintTopRows(p *shell.Proc, rows []TopRow, n int) {
	var sb strings.Builder
	WriteTopRows(&sb, rows, n)
	p.Printf("%s", sb.String())
}

// WriteTopRows appends sorted unixtop rows to sb, capped at n (unlimited if
// n < 0), followed by unixtop's closing blank line.
func WriteTopRows(sb *strings.Builder, rows []TopRow, n int) {
	slices.SortStableFunc(rows, func(a, b TopRow) int { return cmp.Compare(b.Key, a.Key) })
	if n >= 0 && n < len(rows) {
		rows = rows[:n]
	}
	for _, r := range rows {
		sb.WriteString(r.Line)
		sb.WriteByte('\n')
	}
	sb.WriteByte('\n')
}

// FormatK is unixtop's format_k: kilobytes, as megabytes and then gigabytes
// (rounded) from 10000 of the smaller unit.
func FormatK(kb int) string {
	tag := 'K'
	if kb >= 10000 {
		kb, tag = (kb+512)/1024, 'M'
		if kb >= 10000 {
			kb, tag = (kb+512)/1024, 'G'
		}
	}
	return strconv.Itoa(kb) + string(tag)
}

// FormatTopTime is unixtop's format_time: MMM:SS, or hours and tenths from
// 1000 minutes.
func FormatTopTime(d time.Duration) string {
	s := int(d / time.Second)
	if s >= 1000*60 {
		return fmt.Sprintf("%5.1fH", float64(s)/3600)
	}
	return fmt.Sprintf("%3d:%02d", s/60, s%60)
}

// TopUptime formats an uptime as unixtop's "up D+HH:MM:SS".
func TopUptime(d time.Duration) string {
	s := max(int(d/time.Second), 0)
	return fmt.Sprintf("up %d+%02d:%02d:%02d", s/86400, s%86400/3600, s%3600/60, s%60)
}
