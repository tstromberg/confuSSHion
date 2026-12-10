package redis

import (
	"encoding/binary"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// rdbVersion returns the RDB format version i writes.
func (i *Instance) rdbVersion() int {
	switch {
	case i.atLeast(7, 2):
		return 11
	case i.atLeast(7, 0):
		return 10
	case i.atLeast(5, 0):
		return 9
	case i.atLeast(4, 0):
		return 8
	case i.atLeast(3, 2):
		return 7
	}
	return 6
}

// rdb returns keys as the RDB file i would SAVE at now: the header, the
// auxiliary fields of format 7 and later, database 0's string keys, and the
// CRC-64 trailer. A planted cron line or SSH key survives in it verbatim,
// which is what lets those attacks work against real servers.
func (i *Instance) rdb(keys map[string]string, now time.Time) []byte {
	ver := i.rdbVersion()
	b := fmt.Appendf(nil, "REDIS%04d", ver)
	aux := func(k, v string) {
		b = append(b, 0xfa)
		b = rdbString(b, k)
		b = rdbString(b, v)
	}
	if ver >= 7 {
		aux("redis-ver", i.Version)
		aux("redis-bits", strconv.Itoa(i.Bits))
		aux("ctime", strconv.FormatInt(now.Unix(), 10))
		aux("used-mem", "866320")
	}
	if ver >= 8 {
		aux("aof-preamble", "0")
	}
	if len(keys) > 0 {
		b = append(b, 0xfe, 0x00)
		if ver >= 7 {
			b = append(b, 0xfb)
			b = rdbLen(b, len(keys))
			b = rdbLen(b, 0)
		}
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			b = append(b, 0x00)
			b = rdbString(b, k)
			b = rdbString(b, keys[k])
		}
	}
	b = append(b, 0xff)
	return binary.LittleEndian.AppendUint64(b, crc64(b))
}

func rdbLen(b []byte, n int) []byte {
	switch {
	case n < 1<<6:
		return append(b, byte(n)) //nolint:gosec // n fits in six bits
	case n < 1<<14:
		return binary.BigEndian.AppendUint16(b, 0x4000|uint16(n))
	}
	return binary.BigEndian.AppendUint32(append(b, 0x80), uint32(n)) //nolint:gosec // values are capped far below 4 GiB
}

func rdbString(b []byte, s string) []byte { return append(rdbLen(b, len(s)), s...) }

// crcTable is CRC-64/Jones, reflected, as Redis computes it: no initial or
// final inversion.
var crcTable = func() (t [256]uint64) {
	const poly = 0x95ac9329ac4bc9b5
	for i := range t {
		c := uint64(i)
		for range 8 {
			if c&1 == 1 {
				c = c>>1 ^ poly
			} else {
				c >>= 1
			}
		}
		t[i] = c
	}
	return t
}()

func crc64(b []byte) uint64 {
	var c uint64
	for _, x := range b {
		c = crcTable[byte(c)^x] ^ c>>8
	}
	return c
}

// cronUser reports whether cron reads p as a table, and as whose: the
// file's name in the user spool, or "" for system tables, whose lines name
// their user.
func (i *Instance) cronUser(p string) (string, bool) {
	dir, name := path.Split(p)
	switch {
	case i.CronSpool != "" && dir == i.CronSpool:
		return name, true
	case (i.Platform == Linux || i.Platform == BSD) && (dir == "/etc/cron.d/" || p == "/etc/crontab"):
		return "", true
	}
	return "", false
}

type cronJob struct{ user, cmd string }

var (
	cronField = `[0-9*/,\-]+`
	cronLine  = regexp.MustCompile(`^\s*(?:@(?:reboot|yearly|annually|monthly|weekly|daily|hourly)|` +
		cronField + `\s+` + cronField + `\s+` + cronField + `\s+` + cronField + `\s+` + cronField + `)\s+(.+)$`)
)

// cronJobs returns the jobs in vals' lines that cron would accept. When
// system is set, each line names its user before the command.
func cronJobs(vals []string, system bool) []cronJob {
	var jobs []cronJob
	for _, v := range vals {
		for line := range strings.Lines(v) {
			m := cronLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
			if m == nil {
				continue
			}
			job := cronJob{cmd: strings.TrimSpace(m[1])}
			if system {
				job.user, job.cmd, _ = strings.Cut(job.cmd, " ")
				job.cmd = strings.TrimSpace(job.cmd)
			}
			if job.cmd != "" {
				jobs = append(jobs, job)
			}
		}
	}
	return jobs
}
