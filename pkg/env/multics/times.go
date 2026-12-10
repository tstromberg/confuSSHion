package multics

import (
	"fmt"
	"hash/fnv"
	"path"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// A Multics branch carries its own times: date-time contents modified
// (dtcm, the VFS modification time here), entry modified (dtem: created,
// renamed or re-ACLed), and used (dtu). hcs_$star_list_ returns entries in
// the order they were created, which list prints newest first.

// stableHash is a hash of key that stays the same from run to run.
func stableHash(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return h.Sum64()
}

// stableSpan is a duration in [0, limit), fixed by key, at the
// microsecond resolution of the Multics clock. It is the same fraction of
// any limit, so an entry keeps its place as the limit grows with time.
func stableSpan(key string, limit time.Duration) time.Duration {
	frac := float64(stableHash(key)>>11) / (1 << 53)
	return time.Duration(frac * float64(max(limit, 0))).Truncate(time.Microsecond)
}

// settle gives the base hierarchy the times of one that grew over years:
// each entry is written at its own odd second rather than on the minute,
// libraries take an hour to install instead of an instant, a share of the
// segments were created well before they were last written, and each
// directory was last modified when its newest entry was made. It records
// each entry's creation time for dtem and list's ordering.
func (e *Env) settle(nodes map[string]*vfs.Node) {
	e.built = time.Now()
	e.made = make(map[string]time.Time, len(nodes))
	for p, n := range nodes {
		if p == "/" || isAddName(*n) {
			continue
		}
		// Seeded files were written at any hour; the system's own
		// entries within the hour they were installed. Process
		// directories keep their processes' creation times.
		spread := 11 * time.Hour
		if n.Owner == "Initializer" {
			spread = 53 * time.Minute
		}
		if age := e.built.Sub(n.MTime); age > 0 && path.Dir(p) != "/process_dir_dir" {
			n.MTime = n.MTime.Add(stableSpan("m"+p, min(spread, age/8)))
		}
		made := n.MTime
		if !n.Mode.IsDir() && stableHash("e"+p)%5 < 2 {
			made = made.Add(-stableSpan("c"+p, min(120*24*time.Hour, e.built.Sub(made)/3)))
		}
		e.made[p] = made
	}
	for p, made := range e.made {
		if d := nodes[path.Dir(p)]; d != nil && made.After(d.MTime) {
			d.MTime = made
		}
	}
}

// real is vp with the links in its directory part resolved, as >udd
// for >user_dir_dir: the branch the times and unique identifiers of the
// base hierarchy are recorded under.
func (s *session) real(vp string) string {
	if d, err := s.fsys.Real(path.Dir(vp)); err == nil {
		return path.Join(d, path.Base(vp))
	}
	return vp
}

// dtem is when the entry at vp was last modified as an entry; for entries
// of the base hierarchy that is their creation, for those made in the
// session it is their last change.
func (e *Env) dtem(vp string, n vfs.Node) time.Time {
	if m, ok := e.made[vp]; ok && !m.After(n.MTime) {
		return m
	}
	return n.MTime
}

// dtu is when the entry at vp was last used: some time after its last
// change, or that change itself for an entry changed in the session.
func (e *Env) dtu(vp string, n vfs.Node) time.Time {
	if !n.MTime.Before(e.built) {
		return n.MTime
	}
	return n.MTime.Add(stableSpan("u"+vp, e.built.Sub(n.MTime)))
}

// uniqueID is the branch's file-system unique identifier, printed as a
// 36-bit word in octal.
func uniqueID(vp string) string {
	return fmt.Sprintf("%012o", stableHash("uid"+vp)&(1<<36-1))
}
