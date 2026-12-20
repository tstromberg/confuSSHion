package env

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// LoginRecord is one terminal session, as wtmp keeps it for last(1).
type LoginRecord struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"` // zero while still logged in
	User  string    `json:"user"`
	From  string    `json:"from"`
	ID    string    `json:"id,omitempty"`
	Line  string    `json:"-"` // terminal; "" means pts/0
}

const (
	metaLogins      = "session:wtmp"
	maxLoginRecords = 64
)

// loginsMu serializes the read-modify-write of an overlay's records, which
// concurrent sessions from one address share.
var loginsMu sync.Mutex

// Logins returns the terminal sessions recorded in fsys, oldest first.
func Logins(fsys *vfs.FS) []LoginRecord {
	raw, ok := fsys.Meta(metaLogins)
	if !ok {
		return nil
	}
	var recs []LoginRecord
	if err := json.Unmarshal([]byte(raw), &recs); err != nil {
		return nil // only RecordLogin writes it; treat damage as no history
	}
	return recs
}

// RecordLogin notes that rec's session began and returns a function that
// notes its end.
func RecordLogin(fsys *vfs.FS, rec LoginRecord) (logout func(end time.Time)) {
	update := func(change func([]LoginRecord) []LoginRecord) {
		loginsMu.Lock()
		defer loginsMu.Unlock()
		recs := change(Logins(fsys))
		if len(recs) > maxLoginRecords {
			recs = recs[len(recs)-maxLoginRecords:]
		}
		if raw, err := json.Marshal(recs); err == nil {
			fsys.SetMeta(metaLogins, string(raw))
		}
	}
	update(func(recs []LoginRecord) []LoginRecord { return append(recs, rec) })
	return func(end time.Time) {
		update(func(recs []LoginRecord) []LoginRecord {
			for i := range recs {
				if recs[i].ID == rec.ID && recs[i].End.IsZero() {
					recs[i].End = end
				}
			}
			return recs
		})
	}
}
