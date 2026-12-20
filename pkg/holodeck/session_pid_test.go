package holodeck

import (
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// A later login's sshd has a higher process ID than anything the earlier
// login ran.
func TestSessionPIDsPassEarlierSessions(t *testing.T) {
	e, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	first := nextSessionPID(e, fsys, "a")
	noteSessionPID(fsys, first+500)
	noteSessionPID(fsys, first+20) // a shorter session that ended later
	if sshd := nextSessionPID(e, fsys, "b") - sshdBeforeShell; sshd <= first+500 {
		t.Errorf("second sshd has PID %d, but the first session reached %d", sshd, first+500)
	}
}
